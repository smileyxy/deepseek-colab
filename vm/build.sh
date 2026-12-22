#!/bin/bash
# Builds llama.cpp b11963 for the G4 (sm_120) with patches/series into /content/llama/bin.
# Restores from /content/llama_cache.tgz (~2 s) when the patch-tree SHA256 fingerprint matches.
set -uo pipefail
COMMIT=39febd2adb947b70da35e95f9351b3bf58ad170a
R=/content/res; P=/content/vm/patches; S=/content/src/llama.cpp; D=/content/llama/bin; V=/content/vm
mkdir -p "$R" "$D"
st() { echo "$(date +%T) $*" >> "$R/build.txt"; }
FP=$(python3 "$V/models.py" build-fingerprint "$V" 2>/dev/null || echo "unknown")
CACHE_TGZ=/content/llama_cache.tgz
CACHE_SHA=/content/llama_cache.sha256

if [ "${USE_BUILD_CACHE:-1}" = 1 ] && [ -s "$CACHE_TGZ" ] && [ -s "$CACHE_SHA" ] && [ "$(cat "$CACHE_SHA" | tr -d '[:space:]')" = "$FP" ]; then
  st "build cache hit ($FP), extracting"
  if tar xzf "$CACHE_TGZ" -C "$D" && [ -x "$D/llama-server" ]; then
    st "build restored from cache"
    exit 0
  fi
  st "build cache extract failed, falling back to source build"
fi

st "build start (fp=$FP)"
command -v cmake > /dev/null || pip install -q cmake > "$R/build_cmake.log" 2>&1
mkdir -p /content/src
[ -d "$S/.git" ] || git clone -q --depth 1 --branch b11963 https://github.com/ggml-org/llama.cpp.git "$S" || { st "clone FAILED"; exit 1; }
[ "$(git -C "$S" rev-parse HEAD)" = "$COMMIT" ] || { st "commit mismatch $(git -C "$S" rev-parse HEAD) FAILED"; exit 1; }
for p in $(grep -v '^#' "$P/series"); do python3 "$P/$p" "$S" >> "$R/build.txt" 2>&1 || { st "patch $p FAILED"; exit 1; }; done
export PATH=/usr/local/cuda/bin:$PATH
cmake -S "$S" -B "$S/build" -DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=120 -DLLAMA_BUILD_TESTS=ON -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=ON \
  -DCMAKE_BUILD_TYPE=Release > "$R/build_cmake.log" 2>&1 || { st "cmake FAILED: $(tail -3 "$R/build_cmake.log" | tr '\n' ' ')"; exit 1; }
nice -n 5 cmake --build "$S/build" -j 40 --target llama-server > "$R/build_make.log" 2>&1 || { st "make FAILED: $(grep -m3 -i error "$R/build_make.log" | tr '\n' ' ')"; exit 1; }
mkdir -p "$D" && cp -a "$S/build/bin/"* "$D/" && find "$S/build" -name "*.so*" -exec cp -a {} "$D/" \;
for l in libcudart.so libcublas.so libcublasLt.so; do cp -a /usr/local/cuda/lib64/$l* "$D/" 2>/dev/null || true; done
if [ "${SAVE_BUILD_CACHE:-1}" = 1 ]; then
  tar czf "$R/llama_built.tgz.tmp" -C "$D" . && mv "$R/llama_built.tgz.tmp" "$R/llama_built.tgz" && printf '%s\n' "$FP" > "$R/llama_built.sha256" || true
fi
st "build done"
