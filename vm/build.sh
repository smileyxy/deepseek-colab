#!/bin/bash
# Builds llama.cpp b11963 for the G4 (sm_120) with patches/series into /content/llama/bin.
# Restores from optional remote URL (Google Drive / GitHub Release / HTTPS) or local /content/llama_cache.tgz
# after verifying the patch-tree SHA256 fingerprint and live CUDA dynamic-linking ABI.
set -uo pipefail
COMMIT=39febd2adb947b70da35e95f9351b3bf58ad170a
R=/content/res; P=/content/vm/patches; S=/content/src/llama.cpp; D=/content/llama/bin; V=/content/vm
mkdir -p "$R" "$D"
st() { echo "$(date +%T) $*" >> "$R/build.txt"; }
FP=$(python3 "$V/models.py" build-fingerprint "$V" 2>/dev/null || echo "unknown")
CACHE_TGZ=/content/llama_cache.tgz
CACHE_SHA=/content/llama_cache.sha256
CUDA_LD="/usr/local/cuda/lib64:/usr/lib64-nvidia"

normalize_cache_url() {
  python3 - "$1" <<'PY'
import re, sys, urllib.parse
u = (sys.argv[1] if len(sys.argv) > 1 else '').strip()
if not u:
    sys.exit(0)
p = urllib.parse.urlparse(u)
host = (p.hostname or '').lower()
if host in ('drive.google.com', 'drive.usercontent.google.com', 'docs.google.com'):
    m = re.search(r'/file/d/([A-Za-z0-9_-]{10,})', p.path or '')
    fid = m.group(1) if m else (urllib.parse.parse_qs(p.query or '').get('id') or [''])[0].strip()
    if fid and re.match(r'^[A-Za-z0-9_-]{10,}$', fid):
        print('https://drive.usercontent.google.com/download?id=%s&export=download&confirm=t' % fid)
        sys.exit(0)
print(u)
PY
}

try_restore_cache() {
  local tgz="$1" src="$2" fallback_sha="${3:-}"
  local tmpd="/content/llama/bin.restore.$$"
  rm -rf "$tmpd" && mkdir -p "$tmpd"
  if ! tar xzf "$tgz" -C "$tmpd" 2>/dev/null; then
    st "build cache ($src) extract failed, falling back"
    rm -rf "$tmpd"
    return 1
  fi
  if [ ! -x "$tmpd/llama-server" ]; then
    st "build cache ($src) missing llama-server binary, falling back"
    rm -rf "$tmpd"
    return 1
  fi
  local got_fp=""
  if [ -s "$tmpd/.build_fingerprint" ]; then
    got_fp=$(tr -d '[:space:]' < "$tmpd/.build_fingerprint")
  elif [ -n "$fallback_sha" ] && [ -s "$fallback_sha" ]; then
    got_fp=$(tr -d '[:space:]' < "$fallback_sha")
  fi
  if [ -z "$got_fp" ] || [ "$got_fp" != "$FP" ]; then
    st "build cache ($src) fingerprint mismatch (got=${got_fp:0:12} want=${FP:0:12}), falling back"
    rm -rf "$tmpd"
    return 1
  fi
  # Verify all shared libraries resolve and CUDA ABI matches current Colab VM
  if LD_LIBRARY_PATH="$tmpd:$CUDA_LD" ldd "$tmpd/llama-server" 2>/dev/null | grep -q "not found"; then
    st "build cache ($src) missing shared library on VM, falling back to source build"
    rm -rf "$tmpd"
    return 1
  fi
  if ! LD_LIBRARY_PATH="$tmpd:$CUDA_LD" timeout 15 "$tmpd/llama-server" --version >/dev/null 2>&1; then
    st "build cache ($src) CUDA ABI smoke check failed, falling back to source build"
    rm -rf "$tmpd"
    return 1
  fi
  rm -rf "$D" && mv "$tmpd" "$D"
  st "build restored from cache ($src, fp=${FP:0:12})"
  return 0
}

if [ "${USE_BUILD_CACHE:-1}" = 1 ]; then
  REMOTE_URL="${BUILD_CACHE_URL:-}"
  if [ -z "$REMOTE_URL" ] && [ -s /content/secrets/build_cache_url ]; then
    REMOTE_URL=$(head -n 1 /content/secrets/build_cache_url | tr -d '\r\n')
  fi
  if [ -n "$REMOTE_URL" ]; then
    FETCH_URL=$(normalize_cache_url "$REMOTE_URL")
    st "fetching remote build cache"
    REMOTE_TGZ=/content/llama_remote_cache.tgz
    if curl -fsSL --connect-timeout 15 --max-time 60 -o "$REMOTE_TGZ" "$FETCH_URL"; then
      if try_restore_cache "$REMOTE_TGZ" "remote" ""; then
        rm -f "$REMOTE_TGZ"
        exit 0
      fi
    else
      st "remote build cache download failed, falling back"
    fi
    rm -f "$REMOTE_TGZ"
  fi
  if [ -s "$CACHE_TGZ" ] && [ -s "$CACHE_SHA" ]; then
    if try_restore_cache "$CACHE_TGZ" "local" "$CACHE_SHA"; then
      exit 0
    fi
  fi
fi

st "build start (fp=$FP)"
command -v cmake > /dev/null || pip install -q cmake > "$R/build_cmake.log" 2>&1
mkdir -p /content/src
if [ -d "$S/.git" ]; then
  git -C "$S" checkout -- . && git -C "$S" clean -fdx || { st "git reset FAILED"; exit 1; }
else
  git clone -q --depth 1 --branch b11963 https://github.com/ggml-org/llama.cpp.git "$S" || { st "clone FAILED"; exit 1; }
fi
[ "$(git -C "$S" rev-parse HEAD)" = "$COMMIT" ] || { st "commit mismatch $(git -C "$S" rev-parse HEAD) FAILED"; exit 1; }
for p in $(grep -v '^#' "$P/series"); do python3 "$P/$p" "$S" >> "$R/build.txt" 2>&1 || { st "patch $p FAILED"; exit 1; }; done
rm -rf "$S/build"
export PATH=/usr/local/cuda/bin:$PATH
cmake -S "$S" -B "$S/build" -DGGML_CUDA=ON -DCMAKE_CUDA_ARCHITECTURES=120 -DLLAMA_BUILD_TESTS=ON -DLLAMA_CURL=OFF -DLLAMA_OPENSSL=ON \
  -DLLAMA_BUILD_UI=OFF -DLLAMA_USE_PREBUILT_UI=OFF -DLLAMA_BUILD_NUMBER=11963 \
  -DCMAKE_BUILD_TYPE=Release > "$R/build_cmake.log" 2>&1 || { st "cmake FAILED: $(tail -3 "$R/build_cmake.log" | tr '\n' ' ')"; exit 1; }
nice -n 5 cmake --build "$S/build" -j 40 --target llama-server > "$R/build_make.log" 2>&1 || { st "make FAILED: $(grep -m3 -i error "$R/build_make.log" | tr '\n' ' ')"; exit 1; }
# Package only compiled llama.cpp binaries and libs (~30 MB); system CUDA libs stay in /usr/local/cuda/lib64.
rm -rf "$D" && mkdir -p "$D" && cp -a "$S/build/bin/"* "$D/" && find "$S/build" -name "*.so*" -exec cp -a {} "$D/" \;
printf '%s\n' "$FP" > "$D/.build_fingerprint"
if [ "${SAVE_BUILD_CACHE:-1}" = 1 ]; then
  tar czf "$R/llama_built.tgz.tmp" -C "$D" . && mv "$R/llama_built.tgz.tmp" "$R/llama_built.tgz" && printf '%s\n' "$FP" > "$R/llama_built.sha256" || true
fi
st "build done"
