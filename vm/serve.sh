#!/bin/bash
# Starts llama-server detached with tuned flags for DeepSeek-V4.1-Flash (1214 or 1017).
# MMPROJ_FETCH_ONLY=1 only downloads and verifies the image encoder.
set -uo pipefail
V=/content/vm
MODEL_GEN=${MODEL_GEN:-1214}
UNCENSOR=${UNCENSOR:-1}
ENGRAM_MODE=${ENGRAM_MODE:-full}
eval "$(python3 "$V/models.py" env "$MODEL_GEN" "$UNCENSOR" "$ENGRAM_MODE")"

MMP="/content/mmproj/$MMPROJ_NAME"
if [ "${MMPROJ:-0}" = 1 ]; then  # image encoder on local disk (RAM disk has no room), pinned HF revision, size and sha256 checked
  mm_ok() { [ "$(stat -c %s "$MMP" 2>/dev/null)" = "$MMPROJ_SIZE" ] && sha256sum "$MMP" | grep -q "^$MMPROJ_SHA"; }
  mkdir -p /content/mmproj /content/res
  if ! mm_ok; then
    rm -f "$MMP"
    printf '[{"url": "%s", "dest": "%s", "dest_size": %s, "src_off": 0, "dest_off": 0, "size": %s}]\n' \
      "$MMPROJ_URL" "$MMP" "$MMPROJ_SIZE" "$MMPROJ_SIZE" > /content/res/j_mmproj.json
    python3 "$V/pfetch.py" /content/res/j_mmproj.json --workers 16 --chunk-mb 64 --tag mmproj && mm_ok || { echo "image encoder fetch or check FAILED"; exit 1; }
  fi
  [ "${MMPROJ_FETCH_ONLY:-0}" = 1 ] && exit 0
fi

BIN=/content/llama/bin/llama-server
export LLAMA_MOE_DEVCACHE=1 GGML_CUDA_HCFUSE=1 GGML_SCHED_ASYNC_INPUTS=1 GGML_CUDA_GRAPH_FIRST_CHUNK=32 LLAMA_KV_SEQRM_INDEX=1 GGML_CUDA_MOE_COPY_ALIGN=1
if [ "$MMPROJ" = 1 ] || [ "${DMA:-0}" != 1 ]; then  # misses by copy engine stall on image prompts and were measured only in fast layout
  export LLAMA_MOE_DEVCACHE_DMA=0
else
  export LLAMA_MOE_DEVCACHE_DMA=1 CUDA_DEVICE_MAX_CONNECTIONS=32
fi

ARGS=(-m "/content/model/$FIRST_SHARD_NAME" -a "$ALIASES" --host 127.0.0.1 --port "$PORT"
  -ngl 99 -fit off -ot "$CPU_RE" -fa on -c "$CTX" -np 2 -t 24 -b "$UBATCH" -ub "$UBATCH" -lv 4 -lm mmap --jinja --reasoning on --reasoning-effort 50
  --metrics --slots --api-key-file /content/secrets/key --cache-ram "${CACHE_RAM:-1024}" --moe-cache-mib "$MOE_CACHE_MIB")
LLAMA_LD="$(dirname "$BIN"):/usr/local/cuda/lib64:/usr/lib64-nvidia"
if [ -n "${CTX_CHECKPOINTS:-}" ] && LD_LIBRARY_PATH="$LLAMA_LD" "$BIN" --help 2>&1 | grep -q -- '--ctx-checkpoints'; then
  ARGS+=(--ctx-checkpoints "$CTX_CHECKPOINTS")
fi
if [ -n "$CHAT_TEMPLATE" ] && [ -f "$CHAT_TEMPLATE" ]; then
  ARGS+=(--chat-template-file "$CHAT_TEMPLATE")
fi
[ "$DRAFT" = 1 ] && ARGS+=(-md /mnt/ram/m/dspark.gguf --spec-type draft-dspark --spec-draft-n-max 2 -ngld 99 --spec-draft-n-ubatch 512
  --no-spec-draft-backend-sampling)  # backend draft sampling garbles the second sequence of a shared draft batch
[ "$MMPROJ" = 1 ] && ARGS+=(--mmproj "$MMP")
echo "$BIN ${ARGS[*]}" > /content/res/serve_cmd.txt
cd "$(dirname "$BIN")"
rm -f /content/res/pin_result /content/res/pin_request
MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}" MALLOC_TRIM_THRESHOLD_="${MALLOC_TRIM_THRESHOLD_:-65536}" MALLOC_MMAP_THRESHOLD_="${MALLOC_MMAP_THRESHOLD_:-131072}" \
  LD_PRELOAD=/content/vm/libpin.so LD_LIBRARY_PATH="$LLAMA_LD" setsid nohup "$BIN" "${ARGS[@]}" > /content/res/server.log 2>&1 < /dev/null &
echo $! > /content/res/server.pid
