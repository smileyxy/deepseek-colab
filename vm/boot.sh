#!/bin/bash
# Cold start on a Colab G4: weights into RAM, llama.cpp built/restored, server up, VRAM copies freed, Engram filled,
# then gate.py opens port 18080 and vm_watchdog.py arms the autonomous dead-man's switch.
# Supports MODEL_GEN=1214|1017 and ENGRAM_MODE=full|compact|lite.
set -uo pipefail
: "${CTX:?} ${UBATCH:?} ${MOE_CACHE_MIB:?} ${DYN:?} ${MMPROJ:?}"
export TZ=Asia/Shanghai
export RUNG=IQ2_XXS PORT=18081 DRAFT=${DRAFT:-1} UNCENSOR=${UNCENSOR:-1} WORKERS=${WORKERS:-64}
export MODEL_GEN=${MODEL_GEN:-1214} ENGRAM_MODE=${ENGRAM_MODE:-full}
export IDLE_MIN=${IDLE_MIN:-10} MAX_HOURS=${MAX_HOURS:-6} HOST_HEARTBEAT_TIMEOUT_S=${HOST_HEARTBEAT_TIMEOUT_S:-900}
export LLAMA_DSV41_CED=1 LLAMA_DSV41_CED_SPEC=1
export PIN=1 PIN_MAPPED=1 CACHE_RAM=${CACHE_RAM:-0} CTX_CHECKPOINTS=${CTX_CHECKPOINTS:-2} LLAMA_MOE_PAD_ZERO=1 LLAMA_MOE_CACHE_PIN_PREFILL=1 LLAMA_MOE_CACHE_DYN=$DYN
export LLAMA_MOE_CACHE_PROFILE=/content/vm/profile-$RUNG.txt LLAMA_MOE_CACHE_RESIDENT=/content/res/resident.txt
export CPU_RE=$(python3 -c "print(r'blk\.(%s)\.ffn_(up|gate|down)_exps\.weight=CPU' % '|'.join(map(str, range(40))))")
[ -s /content/secrets/hf_hdr ] && export HF_HDR=/content/secrets/hf_hdr

M=/mnt/ram/m; R=/content/res; V=/content/vm
mkdir -p "$R" /mnt/ram /content/model /content/llama
rm -f "$R/resident.txt" "$R/READY" "$R/activity.json" "$R/timeline.txt" "$R/build.txt"
date +%s > "$R/host_heartbeat"
eval "$(python3 "$V/models.py" env "$MODEL_GEN" "$UNCENSOR" "$ENGRAM_MODE")"

T0=$(date +%s)
st() { echo "$(( $(date +%s) - T0 ))s $(date +%T) $*" >> "$R/timeline.txt"; }
seen() { grep -qE "$1" "$R/timeline.txt"; }
hdr() { echo "Authorization: Bearer $(cat /content/secrets/key)"; }

st "boot start gen=$MODEL_GEN engram=$ENGRAM_MODE($ENGRAM_QUANT) ctx=$CTX ubatch=$UBATCH cache=$MOE_CACHE_MIB dyn=$DYN images=$MMPROJ draft=$DRAFT uncensored=$UNCENSOR"
mountpoint -q /mnt/ram || mount -t tmpfs -o size=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1000000 - 6 ))G tmpfs /mnt/ram
mkdir -p "$M"

fetch() {  # $1 = backbone|engram|draft
  python3 "$V/jobs.py" "$1" "$M" "$R/j_$1.json" >> "$R/fetch.log" 2>&1 && python3 "$V/pfetch.py" "$R/j_$1.json" --workers "$WORKERS" --chunk-mb 64 --tag "$1" --log "$R/fetch.log"
}

{ bash "$V/build.sh" > "$R/llama.log" 2>&1 && { grep -q "restored from cache" "$R/build.txt" 2>/dev/null && st "llama.cpp built (cache hit)" || st "llama.cpp built"; } || st "llama.cpp build FAILED"; } &
if [ "$NEEDS_SPLICE" = 1 ]; then
  { python3 -I "$V/mkpatch.py" /content/patch > "$R/patch.log" 2>&1 && st "uncensor patch fetched" || st "uncensor patch FAILED"; } &
elif [ "$UNCENSOR" = 1 ]; then
  st "uncensor patch fetched (pre-merged in 1214 shards)"
fi
[ "$MMPROJ" = 1 ] && { MMPROJ_FETCH_ONLY=1 timeout 300 bash "$V/serve.sh" > "$R/mmproj.log" 2>&1 && st "image encoder fetched" || st "image encoder FAILED"; } &
{ fetch backbone && st "backbone fetched" || st "backbone FAILED"; } &
[ "$DRAFT" = 1 ] && { fetch draft && sha256sum "$M/dspark.gguf" | grep -q "^$DRAFT_SHA" && st "draft fetched" || st "draft FAILED"; } &
wait
seen FAILED && { st "fetch FAILED, stopping"; exit 1; }

( for k in $(seq 1 900); do [ -f "$R/READY" ] && exit 0; a=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
    [ "$a" -lt 1200 ] && { for p in $(pgrep -f "[p]fetch.py"); do kill "$p"; done; st "GUARD: ${a} MiB RAM available, fetch stopped FAILED"; exit 0; }; sleep 2; done ) &

# Symlink backbone shards and prepare sparse Engram shard at model-specific index (3/7 for 1214, 6/6 for 1017)
for i in $BACKBONE_INDICES; do
  fn=$(printf '%s-%05d-of-%05d.gguf' "$PREFIX" "$i" "$TOTAL_SHARDS")
  ln -sf "$M/$fn" "/content/model/$fn"
done
ln -sf "$M/$ENGRAM_LOCAL_NAME" "/content/model/$ENGRAM_LINK_NAME"
python3 -I -c "import os; f=os.open('$M/$ENGRAM_LOCAL_NAME', os.O_WRONLY|os.O_CREAT, 0o644); os.ftruncate(f, $ENGRAM_SIZE); os.close(f)"
for k in 1 2 3 4 5; do  # sparse Engram needs its real header before server starts; body is filled after punching
  curl -sfL --retry 3 ${HF_HDR:+-H @$HF_HDR} -r 0-1048575 -o "$R/engram_head.bin" "$ENGRAM_URL" && [ "$(wc -c < "$R/engram_head.bin" 2>/dev/null || echo 0)" -eq 1048576 ] && [ "$(head -c 4 "$R/engram_head.bin")" = GGUF ] && break
  sleep 3
done
[ "$(wc -c < "$R/engram_head.bin" 2>/dev/null || echo 0)" -eq 1048576 ] && [ "$(head -c 4 "$R/engram_head.bin" 2>/dev/null)" = GGUF ] || { st "engram header FAILED"; exit 1; }
dd if="$R/engram_head.bin" of="$M/$ENGRAM_LOCAL_NAME" conv=notrunc status=none
python3 -I "$V/checksizes.py" /content/model > "$R/sizes.txt" 2>&1 && st "sizes ok" || { st "sizes FAILED"; exit 1; }

if [ "$NEEDS_SPLICE" = 1 ]; then
  python3 -I "$V/applypatch.py" /content/model /content/patch >> "$R/patch.log" 2>&1 && st "uncensored tensors applied" || { st "patch apply FAILED"; exit 1; }
fi

bash "$V/serve.sh"
st "server started"
for k in $(seq 1 900); do
  curl -sf -o /dev/null -H "$(hdr)" "http://127.0.0.1:$PORT/health" && { st "healthy"; break; }
  [ -d "/proc/$(cat "$R/server.pid")" ] || { st "server died"; exit 1; }
  sleep 1
done
VRAM=$(nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits | head -1)
grep -E "model buffer size|KV buffer size|compute buffer size|MoE cache" "$R/server.log" > "$R/buffers.txt"
# Punching a tensor still read from RAM would zero live weights; confirm GPU load first.
if [ "$VRAM" -lt 60000 ] || ! grep -q "CUDA0 model buffer size" "$R/buffers.txt"; then st "GUARD: VRAM ${VRAM} MiB, no CUDA model buffer FAILED"; exit 1; fi
[ -s "$R/resident.txt" ] && grep -q "prefilled" "$R/server.log" || { st "GUARD: no resident expert list FAILED"; exit 1; }

PUNCH_FILES=""
for i in $PUNCH_INDICES; do
  fn=$(printf '%s-%05d-of-%05d.gguf' "$PREFIX" "$i" "$TOTAL_SHARDS")
  PUNCH_FILES="$PUNCH_FILES $M/$fn"
done
# shellcheck disable=SC2086
python3 -I "$V/punch.py" "$CPU_RE" $PUNCH_FILES > "$R/punch.txt" 2>&1 && st "punched $(cat "$R/punch.txt"), VRAM ${VRAM} MiB" || { st "punch FAILED"; exit 1; }
# shellcheck disable=SC2086
python3 "$V/punch.py" --experts "$R/resident.txt" $PUNCH_FILES > "$R/punch_res.txt" 2>&1 && st "$(cat "$R/punch_res.txt")" || { st "resident punch FAILED"; exit 1; }
if [ "$DRAFT" = 1 ] && [ "$(grep -c 'CUDA0 model buffer size' "$R/buffers.txt")" -ge 2 ]; then
  python3 -I "$V/punch.py" 'NO_CPU_TENSOR=CPU' "$M/dspark.gguf" > "$R/punch_draft.txt" 2>&1 && st "draft punched $(cat "$R/punch_draft.txt")"
fi
# shellcheck disable=SC2086
python3 "$V/punch.py" --pin-cold "$R/pin_request.tmp" "$R/resident.txt" $PUNCH_FILES > "$R/pin.txt" 2>&1 && mv "$R/pin_request.tmp" "$R/pin_request"
for k in $(seq 1 600); do grep -q DONE "$R/pin_result" 2>/dev/null && break; sleep 1; done
st "pin: $(tail -1 "$R/pin_result" 2>/dev/null)"

if [ "$ENGRAM_FETCH_BODY" = 1 ]; then
  fetch engram && st "engram done ($ENGRAM_QUANT ${ENGRAM_GB} GB)" || { st "engram FAILED"; exit 1; }
else
  st "engram done (lite sparse header mode)"
fi
free -b > "$R/free_after_engram.txt"
AVAIL_GIB=$(awk '/MemAvailable/{printf "%.2f", $2/1048576}' /proc/meminfo 2>/dev/null || echo "?")
st "ram after engram: avail=${AVAIL_GIB} GiB (cache_ram=${CACHE_RAM} ctx_cp=${CTX_CHECKPOINTS})"
touch "$R/READY"

curl -sf -H "$(hdr)" "http://127.0.0.1:$PORT/v1/chat/completions" -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"Say OK."}],"max_tokens":8,"reasoning_effort":"low"}' > "$R/warmup.json" && st "first token (warmup done)" || { st "warmup FAILED"; exit 1; }

setsid nohup python3 "$V/gate.py" 18080 "$PORT" > "$R/gate.log" 2>&1 < /dev/null &
echo $! > "$R/gate.pid"
for k in $(seq 1 50); do grep -q "gate open" "$R/gate.log" 2>/dev/null && break; sleep 0.1; done
grep -q "gate open" "$R/gate.log" && st "gate open 18080" || { st "gate FAILED"; exit 1; }

if [ -f "$V/vm_watchdog.py" ]; then
  setsid nohup python3 "$V/vm_watchdog.py" > "$R/vm_watchdog.log" 2>&1 < /dev/null &
  echo $! > "$R/vm_watchdog.pid"
  st "vm watchdog armed (idle=${IDLE_MIN}m max=${MAX_HOURS}h)"
fi
