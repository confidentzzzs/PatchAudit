#!/usr/bin/env bash
# Start the vLLM OpenAI-compatible server (base model + the two LoRA adapters) inside Docker.
#
#   tools/vllm_server.sh [start|stop|logs|status]
#
# Default: base Qwen/Qwen3-14B (downloaded from HuggingFace on first start) plus the adapters served as model
# names "phase1" (models/phase1_lora) and "phase2" (models/phase2_lora) on one port.
#
# Environment (all optional):
#   VLLM_IMAGE      docker image                  (default vllm/vllm-openai:v0.8.5.post1)
#   MODEL           HF model id or local dir      (default Qwen/Qwen3-14B)
#   ADAPTER         Phase-2 LoRA adapter dir      (default <repo>/models/phase2_lora; served as "phase2"; ADAPTER= disables)
#   PHASE1_ADAPTER  Phase-1 LoRA adapter dir      (default <repo>/models/phase1_lora; served as "phase1"; PHASE1_ADAPTER= disables)
#                   Adapters attach to the base model only; with MODEL pointing at merged Phase-2 weights
#                   (a dir named *merged*, see tools/get_model.sh) "phase2" is served alone and the pipeline
#                   must run with --no-phase1.
#   HF_CACHE        host HF cache dir             (default ~/.cache/huggingface)
#   HF_OFFLINE      1 = no downloads              (default 0)
#   GPU_ARGS        docker GPU flag               (default: "--device nvidia.com/gpu=all" if CDI is set up, else "--gpus all")
#   PORT/TP/MAX_LEN/GPU_UTIL                      (defaults 8000 / 2 / 32768 / 0.90)
#                   bf16 needs 2 x 24 GB GPUs (TP=2) or one >= 48 GB GPU (TP=1).
#                   MAX_LEN must stay >= 32768 (Phase-2 agent prompt plus completion).
#   EXTRA_ARGS      appended to the vllm command
#   DOCKER=0        run `vllm serve` from a host install (pip install vllm) instead of the docker image
set -euo pipefail
NAME=patchaudit-vllm
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VLLM_IMAGE=${VLLM_IMAGE:-vllm/vllm-openai:v0.8.5.post1}
MODEL=${MODEL:-Qwen/Qwen3-14B}
ADAPTER=${ADAPTER-$ROOT/models/phase2_lora}
PHASE1_ADAPTER=${PHASE1_ADAPTER-$ROOT/models/phase1_lora}
HF_CACHE=${HF_CACHE:-$HOME/.cache/huggingface}
PORT=${PORT:-8000}; TP=${TP:-2}; MAX_LEN=${MAX_LEN:-32768}; GPU_UTIL=${GPU_UTIL:-0.90}
EXTRA_ARGS=${EXTRA_ARGS:-}

# GPU flag: CDI when configured, else --gpus all
if [ -z "${GPU_ARGS:-}" ]; then
  if command -v nvidia-ctk >/dev/null 2>&1 && nvidia-ctk cdi list 2>/dev/null | grep -q 'nvidia.com/gpu'; then
    GPU_ARGS="--device nvidia.com/gpu=all"
  else
    GPU_ARGS="--gpus all"
  fi
fi
OFFLINE_ARGS=(); [ "${HF_OFFLINE:-0}" = "1" ] && OFFLINE_ARGS=(-e HF_HUB_OFFLINE=1 -e TRANSFORMERS_OFFLINE=1)
# mount a local MODEL dir at /model and the adapters at /lora/<name>
MOUNT_ARGS=(-v "${HF_CACHE}:/root/.cache/huggingface"); LORA_MODULES=(); SERVED=""
MODEL_ARG="$MODEL"
case "$MODEL" in
  /*|./*|../*) MODEL_ARG=/model; MOUNT_ARGS+=(-v "$(readlink -f "$MODEL"):/model:ro") ;;
esac
DOCKER=${DOCKER:-1}
if [ -n "${ADAPTER:-}" ] && [ -f "$ADAPTER/adapter_config.json" ]; then
  MOUNT_ARGS+=(-v "$(cd "$ADAPTER" && pwd):/lora/phase2:ro"); SERVED="phase2"
  [ "$DOCKER" = 0 ] && LORA_MODULES+=(phase2="$(cd "$ADAPTER" && pwd)") || LORA_MODULES+=(phase2=/lora/phase2)
fi
if [ -n "${PHASE1_ADAPTER:-}" ] && [ -f "$PHASE1_ADAPTER/adapter_config.json" ]; then
  MOUNT_ARGS+=(-v "$(cd "$PHASE1_ADAPTER" && pwd):/lora/phase1:ro"); SERVED="${SERVED:+$SERVED,}phase1"
  [ "$DOCKER" = 0 ] && LORA_MODULES+=(phase1="$(cd "$PHASE1_ADAPTER" && pwd)") || LORA_MODULES+=(phase1=/lora/phase1)
fi
LORA_ARGS=(); NAME_ARGS=()
if [ ${#LORA_MODULES[@]} -gt 0 ]; then
  LORA_ARGS=(--enable-lora --lora-modules "${LORA_MODULES[@]}" --max-lora-rank 32 --max-loras 2)
fi
[ "$DOCKER" = 0 ] && MODEL_ARG="$MODEL"
# merged weights (dir named *merged*): serve as "phase2" without adapters
case "$(basename "$MODEL")" in
  *merged*) NAME_ARGS=(--served-model-name phase2); LORA_ARGS=()
            SERVED="phase2 only (merged weights; adapters not attachable -> Phase 1 unavailable, use --no-phase1)" ;;
esac

case "${1:-start}" in
  start)
    # fetch a local MODEL dir that is not present yet (tools/get_model.sh)
    case "$MODEL" in
      /*|./*|../*) if [ ! -e "$MODEL/config.json" ]; then
          echo "[vllm] $MODEL not present — fetching from HuggingFace ..."
          "$(dirname "${BASH_SOURCE[0]}")/get_model.sh" "$MODEL"
        fi ;;
    esac
    VLLM_ARGS=(--model "$MODEL_ARG" --tensor-parallel-size "$TP" --max-model-len "$MAX_LEN" --gpu-memory-utilization "$GPU_UTIL"
               --enable-reasoning --reasoning-parser deepseek_r1 "${LORA_ARGS[@]}" "${NAME_ARGS[@]}" $EXTRA_ARGS)
    if [ "$DOCKER" = 0 ]; then
      command -v vllm >/dev/null 2>&1 || { echo "vllm not on PATH (pip install vllm) — or unset DOCKER to use the image"; exit 1; }
      "$0" stop >/dev/null 2>&1 || true
      LOG=${LOG:-/tmp/patchaudit_vllm.log}
      setsid nohup vllm serve "$MODEL_ARG" "${VLLM_ARGS[@]:2}" --port "$PORT" >"$LOG" 2>&1 </dev/null &
      echo $! > /tmp/patchaudit_vllm.pid
      echo "started host vllm (pid $!, log $LOG, model=$MODEL, serves: ${SERVED:-$MODEL}, TP=$TP); waiting for /health ..."
      for i in $(seq 1 120); do
        if curl -sf "http://localhost:${PORT}/health" >/dev/null 2>&1; then echo "ready after ~$((i*5))s"; exit 0; fi
        kill -0 "$(cat /tmp/patchaudit_vllm.pid)" 2>/dev/null || { echo "vllm exited:"; tail -40 "$LOG"; exit 1; }
        sleep 5
      done
      echo "timed out; last log lines:"; tail -40 "$LOG"; exit 1
    fi
    # pull the image up front so the download shows progress
    docker image inspect "$VLLM_IMAGE" >/dev/null 2>&1 || {
      echo "[vllm] pulling $VLLM_IMAGE (~26 GB, one-time) ..."; docker pull "$VLLM_IMAGE"; }
    docker rm -f $NAME >/dev/null 2>&1 || true
    docker run -d --name $NAME \
      $GPU_ARGS \
      --shm-size=16g \
      -p ${PORT}:8000 \
      "${MOUNT_ARGS[@]}" \
      "${OFFLINE_ARGS[@]}" \
      "$VLLM_IMAGE" \
      "${VLLM_ARGS[@]}"
    echo "started $NAME ($VLLM_IMAGE, model=$MODEL, serves: ${SERVED:-$MODEL}, GPU_ARGS='$GPU_ARGS', TP=$TP); waiting for /health ..."
    for i in $(seq 1 120); do
      if curl -sf "http://localhost:${PORT}/health" >/dev/null 2>&1; then echo "ready after ~$((i*5))s"; exit 0; fi
      if ! docker ps -q -f name=$NAME | grep -q .; then echo "container exited:"; docker logs --tail 40 $NAME; exit 1; fi
      sleep 5
    done
    echo "timed out; last log lines:"; docker logs --tail 40 $NAME; exit 1 ;;
  stop)   if [ "$DOCKER" = 0 ]; then [ -f /tmp/patchaudit_vllm.pid ] && kill "$(cat /tmp/patchaudit_vllm.pid)" 2>/dev/null; rm -f /tmp/patchaudit_vllm.pid
          else docker rm -f $NAME; fi ;;
  logs)   if [ "$DOCKER" = 0 ]; then tail -n "${2:-80}" -f "${LOG:-/tmp/patchaudit_vllm.log}"; else docker logs --tail "${2:-80}" -f $NAME; fi ;;
  status) [ "$DOCKER" = 0 ] || docker ps -f name=$NAME; curl -s "http://localhost:${PORT}/v1/models" | python3 -m json.tool 2>/dev/null | head -20 ;;
  *) echo "usage: $0 [start|stop|logs|status]"; exit 2 ;;
esac
