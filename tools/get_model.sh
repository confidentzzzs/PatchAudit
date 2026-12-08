#!/usr/bin/env bash
# Pre-fetch model weights from HuggingFace (public repos, no token needed). Optional: the model server
# downloads the base model itself on first start.
#
#   tools/get_model.sh base               # base Qwen/Qwen3-14B (~28 GB) into the HF cache (HF_CACHE, default
#                                         #   ~/.cache/huggingface); served by tools/vllm_server.sh
#                                         #   with the adapters models/phase{1,2}_lora attached.
#   tools/get_model.sh [dest_dir]         # the merged 16-bit Phase-2 model (~28 GB; default dest
#                                         #   <repo>/models/phase2_lora_merged16). No adapter can be attached to
#                                         #   merged weights: this serves "phase2" only and the pipeline must run
#                                         #   with --no-phase1.
#
# Env: BASE_MODEL (default Qwen/Qwen3-14B), MODEL_REPO (HF repo of the merged Phase-2 model), HF_CACHE,
#      HF_TOKEN (only if MODEL_REPO is a private repo).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# pick a python that has huggingface_hub
PY=""
for c in python3 "$(dirname "$HERE")/.venv-agent/bin/python3"; do
  command -v "$c" >/dev/null 2>&1 || [ -x "$c" ] || continue
  "$c" -c "import huggingface_hub" >/dev/null 2>&1 && { PY="$c"; break; }
done
[ -n "$PY" ] || { echo "need huggingface_hub: pip install huggingface_hub"; exit 1; }

if [ "${1:-}" = "base" ]; then
  BASE="${BASE_MODEL:-Qwen/Qwen3-14B}"; export HF_HOME="${HF_CACHE:-$HOME/.cache/huggingface}"
  echo "downloading base model $BASE into the HF cache $HF_HOME (skips files already present)"
  "$PY" - "$BASE" <<'PYEOF'
import sys, os
from huggingface_hub import snapshot_download
print("done:", snapshot_download(repo_id=sys.argv[1], repo_type="model", token=os.environ.get("HF_TOKEN") or None))
PYEOF
  exit 0
fi

REPO="${MODEL_REPO:-zhcharyzhang/patchaudit-phase2}"
DEST="${1:-$(dirname "$HERE")/models/phase2_lora_merged16}"
if [ -f "$DEST/config.json" ]; then
  echo "model already present: $DEST"; exit 0
fi
echo "downloading merged Phase-2 model from public repo $REPO  ->  $DEST"
"$PY" - "$REPO" "$DEST" <<'PYEOF'
import sys, os
from huggingface_hub import snapshot_download
repo, dest = sys.argv[1], sys.argv[2]
snapshot_download(repo_id=repo, repo_type="model", local_dir=dest,
                  token=os.environ.get("HF_TOKEN") or None)
print("done:", dest)
PYEOF
