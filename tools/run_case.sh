#!/usr/bin/env bash
# PatchAudit — run the pipeline for one case directory.
#
#   tools/run_case.sh <case_dir> [stage]
#
# stage (optional) runs a single stage; default runs the whole chain in order:
#   extract      diffs, changed-line ranges, per-commit snapshots, input_commits.json
#   slice        CPGs + forward slices for the C1/Ci snapshots                      (needs Joern)
#   scope        slice intersection (Intent Scope) + Phase-2 prompts -> result/prompts_v3.jsonl
#   static       CodeQL + Semgrep on the C1/C2 snapshots                            (needs CodeQL + Semgrep)
#   verdict      static/static_verdict.<cfg>.json from the static outputs
#   loop         Phase 1 -> Phase 2 -> Phase 3 (tools/agent/run_agent.py; AGENT_MODE=refine runs the single-prompt
#                Phase-2 variant tools/refine_loop.py instead)
#   agent        same as loop with AGENT_MODE=planning
#   analyze      extract+slice+scope+static+verdict (no model server / API key needed)
#   all          every stage above, in order
#
# Env: PY (python), JOERN, JAVA_HOME, CODEQL, SEMGREP, VLLM_BASE_URL, JUDGE_BACKEND, JUDGE_MODEL,
#      MAXDEPTH (default 3), OPENAI_API_KEY (GPT-5 judge).
#      AGENT_MODEL (served Phase-2 model, default phase2), PHASE1_MODEL (served Phase-1 classifier, default phase1),
#      PHASE1_CONF_THRESHOLD (default 0.85).
#      AGENT_MODE (planning|refine, default planning), AGENT_VENV (default .venv-agent); MCP tools for the agent:
#      MCP_FUNC_URL/MCP_VAR_URL (connect to standalone servers) else spawned; REPO_PATH/BASE_REPOS_PATH +
#      COMMITS_JSON_PATH resolve repos (tools/agent/function_code_examples/ caches the shipped examples' functions).
#      SKIP_STATIC=1 skips the static stage; FORCE_STATIC=1 re-runs it even if a verdict file exists.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ $# -eq 0 ] || [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \?//'
  echo; echo "Shipped examples: /patchaudit/examples/case_CVE-2021-31542  /patchaudit/examples/case_CVE-2026-44889"
  echo "Benchmark (Tables 2/3): python3 /patchaudit/tools/run_benchmark.py"
  exit 0
fi
CASE="$(cd "$1" && pwd)"; STAGE="${2:-all}"
PY="${PY:-python3}"; JOERN="${JOERN:-$HOME/joern/joern-cli/joern}"; MAXDEPTH="${MAXDEPTH:-3}"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}"

# Let git read a host-owned bind-mounted repo when the container runs as root (avoids "dubious ownership" exit 128).
git config --global --add safe.directory '*' 2>/dev/null || true

# Env vars -> CLI args for the loop; CLI args passed after the stage come first and override these.
AGENT_ARGS=(--model "${AGENT_MODEL:-phase2}" --phase1-model "${PHASE1_MODEL:-phase1}")
[ -n "${VLLM_BASE_URL:-}" ] && AGENT_ARGS+=(--base-url "$VLLM_BASE_URL")
[ -n "${JUDGE_BACKEND:-}" ] && AGENT_ARGS+=(--judge-backend "$JUDGE_BACKEND")
[ -n "${JUDGE_MODEL:-}"   ] && AGENT_ARGS+=(--judge-model "$JUDGE_MODEL")

run_extract(){ "$PY" "$HERE/extract.py"       --case "$CASE"; }
run_scope(){   "$PY" "$HERE/intent_scope.py"  --case "$CASE"; }
run_verdict(){ "$PY" "$HERE/static_verdict.py" --case "$CASE"; }
run_static(){  "$PY" "$HERE/static_scan.py"   --case "$CASE" "${@:2}"; }
# AGENT_MODE=planning (default): tools/agent/run_agent.py with the agent venv; AGENT_MODE=refine: tools/refine_loop.py.
AGENT_VENV="${AGENT_VENV:-$(dirname "$HERE")/.venv-agent}"
run_loop(){
  if [ "${AGENT_MODE:-planning}" != "refine" ]; then
    local apy="$AGENT_VENV/bin/python3"; [ -x "$apy" ] || apy="$PY"
    "$apy" "$HERE/agent/run_agent.py" --case "$CASE" "${@:2}" "${AGENT_ARGS[@]}"
  else
    "$PY" "$HERE/refine_loop.py" --case "$CASE" "${@:2}" "${AGENT_ARGS[@]}"
  fi
}
# Reuse an existing static_verdict.<cfg>.json unless FORCE_STATIC=1.
run_static_stage(){
  local vj="$CASE/static/static_verdict.${SEMGREP_CFG:-auto}.json"
  if [ "${FORCE_STATIC:-0}" != "1" ] && [ -f "$vj" ]; then
    echo "  using existing static verdict ($vj) — set FORCE_STATIC=1 to re-run"; return 0
  fi
  run_static "$@" && run_verdict
}
run_slice(){
  "$PY" "$HERE/slice_prepare.py" --case "$CASE"
  ( cd "$CASE" && "$JOERN" --script "$HERE/slice3.sc" --param manifest="$CASE/manifest.json" --param maxDepth="$MAXDEPTH" )
}

case "$STAGE" in
  extract) run_extract ;;
  slice)   run_slice ;;
  scope)   run_scope ;;
  static)  run_static "$@" ;;
  verdict) run_verdict ;;
  loop)    run_loop "$@" ;;
  agent)   AGENT_MODE=planning run_loop "$@" ;;
  analyze)
    echo "== extract"; run_extract; echo "== slice"; run_slice; echo "== scope"; run_scope
    if [ "${SKIP_STATIC:-0}" != "1" ]; then echo "== static"; run_static_stage "$@" || echo "  static failed — continuing"; fi ;;
  all)
    echo "== [1/5] extract";  run_extract
    echo "== [2/5] slice";    run_slice
    echo "== [3/5] scope";    run_scope
    echo "== [4/5] static — reuses an existing verdict; SKIP_STATIC=1 to skip, FORCE_STATIC=1 to re-run"
    if [ "${SKIP_STATIC:-0}" != "1" ]; then run_static_stage "$@" || echo "  static stage failed — continuing"; fi
    echo "== [5/5] agent + judge loop";  run_loop "$@"
    ;;
  *) echo "unknown stage: $STAGE"; exit 2 ;;
esac
