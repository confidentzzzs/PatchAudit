#!/usr/bin/env bash
# Check dependencies and runtime services; reports what is missing.
# Works on the host (after tools/install_host.sh + source env.sh) or inside the analysis container.
#
#   tools/check_env.sh                 # check the analysis toolchain
#   tools/check_env.sh --full          # also check GPU, the vLLM server, and the GPT-5 judge key
#
# Exit code is non-zero if any required check fails.
set -uo pipefail
FULL=0; [ "${1:-}" = "--full" ] && FULL=1
PY="${PY:-python3}"; JOERN="${JOERN:-joern}"; CODEQL="${CODEQL:-codeql}"; SEMGREP="${SEMGREP:-semgrep}"
ok=0; bad=0
pass(){ printf "  \033[32mOK\033[0m   %s\n" "$1"; ok=$((ok+1)); }
fail(){ printf "  \033[31mMISS\033[0m %s\n" "$1"; bad=$((bad+1)); }
warn(){ printf "  \033[33mWARN\033[0m %s\n" "$1"; }

echo "== analysis toolchain =="
v=$("$PY" --version 2>&1); "$PY" -c 'import sys;sys.exit(0 if sys.version_info>=(3,9) else 1)' 2>/dev/null && pass "python ($v)" || fail "python >=3.9 ($v)"
"$PY" -c 'import ssl' 2>/dev/null && pass "python ssl module (needed for the judge API)" || fail "python ssl module missing"
v=$(java -version 2>&1 | head -1); echo "$v" | grep -qE '"2[1-9]' && pass "java ($v)" || warn "JDK 21 expected ($v)"
v=$("$JOERN" --version 2>/dev/null | tail -1); [ -n "$v" ] && pass "joern ($JOERN)" || fail "joern not runnable ($JOERN)"
v=$("$CODEQL" version --format=terse 2>/dev/null); [ -n "$v" ] && pass "codeql $v ($CODEQL)" || fail "codeql not runnable ($CODEQL)"
if [ -n "$v" ]; then
  PKGDIR="${CODEQL_PACKAGES:-$HOME/.codeql/packages}/codeql"
  for p in python java cpp; do [ -d "$PKGDIR/$p-queries" ] && pass "codeql pack: $p-queries" || fail "codeql pack: $p-queries (run: $CODEQL pack download codeql/$p-queries)"; done
fi
v=$("$SEMGREP" --version 2>/dev/null | tail -1); [ -n "$v" ] && pass "semgrep $v ($SEMGREP)" || fail "semgrep not runnable ($SEMGREP)"
for c in git tar unzip curl; do command -v "$c" >/dev/null 2>&1 && pass "$c" || fail "$c"; done

if [ "$FULL" = 1 ]; then
  echo "== runtime (agent + judge) =="
  if command -v nvidia-smi >/dev/null 2>&1; then
    gpu=$(nvidia-smi --query-gpu=count,driver_version,memory.total --format=csv,noheader 2>/dev/null | head -1)
    pass "nvidia-smi ($gpu)"
    drv=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1 | cut -d. -f1)
    [ "${drv:-0}" -ge 550 ] && pass "driver >=550 (vLLM v0.8.5 / CUDA 12.4)" || warn "driver $drv < 550: pin an older vLLM image or upgrade"
  else fail "nvidia-smi (GPU needed for the Qwen3-14B agent)"; fi
  M="${HF_CACHE:-$HOME/.cache/huggingface}/hub/models--Qwen--Qwen3-14B"
  [ -d "$M" ] && pass "Qwen3-14B weights cached ($(du -shL "$M" 2>/dev/null|cut -f1))" || fail "Qwen3-14B not in HF cache — see README Setup: tools/get_model.sh base"
  url="${VLLM_BASE_URL:-http://localhost:8000/v1}"; h="${url%/v1}/health"
  curl -sf "$h" >/dev/null 2>&1 && pass "vLLM server up ($url)" || warn "vLLM server not reachable at $url (start it: tools/vllm_server.sh start)"
  [ -n "${OPENAI_API_KEY:-}" ] && pass "OPENAI_API_KEY set (GPT-5 judge)" || warn "OPENAI_API_KEY unset (needed for the Phase-3 GPT-5 judge)"
fi

echo
echo "$ok OK, $bad missing."
[ "$bad" -eq 0 ]
