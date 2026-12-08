#!/usr/bin/env bash
# Start the two local code-search MCP servers as standalone streamable-http services. The agent connects
# to them by URL when MCP_FUNC_URL / MCP_VAR_URL are exported (printed at the end); otherwise it spawns
# them itself over stdio.
#
#   tools/agent/start_mcp_servers.sh [start|stop|status]
#
# Env (override as needed):
#   VENV            python venv with the mcp deps          (default <artifact>/.venv-agent)
#   BASE_REPOS_PATH root holding <author>/<repo>           (default <artifact>/repos)
#   COMMITS_JSON    commit->repo map                 (default tools/agent/commits_global.json)
#   FUNC_PORT/VAR_PORT                              (default 8901 / 8902)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VENV=${VENV:-$HERE/../../.venv-agent}
PY="$VENV/bin/python3"
BASE_REPOS_PATH=${BASE_REPOS_PATH:-$HERE/../../repos}
COMMITS_JSON=${COMMITS_JSON:-$HERE/commits_global.json}
FUNC_PORT=${FUNC_PORT:-8901}; VAR_PORT=${VAR_PORT:-8902}
FUNC_LOG=/tmp/mcp_func.log; VAR_LOG=/tmp/mcp_var.log
FUNC_PID=/tmp/mcp_func.pid; VAR_PID=/tmp/mcp_var.pid

start_one(){  # $1=script $2=port $3=log $4=pidfile $5=name
  MCP_TRANSPORT=streamable-http FASTMCP_HOST=127.0.0.1 FASTMCP_PORT="$2" \
  BASE_REPOS_PATH="$BASE_REPOS_PATH" COMMITS_JSON_PATH="$COMMITS_JSON" \
    setsid nohup "$PY" "$HERE/$1" >"$3" 2>&1 </dev/null &
  echo $! >"$4"; echo "  started $5 (pid $(cat $4), port $2, log $3)"
}
case "${1:-start}" in
  start)
    [ -x "$PY" ] || { echo "no venv python at $PY (create .venv-agent, pip install -r requirements.txt)"; exit 1; }
    [ -f "$COMMITS_JSON" ] || { echo "no commits map at $COMMITS_JSON"; exit 1; }
    echo "BASE_REPOS_PATH=$BASE_REPOS_PATH  COMMITS_JSON=$COMMITS_JSON"
    start_one extract_function_mcp.py "$FUNC_PORT" "$FUNC_LOG" "$FUNC_PID" "Function_Extractor"
    start_one extract_var_mcp.py      "$VAR_PORT"  "$VAR_LOG"  "$VAR_PID"  "Variable_Searcher"
    echo "waiting for servers to come up ..."
    for i in $(seq 1 30); do
      curl -sf "http://127.0.0.1:${FUNC_PORT}/mcp" -H 'Accept: text/event-stream' -o /dev/null 2>/dev/null && \
      curl -sf "http://127.0.0.1:${VAR_PORT}/mcp"  -H 'Accept: text/event-stream' -o /dev/null 2>/dev/null && break
      grep -qiE "error|traceback" "$FUNC_LOG" "$VAR_LOG" 2>/dev/null && { echo "server error:"; tail -8 "$FUNC_LOG" "$VAR_LOG"; exit 1; }
      sleep 1
    done
    echo ""
    echo "MCP servers up. Export these so the agent CONNECTS instead of spawning:"
    echo "  export MCP_FUNC_URL=http://127.0.0.1:${FUNC_PORT}/mcp"
    echo "  export MCP_VAR_URL=http://127.0.0.1:${VAR_PORT}/mcp"
    ;;
  stop)   for p in "$FUNC_PID" "$VAR_PID"; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null && rm -f "$p"; done; echo "stopped"; ;;
  status) for p in "$FUNC_PID" "$VAR_PID"; do [ -f "$p" ] && ps -p "$(cat "$p")" >/dev/null 2>&1 && echo "up: pid $(cat "$p")" || echo "down"; done; ;;
  *) echo "usage: $0 {start|stop|status}"; exit 2 ;;
esac
