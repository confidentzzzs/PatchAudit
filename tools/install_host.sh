#!/usr/bin/env bash
# Install the host toolchain (non-Docker path): Joern, CodeQL + query packs, and a Semgrep venv.
# Skips components that already exist.
# Requires: a JDK 21 on PATH (for Joern + CodeQL Java), python3, git, curl, unzip, tar.
#
#   tools/install_host.sh [PREFIX]        # PREFIX defaults to ~/.patchaudit
#
# Afterwards, `source <PREFIX>/env.sh` (printed at the end) exports JOERN / CODEQL / SEMGREP / JAVA_HOME.
set -euo pipefail
JOERN_VERSION=4.0.614
CODEQL_VERSION=2.26.4
SEMGREP_VERSION=1.175.0
PREFIX="${1:-$HOME/.patchaudit}"
mkdir -p "$PREFIX"

need(){ command -v "$1" >/dev/null 2>&1 || { echo "MISSING prerequisite: $1"; exit 1; }; }
for c in java python3 git curl unzip tar; do need "$c"; done
JV=$(java -version 2>&1 | grep -oE 'version "([0-9]+)' | grep -oE '[0-9]+' | head -1)
[ "${JV:-0}" -ge 21 ] || echo "WARN: JDK $JV found; Joern/CodeQL want JDK 21."

# --- Joern -----------------------------------------------------------------------------------
if [ ! -x "$PREFIX/joern/joern-cli/joern" ]; then
  echo "== Joern $JOERN_VERSION"
  curl -fsSL -o "$PREFIX/joern.zip" \
    "https://github.com/joernio/joern/releases/download/v${JOERN_VERSION}/joern-cli-linux-x86_64.zip"
  ( cd "$PREFIX" && rm -rf joern && mkdir joern && unzip -q ../joern.zip -d joern 2>/dev/null || unzip -q "$PREFIX/joern.zip" -d "$PREFIX/joern" )
  rm -f "$PREFIX/joern.zip"
else echo "== Joern present"; fi

# --- CodeQL + query packs --------------------------------------------------------------------
if [ ! -x "$PREFIX/codeql/codeql/codeql" ]; then
  echo "== CodeQL $CODEQL_VERSION"
  curl -fsSL -o "$PREFIX/codeql.zip" \
    "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip"
  ( cd "$PREFIX" && rm -rf codeql && mkdir codeql && unzip -q "$PREFIX/codeql.zip" -d codeql )
  rm -f "$PREFIX/codeql.zip"
else echo "== CodeQL present"; fi
echo "== CodeQL query packs (python/java/cpp)"
"$PREFIX/codeql/codeql/codeql" pack download codeql/python-queries codeql/java-queries codeql/cpp-queries

# --- Semgrep venv ----------------------------------------------------------------------------
if [ ! -x "$PREFIX/venv/bin/semgrep" ]; then
  echo "== Semgrep $SEMGREP_VERSION (venv)"
  python3 -m venv "$PREFIX/venv"
  "$PREFIX/venv/bin/pip" install --quiet --upgrade pip
  "$PREFIX/venv/bin/pip" install --quiet "semgrep==${SEMGREP_VERSION}"
else echo "== Semgrep venv present"; fi

# --- env.sh ----------------------------------------------------------------------------------
cat > "$PREFIX/env.sh" <<EOF
# source this before running tools/run_case.sh on the host
export JAVA_HOME="\${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")}"
export JOERN="$PREFIX/joern/joern-cli/joern"
export CODEQL="$PREFIX/codeql/codeql/codeql"
export SEMGREP="$PREFIX/venv/bin/semgrep"
export PY="\${PY:-python3}"
export PATH="$PREFIX/joern/joern-cli:$PREFIX/codeql/codeql:$PREFIX/venv/bin:\$PATH"
EOF

echo
echo "Done. Versions:"
"$PREFIX/joern/joern-cli/joern" --version 2>/dev/null | tail -1
echo "codeql $("$PREFIX/codeql/codeql/codeql" version --format=terse 2>/dev/null)"
echo "semgrep $("$PREFIX/venv/bin/semgrep" --version 2>/dev/null | tail -1)"
echo
echo "Next:  source $PREFIX/env.sh   then   tools/run_case.sh <case_dir> <stage>"
