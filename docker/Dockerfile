# PatchAudit analysis container (CPU): Joern, CodeQL, Semgrep and the Phase 1/2/3 pipeline (tools/run_case.sh).
# The LLM is served by the separate vLLM container; the Phase-3 judge calls an OpenAI-compatible API.
FROM eclipse-temurin:21-jdk-jammy

ARG JOERN_VERSION=4.0.614
ARG CODEQL_VERSION=2.26.4
ARG SEMGREP_VERSION=1.175.0
ARG CODEQL_PYTHON_PACK=1.8.9

ENV DEBIAN_FRONTEND=noninteractive \
    JAVA_HOME=/opt/java/openjdk \
    JOERN=/opt/joern/joern-cli/joern \
    CODEQL=/opt/codeql/codeql/codeql \
    SEMGREP=semgrep \
    PY=python3 \
    PATH=/opt/joern/joern-cli:/opt/codeql/codeql:$PATH

# --- OS packages + Python + Semgrep -----------------------------------------------------------
RUN apt-get update && apt-get install -y --no-install-recommends \
        git curl unzip ca-certificates tar \
        python3 python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && pip3 install --no-cache-dir "semgrep==${SEMGREP_VERSION}"

# --- Python deps of the Phase-2 agent (tools/agent) and the MCP code-search servers ----------------
RUN pip3 install --no-cache-dir \
        "langchain>=1.0" "langgraph>=1.0" "langchain-openai>=1.0" \
        "langchain-mcp-adapters>=0.3" "mcp>=1.0" "openai>=1.0" "requests>=2.28"

# --- Joern -----------------------------------------------------------------------------------
RUN mkdir -p /opt/joern && cd /opt/joern \
    && curl -fsSL -o joern-cli.zip \
        "https://github.com/joernio/joern/releases/download/v${JOERN_VERSION}/joern-cli-linux-x86_64.zip" \
    && unzip -q joern-cli.zip && rm joern-cli.zip

# --- CodeQL CLI + query packs ----------------------------------------------------------------
RUN mkdir -p /opt/codeql && cd /opt/codeql \
    && curl -fsSL -o codeql.zip \
        "https://github.com/github/codeql-cli-binaries/releases/download/v${CODEQL_VERSION}/codeql-linux64.zip" \
    && unzip -q codeql.zip && rm codeql.zip \
    && /opt/codeql/codeql/codeql pack download \
         codeql/python-queries codeql/java-queries codeql/cpp-queries

# --- deps of data/reproduce/ (figures & tables) ------------------------------------------------
RUN pip3 install --no-cache-dir matplotlib numpy pandas "huggingface_hub>=0.25"

# --- tools, data, examples, models -------------------------------------------------------------
WORKDIR /patchaudit
COPY tools /patchaudit/tools
COPY data /patchaudit/data
COPY examples /patchaudit/examples
COPY evaluation_reproduction /patchaudit/evaluation_reproduction
# models/ = the LoRA adapters phase1_lora and phase2_lora (merged weights are excluded via .dockerignore)
COPY models /patchaudit/models
COPY README.md /patchaudit/
COPY docker /patchaudit/docker
RUN chmod +x /patchaudit/tools/*.sh /patchaudit/tools/agent/*.sh

# Agent defaults: FUNCTION_CODE_DIR = pre-built function-index cache (built on demand from /repos for other cases),
# COMMITS_JSON_PATH = commit->repo map, BASE_REPOS_PATH = where repositories are mounted.
ENV AGENT_MODE=planning \
    FUNCTION_CODE_DIR=/patchaudit/tools/agent/function_code_examples \
    COMMITS_JSON_PATH=/patchaudit/tools/agent/commits_global.json \
    BASE_REPOS_PATH=/repos

# Cases and repositories are mounted at runtime (see README / docker-compose.yml):
#   docker run --rm -v $PWD/examples:/cases -v /path/to/repo:/repos/<repo> patchaudit-analysis /cases/case_X all
# case.json's repo_path must point at the mounted repo (e.g. /repos/<repo>). The Phase-2 MCP code-search tools
# are spawned by the agent itself; MCP_FUNC_URL/MCP_VAR_URL are only needed with the standalone compose services.
ENTRYPOINT ["/patchaudit/tools/run_case.sh"]
CMD ["--help"]
