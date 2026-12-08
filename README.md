# PatchAudit Artifact

PatchAudit audits security patches. You give it a CVE's initial fix — commit `C1` — and a later commit `Ci`,
and it tells you whether `Ci` is a **future commit**: a later commit that had to keep fixing the same problem
because `C1` was **incomplete** (it left the vulnerability reachable) or **incorrect** (its own change
introduced a new defect). When such a future commit exists, `C1` was a *bad patch*. When even the latest fix
still leaves the hole open, the bug is a lingering, still-exploitable zero-day. Under the hood this is the
three-phase pipeline from Section 3 of the paper.

**Paper:** Zhengsong Zhang and Haipeng Cai. *PatchAudit: Uncovering Faulty Security Patches and Lingering
Zero-Days at Scale.* In Proceedings of the 2026 ACM SIGSAC Conference on Computer and Communications Security
(CCS '26), pages 955–969. https://doi.org/10.1145/3830454.3846785

This is the only README in the artifact. It is organized around the four evaluation goals — **Availability**,
**Functionality**, **Reusability**, and **Reproducibility** — after a one-time **Setup**; reference material
(running without Docker, troubleshooting) follows.

**Where everything is.** The complete artifact is archived on Zenodo — https://doi.org/10.5281/zenodo.23654079
(v1.0.2): the code, BadPatch-Bench, the fine-tuned adapters, the measurement-study data behind Sections 2 and 6,
the zero-day proofs-of-concept, our own evaluation run, and the pre-built analysis image. The GitHub repository
carries only the code and BadPatch-Bench; please cite the Zenodo record for the data, results and environment.

---

## Setup (one-time)

**What you need:**

| need | for | notes |
|---|---|---|
| Linux x86-64 | everything | tested on Ubuntu 24.04 |
| ~70–80 GB free disk | model + images + caches | base Qwen3-14B ~28 GB (HF cache), vLLM image ~26 GB, analysis image ~8 GB, other caches ~10 GB |
| GPU | the Phase-1 classifier + Phase-2 agent | **2 × ≥24 GB GPUs (or one ≥48 GB)** — the model is served in bf16 (Qwen3-14B weights ~28 GB plus the two adapters and the 32k KV cache). We do not ship a quantised mode: the paper's results were produced in bf16 and we have not validated the pipeline under quantisation. |
| Docker with GPU access | model server + analysis | NVIDIA CDI (rootless, see below) or the standard runtime (`--gpus all`); `vllm_server.sh` auto-detects. The model server can also run from a host `pip install vllm` (`DOCKER=0`), and the analysis from a host toolchain (`tools/install_host.sh`) — see *Run without Docker*. |
| `OPENAI_API_KEY` | the Phase-3 GPT-5 judge | required — the paper's results use GPT-5 as the verification judge |

**Three one-time downloads on the first run (~55 GB total, then cached).** Fetch them up front so nothing stalls
mid-run (each is skipped once present):

```bash
chmod +x tools/*.sh tools/agent/*.sh          # once, from the artifact root: a Hugging Face / Zenodo download does
                                              #   not preserve executable bits (the Docker image sets them itself)
docker pull vllm/vllm-openai:v0.8.5.post1     # the GPU model server (~26 GB, public — from Docker Hub)
tools/get_model.sh base                       # base Qwen/Qwen3-14B (~28 GB, public HF — no token); the two fine-tuned
                                              #   adapters ship in models/ and are attached to it at serve time
docker build -f docker/Dockerfile -t patchaudit-analysis:latest .   # the analysis image (~8 GB)
docker run --rm --entrypoint bash patchaudit-analysis:latest /patchaudit/tools/check_env.sh   # 13 OK, 0 missing
```

The analyzers (Joern/CodeQL/Semgrep) are baked into the analysis image, so there is nothing else to install.

**Start the model server** — one server on `:8000` serving both fine-tuned models: `phase1` (the Phase-1 textual-intent
classifier) and `phase2` (the Phase-2 agent), in bf16:

```bash
export OPENAI_API_KEY="<your key>"          # the Phase-3 judge (GPT-5)

# vLLM bf16, tensor-parallel over 2 GPUs (TP=1 for a single ≥48 GB GPU). Needs NVIDIA driver ≥ 550 / CUDA 12.4.
tools/vllm_server.sh start                  # base Qwen3-14B + models/phase1_lora + models/phase2_lora
```

The server keeps the 32k context window (`MAX_LEN=32768`): the Phase-2 prompt alone is 13-14k tokens plus a 4k
completion, so a 16k server fails with `maximum context length is 16384 tokens` on part of the pairs — do not lower
it. `vllm_server.sh` runs the vLLM image by default; `DOCKER=0 tools/vllm_server.sh start` uses a host
`pip install vllm` instead (same arguments), for machines where a second container is unwanted.

**Alternatively, with `docker compose`** (`docker/docker-compose.yml`, four services: `vllm`, the two standalone
MCP code-search servers `mcp-func` `:8901` / `mcp-var` `:8902`, and `analysis`):

```bash
docker compose -f docker/docker-compose.yml up -d vllm mcp-func mcp-var
OPENAI_API_KEY=sk-... docker compose -f docker/docker-compose.yml run --rm analysis /cases/case_CVE-2026-44889 all
```

Compose env knobs: `BASE_MODEL` (default `Qwen/Qwen3-14B`), `HF_CACHE`, `HF_OFFLINE=1` (never download), `TP`,
`MAX_LEN` (32768), `GPU_UTIL`, `PHASE1_MODEL` (`""` = Phase-1 ablation), `PHASE1_CONF_THRESHOLD` (0.85),
`REPOS_DIR`. On rootless Docker `docker compose` may not wire GPUs — start the
model with `tools/vllm_server.sh` instead and run the other services with `--network host` (the `docker run`
commands below do exactly that, so compose is never required).

---

## Availability

Everything the paper builds on is in this artifact: the source code, the fine-tuned models, the benchmark and
measurement-study data, the worked examples, and the zero-day proofs-of-concept. The fine-tuned model is also
published on a **public** HuggingFace repo (`zhcharyzhang/patchaudit-phase2`), so it can be pulled without
credentials.

| what | where | in the paper |
|---|---|---|
| The Phase 1–3 pipeline (source) | `tools/` | Section 3 |
| Analysis environment (pinned Joern / CodeQL / Semgrep) | `docker/` | Section 5 |
| Fine-tuned models (Phase-1 + Phase-2 adapters) | `models/` + public HF repo | Section 5.1 |
| **BadPatch-Bench** — the evaluation dataset | `data/badpatch_bench_*.jsonl` | Table 1 |
| End-to-end results of the test set + the scorer | `evaluation_reproduction/` | Tables 2, 3 |
| Measurement-study data + figure/table scripts | `data/reproduce/` | Figures 4–6, 12, 13; Tables 4–6 |
| The re-exploitation cases | `data/reproduce/reexploitation_cases.json` | Section 6, Figure 12 |
| Two worked examples | `examples/` | Figure 10 |
| The zero-day proofs-of-concept | `data/zero_day_pocs/` | Section 6 |

- **`tools/`** — the pipeline and its entry points: `run_case.sh` (one case), `run_benchmark.py` (the whole test
  set) and `vllm_server.sh` (the model server); `tools/agent/` is the Phase-2 agent.
- **`docker/`** — the `Dockerfile` of the analysis image and a `docker-compose.yml` wiring it to the model server.
- **`models/`** — the two LoRA adapters over `Qwen/Qwen3-14B` (`phase1_lora/`, `phase2_lora/`); the base model is
  downloaded on first start.
- **`data/badpatch_bench_*.jsonl`** — the benchmark, one `(C1, Ci)` pair per line, split into training and a
  project-disjoint test set; `cve_meta.json` and `repos.json` carry the CVE descriptions and repository pins the
  benchmark script needs.
- **`data/reproduce/`** — the measurement-study data and the scripts that regenerate the paper's figures and tables.
- **`data/zero_day_pocs/`** — one directory per zero-day with the exploit and a root-cause report (for verification
  and defensive research only).
- **`examples/`** — two ready-to-run cases, each a `case.json` plus an `expected/` reference output.
- **`evaluation_reproduction/`** — a complete `run_benchmark.py` run over the test set and the scorer that turns it
  into Tables 2/3.

---

## Functionality

To demonstrate that the artifact is functional, we reproduce the exact example the paper walks through in
**Figure 10** — the Django directory-traversal bad patch — end to end, from the raw commits to the final verdict.

The story the tool has to recover: `C1` (`0b79eb36`, "Tightened path & file name sanitation") adds a
`validate_file_name()` helper in `django/core/files/utils.py`, called from `django/db/models/fields/files.py`
*before* `upload_to()`, that rejects *any* path separator — an over-correction that also rejects the legitimate
relative paths `upload_to()` may produce. `C2` (`b5569996`, "Relaxed file name validation in FileField") is the
follow-up that narrows the guard to block only `..` and moves it after `upload_to()`. So `C2` is a future commit
and `C1` was a bad patch (incorrect).

```bash
git clone https://github.com/django/django repos/django
docker run --rm --network host -e OPENAI_API_KEY -e VLLM_BASE_URL=http://localhost:8000/v1 \
  -v "$PWD/examples:/cases" -v "$PWD/repos/django:/repos/django:ro" \
  patchaudit-analysis:latest /cases/case_CVE-2021-31542 all --stop-at-first-yes
```

The pipeline examines every code-touching commit between `C1` and `C2`. **Our result** (the run recorded in
`examples/case_CVE-2021-31542/expected/`): every in-between commit is labeled `not-future-commit` and `C2` is
labeled `future-commit` — i.e. `C1` is a bad patch. The run ends with

```text
  first future commit found at b5569996 — stopping the scan
-> /cases/case_CVE-2021-31542/result/phase23_loop.agent.jsonl
```

and the per-commit trace (one JSON line per commit, field `final.label`) is in that file. The agent samples at
temperature 0.6, so a run of yours is not guaranteed to be identical to ours — the `expected/` directory is what we
got, kept for comparison.

---

## Reusability

To demonstrate that the artifact is reusable, we apply it to a CVE the study never saw and show how to point it
at any CVE of your own. `CVE-2026-44889` (Pylons/WebOb, an open redirect through the `Location` header) was
patched, re-patched and re-advised in 2026, after the study was frozen, so none of it is in a paper table.

- **The initial patch.** `C1 = 2b9fbeda` strips tab/CR/LF from the redirect target before the existing scheme /
  `//` checks, because `urlsplit()` strips those characters and `/\t/evil` was being parsed as `//evil`.
- **The future commit.** `urlsplit()` *also* strips leading control characters and spaces, so `" //evil.example"`
  still gets through. `C2 = a6c14229` replaces `urljoin()` in the same function with an implementation that never
  strips anything. `C1` is therefore a bad patch (incomplete) with one future commit.

```bash
git clone https://github.com/Pylons/webob repos/webob
docker run --rm --network host -e OPENAI_API_KEY -e VLLM_BASE_URL=http://localhost:8000/v1 \
  -v "$PWD/examples:/cases" -v "$PWD/repos/webob:/repos/webob:ro" \
  patchaudit-analysis:latest /cases/case_CVE-2026-44889 all
```

This is a **discovery-mode** run (`later_commits: "all"`): the tool is told only `C1` and scans every commit
after it. **Our result** (`examples/case_CVE-2026-44889/expected/`): the eight other code-touching commits after
`C1` are labeled `not-future-commit` and `a6c14229` (`C2`) is labeled `future-commit` — matching the manual
finding. The run writes the per-commit trace to `examples/case_CVE-2026-44889/result/phase23_loop.agent.jsonl`;
six of our recorded runs are in `examples/case_CVE-2026-44889/runs/`. As above, this is what our runs produced;
yours is not guaranteed to be identical.

**Adapt it to any other CVE** — drop a new `examples/case_<CVE>/case.json`, clone the repository to
`repos/<repo>` and mount it at `repo_path` (nothing about the repo is shipped — only the commit hashes are needed):

```json
{
  "cve": "CVE-YYYY-NNNNN", "cwe": "CWE-...",
  "owner": "org", "repo": "name",
  "repo_url": "https://github.com/org/name",
  "repo_path": "/repos/name",
  "language": "python | java | c",
  "c1": "<initial patch commit>",
  "c2": "<candidate future commit>",
  "later_commits": "c2",
  "snapshot_paths": ["<optional subtree>"],
  "cve_description": "..."
}
```

- `later_commits`: `"c2"` scores only the `C1→C2` pair; `"all"` scans every later commit of `C1` in date order
  (discovery mode); `"between"` scores every commit in the `C1→C2` window. `snapshot_paths` (optional) restricts
  the analysis to a subtree — use it for large repositories when `C1`/`C2` live in one module.
- Run one stage or all of them: `tools/run_case.sh <case_dir> <stage>` where stage is
  `extract | slice | scope | static | verdict | loop | analyze | all`.
- `run_case.sh` reads `AGENT_MODEL` (default `phase2`), `PHASE1_MODEL` (default `phase1`; `--no-phase1` after the
  stage = Phase-1 ablation), `PHASE1_CONF_THRESHOLD` (default 0.85) and `VLLM_BASE_URL` from the environment, so
  `-e VAR=...` on `docker run` works.
- The Phase-2 agent retrieves code through two MCP tools (`tools/agent/extract_function_mcp.py`,
  `extract_var_mcp.py`), spawned automatically as subprocesses — nothing to start. They can also run as
  standalone servers (`tools/agent/start_mcp_servers.sh start`, then `export MCP_FUNC_URL=http://127.0.0.1:8901/mcp
  MCP_VAR_URL=http://127.0.0.1:8902/mcp`), which is what the compose `mcp-func`/`mcp-var` services do.

---

## Reproducibility

The paper has two kinds of results, and the artifact reproduces each from its own directory: the **empirical
study** (Sections 2 and 6: Figures 4–6, 12, 13 and Tables 4–6, plus the zero-day PoCs) from `data/reproduce/` and
`data/zero_day_pocs/`, and the **evaluation** (Tables 2 and 3) from `tools/run_benchmark.py` and
`evaluation_reproduction/`.

### 1. Empirical study (Sections 2 and 6)

`data/reproduce/` contains the measurement-study data, the scripts that turn it into the paper's figures and
tables, and the rendered `.tex`/`.pdf` outputs to diff against. Each script reads its inputs from its own directory
and overwrites its own output; no GPU or API key is needed:

```bash
pip install matplotlib numpy pandas
cd data/reproduce
python3 generate_fig4.py   # Fig. 4  — bad-patch year distribution      → fig4_year_dist.tex
python3 generate_fig5.py   # Fig. 5  — CWE distribution                 → fig5_cwe_dist.tex
python3 generate_fig6.py   # Fig. 6  — C1-metric violins                → fig6_3types_6params.pdf
python3 generate_fig12.py  # Fig. 12 — re-exploitation timeline         → fig12_reexploitation_timeline.tex
python3 generate_fig13.py  # Fig. 13 — C2-metric violins                → fig13_2types_3params.pdf
python3 generate_table4.py # Table 4 — bad patches before vs. since 2020 → table4_before_after_2020.tex
python3 generate_table5.py # Table 5 — failure-cause taxonomy           → table5_failure_cause_taxonomy.tex
python3 generate_table6.py # Table 6 — defect severity                  → table6_consequence_severity.tex
```

The zero-day proofs-of-concept of Section 6 are in `data/zero_day_pocs/<CVE>/`, one directory per CVE with its own
`readme.md`/`description.md` (which patch was faulty and why, affected version, how to run). They are for
**verification of the paper's findings and defensive research only**; cases still present in the latest release
were handled under responsible disclosure. Do not run them against systems you do not own or are not authorized to
test.

### 2. Evaluation (Tables 2 and 3)

`tools/run_benchmark.py` is the single end-to-end script. For every `(C1, Ci)` pair of the held-out test set
`data/badpatch_bench_test.jsonl` it clones the repository, builds the slices, runs the static analyzers, runs
Phase 1 → Phase 2 → Phase 3, writes one response file per pair, and scores the run. The only things it needs
running are the model server from Setup and the judge key — the agent's code-search tools are spawned by the script
itself:

```bash
export OPENAI_API_KEY=...                                   # GPT-5 judge
python3 tools/run_benchmark.py --tag smoke --subset 10      # smoke test: 10 pairs end to end, then the scores
python3 tools/run_benchmark.py                              # full run -> evaluation_reproduction/llm_responses_rerun2/
python3 evaluation_reproduction/score_llm_responses.py --responses evaluation_reproduction/llm_responses_rerun2   # re-score later, no GPU
```

Each run gets its own tag: without `--tag` the script picks the next free `rerunN` (`rerun2`, then `rerun3`, …) and
writes `evaluation_reproduction/llm_responses_<tag>/`; pass the same `--tag` again to resume an interrupted run.

Inside the Docker image the same command is (the three mounts keep the clones, slices and results on the host so a
run can be resumed):

```bash
mkdir -p repos bench_cases out
docker run --rm --network host -e OPENAI_API_KEY -e VLLM_BASE_URL=http://localhost:8000/v1 \
  -v "$PWD/repos:/patchaudit/repos" -v "$PWD/bench_cases:/patchaudit/bench_cases" -v "$PWD/out:/patchaudit/out" \
  --entrypoint python3 patchaudit-analysis:latest tools/run_benchmark.py --tag rerun2 --out /patchaudit/out/llm_responses_rerun2
```

`--only CVE-...,CVE-...` restricts a run to given CVEs. Do **not** pass
`--skip-static` for the benchmark: without the static prong Phase 3 can never accept a prediction early, every
pair runs the full three-round loop, and the results are not comparable to the paper's (the flag is for a quick
smoke test only). Outputs: `bench_cases/<CVE>__<ci10>/` (slices, static reports and the full Phase 1/2/3 trace) and
`evaluation_reproduction/llm_responses_<tag>/` (one JSON per test pair) with its `.summary.jsonl`.

**Scoring our rerun without running anything.** `evaluation_reproduction/llm_responses_rerun1/` is the output of
exactly this command from our own rerun (bf16 on 2 × RTX A5000 24 GB, GPT-5 judge). The scorer is plain Python 3
with no dependencies, so from the artifact root, with no GPU, model server or API key:

```bash
python3 evaluation_reproduction/score_llm_responses.py --responses evaluation_reproduction/llm_responses_rerun1 -v
```

prints the pair- and patch-level TP/FP/FN/TN and Accuracy/Precision/Recall/F1 of that run (`-v` adds the per-patch
FN/FP list). Run it on your own `llm_responses_<tag>/` the same way to compare.

---

## Run without Docker

The analysis image is a convenience, not a requirement. Three pieces replace it on the host:

1. **Analyzers** — `tools/install_host.sh` installs the pinned Joern, CodeQL CLI + query packs and a Semgrep venv
   under `~/.patchaudit/` and writes `~/.patchaudit/env.sh`, which exports `JOERN`, `CODEQL`, `SEMGREP` and
   `JAVA_HOME`. Needs a JDK 21, `python3`, `git`, `curl`, `unzip` on the host.
2. **Agent environment** — the Phase-2 agent is plain Python ≥ 3.10:
   `python3 -m venv .venv-agent && .venv-agent/bin/pip install -r tools/agent/requirements.txt`
   (`run_case.sh` and `run_benchmark.py` pick up `.venv-agent` automatically; `AGENT_VENV=` points elsewhere).
3. **Model server** — the vLLM image as above, or a host vLLM: `pip install vllm` and
   `DOCKER=0 tools/vllm_server.sh start`.

Then run a case directly. The shipped `case.json` files use the container path `/repos/<repo>`, so point
`repo_path` at your clone first:

```bash
source ~/.patchaudit/env.sh; export OPENAI_API_KEY=sk-...
git clone https://github.com/django/django repos/django
sed -i "s#\"/repos/django\"#\"$PWD/repos/django\"#" examples/case_CVE-2021-31542/case.json
tools/run_case.sh examples/case_CVE-2021-31542 all --stop-at-first-yes
```

`run_case.sh` reads `JOERN`, `CODEQL`, `SEMGREP`, `JAVA_HOME` (from `env.sh`), `VLLM_BASE_URL`, `AGENT_MODEL`,
`PHASE1_MODEL`, `PHASE1_CONF_THRESHOLD` and `OPENAI_API_KEY` from the environment. `tools/check_env.sh --full`
verifies the toolchain, the GPU, the model server and the judge key. The benchmark runs the same way —
`python3 tools/run_benchmark.py` after `source ~/.patchaudit/env.sh` (it clones into `repos/` and reads
`repo_path` from the cases it generates, so nothing needs editing).

**Rootless Docker + NVIDIA CDI** — only needed if you set Docker up yourself on a shared host without root.
Rootless Docker with the CDI device is the combination that works (driver ≥ 550, `nvidia-ctk` present):

```bash
dockerd-rootless-setuptool.sh install
export DOCKER_HOST=unix:///run/user/$(id -u)/docker.sock
nvidia-ctk cdi list | grep nvidia.com/gpu            # the CDI device must resolve
docker run --rm --device nvidia.com/gpu=all ubuntu nvidia-smi   # sanity check
```

Keep the system docker binaries ahead of any static classic-runtime binaries on `PATH`, or user-namespace
creation is denied under an AppArmor-restricted kernel.

---

## Troubleshooting

- `codeql pack ... cannot be found` → `codeql pack download codeql/{python,java,cpp}-queries` (the image ships
  all three; `check_env.sh` flags any missing).
- `semgrep: not found` in a stage → put the Semgrep venv/bin first on `PATH`, or set `SEMGREP=/abs/path`.
- CodeQL Java DB fails fast → it needs `--build-mode=none` (already set) and JDK 21.
- vLLM container exits at load → GPU memory / driver; check `docker logs patchaudit-vllm` against the driver row
  in the Setup table.
- a round's agent `decision` is `UNKNOWN` in `result/phase23_loop.*.jsonl` → the agent's reasoning hit the
  completion cap (`AGENT_MAX_TOKENS`, default 4000) before it wrote a `DECISION:` line. The pipeline handles this
  itself (the verdict is recovered from the reasoning text, otherwise the round is re-analysed); if it happens
  often, raise `AGENT_MAX_TOKENS` (e.g. 6000). The serving window must stay `MAX_LEN=32768`.
- `HTTP 400` with `maximum context length is 16384 tokens` from the agent → the model server was
  started with a 16k window. Restart it with the default `MAX_LEN=32768` (see *Start the model server*).
- `git ... exit 128` / "dubious ownership" on a bind-mounted repo → handled: every git call in the tools passes
  `-c safe.directory=*` and `run_case.sh` sets it globally inside the container.
- Files the container writes into a mounted case dir belong to the container user (root by default) → add
  `--user "$(id -u):$(id -g)"` to `docker run` so they are owned by you. Not needed (and, with stdout redirected
  to a file, fails with `chown /dev/stdout: invalid argument`) on *rootless* Docker, where the container's root
  already maps to your user.
- Timeouts: `INDEX_TIMEOUT=150` (function indexing), `CODEQL_QUERY_TIMEOUT=60` (per query) and the per-case cap in
  `run_agent.py` keep a case from hanging; all are environment-overridable.

---

## Citation

If you use PatchAudit or BadPatch-Bench, please cite the paper:

```bibtex
@inproceedings{zhang2026patchaudit,
  title     = {PatchAudit: Uncovering Faulty Security Patches and Lingering Zero-Days at Scale},
  author    = {Zhang, Zhengsong and Cai, Haipeng},
  booktitle = {Proceedings of the 2026 ACM SIGSAC Conference on Computer and Communications Security (CCS '26)},
  publisher = {ACM},
  year      = {2026},
  pages     = {955--969},
  doi       = {10.1145/3830454.3846785}
}
```

The artifact itself is archived at https://doi.org/10.5281/zenodo.23654079.
