#!/usr/bin/env python3
"""End-to-end batch evaluation of PatchAudit on the BadPatch-Bench test set (Tables 2/3).

    python3 tools/run_benchmark.py --tag myrun                      # all 565 test pairs
    python3 tools/run_benchmark.py --tag smoke --subset 10          # a quick end-to-end check (10 pairs)
    python3 tools/run_benchmark.py --tag t --only CVE-2021-31542,CVE-2012-0036

For every (C1, Ci) pair in `data/badpatch_bench_test.jsonl`:

  repo     clone https://github.com/<project> into --repos/<project> (full history; pins in data/repos.json)
  slice    build the case dir  --cases/<CVE>__<ci10>/  and run the slicing chain with the fixed config:
             scope_files.py --max-files 120   -> extract.py -> slice_prepare.py
             -> joern slice3.sc maxDepth=3 dirs=fwd  -> intent_scope.py  => result/prompts_v3.jsonl
  static   Phase-3 static prong: CodeQL + Semgrep on the snapshots of every pair whose InterSlice is non-empty
           (static_scan.py -> static_verdict.py => static/static_verdict.auto.json). Required for the benchmark
           numbers (without it the static checks v2/v3 never hold); --skip-static is for a quick smoke test only.
           --static-snapshot changed (default: the files C1/C2 change) | scope (the whole slicing scope, slower).
  agent    tools/agent/run_agent.py (Phase 1 -> Phase 2 agent -> Phase 3) on that pair
             --model phase2 --phase1-model phase1 --max-rounds 3 --retrieval-rounds 2  => result/phase23_loop.<tag>.jsonl
           A pair whose Ci changes no code inside the slicing scope has an empty InterSlice: Phase 2 rejects it
           without an LLM call (prediction = no); export still writes it a file (status "phase2-rejected").
  export   --out/<CVE>__<ci10>.json, one per test pair (565; same schema as evaluation_reproduction/llm_responses_rerun1/)
           +  <out>.summary.jsonl (all pairs)
  score    evaluation_reproduction/score_llm_responses.py --responses <out>   (pair + patch level Accuracy/P/R/F1)

Every stage is resumable: existing repos / prompts_v3 / phase23_loop.<tag> files are reused; a second `--tag`
reuses the slices and static results and only re-runs the LLM stages.

Needs: the served models (tools/vllm_server.sh -> --base-url), the judge
(OPENAI_API_KEY for --judge-backend openai, or --judge-backend vllm), Joern (JOERN), CodeQL + Semgrep (CODEQL,
SEMGREP), git, network for cloning. All of these are in the docker image (docker/Dockerfile).
Env: JOERN, CODEQL, SEMGREP, JAVA_HOME, PY (python for the tools/*.py stages), AGENT_VENV (python with
langchain+mcp for run_agent.py; default .venv-agent if present, else PY), VLLM_BASE_URL, JUDGE_BACKEND, JUDGE_MODEL.
"""
import argparse, collections, json, os, random, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]      # artifact root
TOOLS = ROOT / "tools"
norm = lambda s: (s or "").strip().lower()

# ---------------------------------------------------------------- slice config (fixed)
MAX_FILES = 120
MAXDEPTH = 3
SLICE_DIRS = "fwd"
CODE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".java")
LANG = {".c": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".h": "c", ".hpp": "cpp", ".py": "python", ".java": "java"}

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
ap.add_argument("--test", default=str(ROOT / "data" / "badpatch_bench_test.jsonl"))
ap.add_argument("--meta", default=str(ROOT / "data" / "cve_meta.json"), help="CVE description + CWE per CVE id")
ap.add_argument("--repos", default=str(ROOT / "repos"), help="where the target repositories are / get cloned (<repos>/<owner>/<name>)")
ap.add_argument("--cases", default=str(ROOT / "bench_cases"), help="case directories (slices + traces), one per pair")
ap.add_argument("--out", default=None, help="response dir (default evaluation_reproduction/llm_responses_<tag>)")
ap.add_argument("--tag", default=None, help="run tag (default: the next free rerunN, i.e. rerun2, rerun3, ...); pass the same tag again to resume a run")
ap.add_argument("--only", default="", help="comma-separated CVE ids")
ap.add_argument("--subset", type=int, default=0, help="run only N pairs (deterministic sample incl. positives, --seed)")
ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--stages", default="all", help="all | slice | static | agent | export (export also scores)")
ap.add_argument("--slice-workers", type=int, default=4)
ap.add_argument("--static-workers", type=int, default=4, help="parallel CodeQL/Semgrep scans (each uses --threads 4)")
ap.add_argument("--static-timeout", type=int, default=1800, help="seconds for the static scan of one pair (4 snapshots)")
ap.add_argument("--skip-static", action="store_true", help="smoke tests only: no static prong -> v2/v3 never hold (see docstring)")
ap.add_argument("--static-snapshot", default="changed", choices=["changed", "scope"],
                help="files CodeQL/Semgrep see per snapshot: the files C1/C2 change (default, fast) or the whole slicing scope")
ap.add_argument("--workers", type=int, default=3, help="parallel run_agent processes")
ap.add_argument("--base-url", default=os.environ.get("VLLM_BASE_URL", "http://localhost:8000/v1"))
ap.add_argument("--model", default=os.environ.get("AGENT_MODEL", "phase2"))
ap.add_argument("--phase1-model", default=os.environ.get("PHASE1_MODEL", "phase1"))
ap.add_argument("--judge-backend", default=os.environ.get("JUDGE_BACKEND", "openai"))
ap.add_argument("--judge-model", default=os.environ.get("JUDGE_MODEL", "gpt-5"))
ap.add_argument("--max-rounds", type=int, default=3)
ap.add_argument("--retrieval-rounds", type=int, default=2)
ap.add_argument("--agent-timeout", type=int, default=900, help="seconds per run_agent process")
ap.add_argument("--slice-timeout", type=int, default=1500, help="seconds for the Joern slice of one case")
ap.add_argument("--no-clone", action="store_true", help="never clone; pairs whose repo is missing are skipped")
ap.add_argument("--no-score", action="store_true")
ap.add_argument("--agent-args", default="", help="extra args passed through to run_agent.py (quoted string)")
a = ap.parse_args()
if a.tag is None:
    n = 2
    while (ROOT / "evaluation_reproduction" / f"llm_responses_rerun{n}").exists(): n += 1
    a.tag = f"rerun{n}"
    print(f"[{a.tag}] no --tag given -> this run is tagged {a.tag}; re-run with --tag {a.tag} to resume it", flush=True)
OUT = Path(a.out or (ROOT / "evaluation_reproduction" / f"llm_responses_{a.tag}")).resolve()
CASES = Path(a.cases).resolve(); REPOS = Path(a.repos).resolve()

PY = os.environ.get("PY") or sys.executable
_venv = Path(os.environ.get("AGENT_VENV", ROOT / ".venv-agent")) / "bin" / "python3"
AGENT_PY = str(_venv) if _venv.exists() else PY
JOERN = os.environ.get("JOERN") or next((p for p in (os.path.expanduser("~/joern/joern-cli/joern"), "/opt/joern/joern-cli/joern")
                                            if os.path.exists(p)), "joern")
CODEQL = os.environ.get("CODEQL") or next((p for p in (os.path.expanduser("~/codeql-cli/codeql/codeql"), "/opt/codeql/codeql/codeql")
                                              if os.path.exists(p)), "codeql")
SEMGREP = os.environ.get("SEMGREP") or (str(ROOT / ".venv/bin/semgrep") if (ROOT / ".venv/bin/semgrep").exists() else "semgrep")
ENV = dict(os.environ)
ENV.update(PY=PY, JOERN=JOERN, CODEQL=CODEQL, SEMGREP=SEMGREP, PYTHONPATH=f"{TOOLS}:" + ENV.get("PYTHONPATH", ""))
ENV.setdefault("CODEQL_QUERY_TIMEOUT", "60")
ENV.setdefault("JAVA_HOME", "/usr/lib/jvm/java-21-openjdk-amd64")
ENV.setdefault("GIT_CONFIG_COUNT", "1"); ENV.setdefault("GIT_CONFIG_KEY_0", "safe.directory"); ENV.setdefault("GIT_CONFIG_VALUE_0", "*")

test = [json.loads(l) for l in open(a.test) if l.strip()]
if a.only:
    # a token is either a CVE id (all its pairs) or a pair key CVE__<ci prefix>
    keep = {norm(x) for x in a.only.split(",") if x.strip()}
    test = [r for r in test if norm(r["cve_id"]) in keep or
            any(k.startswith(norm(r["cve_id"]) + "__") and norm(r["ci_hash"]).startswith(k.split("__", 1)[1]) for k in keep)]
if a.subset and a.subset < len(test):
    rnd = random.Random(a.seed); pos = [r for r in test if r["ground_truth"] == "yes"]; neg = [r for r in test if r["ground_truth"] != "yes"]
    npos = max(1, round(a.subset * len(pos) / len(test))); test = rnd.sample(pos, npos) + rnd.sample(neg, a.subset - npos)
META = {norm(k): v for k, v in json.load(open(a.meta)).items()} if os.path.exists(a.meta) else {}
pairs = [(r, CASES / f"{r['cve_id']}__{norm(r['ci_hash'])[:10]}") for r in test]
print(f"[{a.tag}] {len(test)} pairs | {sum(r['ground_truth']=='yes' for r in test)} positive | "
      f"{len({r['cve_id'] for r in test})} CVEs | {len({r['project'] for r in test})} repos", flush=True)
lock = threading.Lock()


def sh(cmd, cwd=None, timeout=600, env=ENV):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, errors="replace", timeout=timeout)


def git(repo, *args, timeout=300):
    return sh(["git", "-c", "safe.directory=*", *args], cwd=repo, timeout=timeout).stdout.strip()


def has_commit(repo, h):
    return sh(["git", "-c", "safe.directory=*", "cat-file", "-e", f"{h}^{{commit}}"], cwd=repo).returncode == 0


# ---------------------------------------------------------------- repos
REPO_PINS = json.load(open(ROOT / "data" / "repos.json")) if (ROOT / "data" / "repos.json").exists() else {}
repo_locks = collections.defaultdict(threading.Lock)


def ensure_repo(project, needed):
    """<repos>/<owner>/<name> with full history; clone (or fetch) when missing. Returns (path|None, status)."""
    rp = REPOS / project
    with repo_locks[project]:
        if not (rp / ".git").is_dir():
            if a.no_clone: return None, "no-repo"
            url = (REPO_PINS.get(project) or {}).get("url") or f"https://github.com/{project}.git"
            rp.parent.mkdir(parents=True, exist_ok=True)
            r = sh(["git", "clone", "--quiet", url, str(rp)], timeout=3600)
            if r.returncode: return None, f"clone-failed: {r.stderr.strip()[-200:]}"
        missing = [h for h in needed if not has_commit(rp, h)]
        if missing and not a.no_clone:          # commit on a non-default branch / tag: fetch everything once
            sh(["git", "-c", "safe.directory=*", "fetch", "--quiet", "--all", "--tags"], cwd=rp, timeout=1800)
            missing = [h for h in needed if not has_commit(rp, h)]
        return (str(rp), "ok") if not missing else (str(rp), f"missing-commit:{','.join(m[:10] for m in missing)}")


# ---------------------------------------------------------------- slice
def code_files(repo, h):
    o = git(repo, "show", "--name-only", "--pretty=format:", h)
    return sorted({f for f in o.splitlines() if f.strip() and f.endswith(CODE_EXT) and "test" not in f.lower()})


def prompt_row(cdir, ci):
    pv = cdir / "result" / "prompts_v3.jsonl"
    if not pv.exists(): return None
    for l in pv.read_text().splitlines():
        if not l.strip(): continue
        d = json.loads(l)
        if norm(d.get("later_commit")).startswith(norm(ci)[:10]):
            st = d.get("intersection_stats") or {}
            return {"shared": st.get("shared_items_count", 0) if isinstance(st, dict) else 0}
    return None


def build_slice(r, cdir):
    """case.json (unified config) + scope -> extract -> slice_prepare -> Joern -> intent_scope. Resumable."""
    if (cdir / "result" / "prompts_v3.jsonl").exists(): return "cached"
    rp, st = ensure_repo(r["project"], [r["c1_hash"], r["ci_hash"]])
    if st != "ok": return st
    c1 = git(rp, "rev-parse", r["c1_hash"]); ci = git(rp, "rev-parse", r["ci_hash"])
    exts = [f[f.rfind("."):] for f in code_files(rp, c1)]
    lang = collections.Counter(LANG[e] for e in exts if e in LANG).most_common(1)
    m = META.get(norm(r["cve_id"]), {}); owner, name = r["project"].split("/", 1)
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "case.json").write_text(json.dumps({
        "cve": r["cve_id"], "owner": owner, "repo": name, "repo_path": rp, "language": lang[0][0] if lang else "c",
        "c1": c1, "c2": ci, "later_commits": "c2", "cwe": m.get("cwe", ""), "cve_description": m.get("desc", "")}, indent=2))
    for cmd, t in (([PY, TOOLS / "scope_files.py", "--case", cdir, "--max-files", str(MAX_FILES)], 300),
                   ([PY, TOOLS / "extract.py", "--case", cdir], 600),
                   ([PY, TOOLS / "slice_prepare.py", "--case", cdir], 600)):
        p = sh([str(x) for x in cmd], cwd=ROOT, timeout=t)
        if p.returncode: (cdir / f"{Path(str(cmd[1])).stem}.err").write_text(p.stdout + p.stderr); return f"{Path(str(cmd[1])).stem}-failed"
    p = sh([JOERN, "--script", str(TOOLS / "slice3.sc"), "--param", f"manifest={cdir}/manifest.json",
            "--param", f"maxDepth={MAXDEPTH}", "--param", f"dirs={SLICE_DIRS}"], cwd=cdir, timeout=a.slice_timeout)
    (cdir / "joern.log").write_text(p.stdout + p.stderr)
    p = sh([PY, str(TOOLS / "intent_scope.py"), "--case", str(cdir)], cwd=ROOT, timeout=600)
    if not (cdir / "result" / "prompts_v3.jsonl").exists():
        (cdir / "intent_scope.err").write_text(p.stdout + p.stderr); return "no-prompts"
    return "ok"


# ---------------------------------------------------------------- static prong of Phase 3
def run_static(r, cdir):
    """CodeQL + Semgrep on the pair's snapshots, then static_verdict.py -> static/static_verdict.auto.json.
    Resumable: an existing verdict is reused."""
    vj = cdir / "static" / "static_verdict.auto.json"
    if vj.exists(): return "cached"
    try:
        env = dict(ENV); env["STATIC_SNAPSHOT"] = a.static_snapshot
        p = sh([PY, str(TOOLS / "static_scan.py"), "--case", str(cdir), "--threads", "4"], cwd=ROOT, timeout=a.static_timeout, env=env)
        (cdir / "static_scan.log").write_text(p.stdout + "\n" + p.stderr)
        scan_rc = p.returncode
        # a scan error is reported, not fatal: the verdict uses whatever the analyzers produced
        p = sh([PY, str(TOOLS / "static_verdict.py"), "--case", str(cdir)], cwd=ROOT, timeout=300)
        (cdir / "static_verdict.log").write_text(p.stdout + "\n" + p.stderr)
    except subprocess.TimeoutExpired:
        return "static-timeout"
    if not vj.exists(): return "no-verdict"
    return "ok" if scan_rc == 0 else "ok(scan error, see static_scan.log)"


# ---------------------------------------------------------------- agent (Phase 1 -> 2 -> 3)
def trace_file(cdir): return cdir / "result" / f"phase23_loop.{a.tag}.jsonl"


def run_agent(r, cdir):
    if trace_file(cdir).exists(): return "cached"
    case = json.loads((cdir / "case.json").read_text())
    env = dict(ENV); env["COMMITS_JSON_PATH"] = str(cdir / "input_commits.json"); env["REPO_PATH"] = case["repo_path"]
    cmd = [AGENT_PY, str(TOOLS / "agent" / "run_agent.py"), "--case", str(cdir), "--only", norm(r["ci_hash"])[:12], "--tag", a.tag,
           "--model", a.model, "--phase1-model", a.phase1_model, "--base-url", a.base_url,
           "--judge-backend", a.judge_backend, "--judge-model", a.judge_model,
           "--max-rounds", str(a.max_rounds), "--retrieval-rounds", str(a.retrieval_rounds)] + a.agent_args.split()
    try:
        p = sh(cmd, cwd=TOOLS / "agent", timeout=a.agent_timeout, env=env)
        (cdir / f"run_agent.{a.tag}.log").write_text(p.stdout + "\n" + p.stderr)
    except subprocess.TimeoutExpired:
        return "agent-timeout"
    return "ok" if trace_file(cdir).exists() else "agent-no-output"


# ---------------------------------------------------------------- export
def export(r, cdir):
    """Response file of a pair that reached the LLM pipeline (same schema as evaluation_reproduction/llm_responses_rerun1/)."""
    f = trace_file(cdir)
    if not f.exists(): return None
    recs = [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    mine = [x for x in recs if norm(x.get("later_commit")).startswith(norm(r["ci_hash"])[:10])] or recs
    if not mine: return None
    rec = mine[-1]; fin = rec.get("final") or {}
    lab = fin.get("label"); pred = "yes" if lab == "future-commit" else ("no" if lab == "not-future-commit" else None)
    doc = {"cve_id": r["cve_id"], "project": r["project"], "c1_hash": r["c1_hash"], "ci_hash": r["ci_hash"],
           "reference": r["reference"], "ground_truth": r["ground_truth"], "prediction": pred, "status": fin.get("status"),
           "phase1": rec.get("phase1"), "output": rec.get("output"), "final": fin, "rounds": rec.get("rounds"),
           "static_vote": rec.get("static_vote"), "agent_model": rec.get("agent_model"),
           "judge_backend": rec.get("judge_backend"), "judge_model": rec.get("judge_model")}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{r['cve_id']}__{norm(r['ci_hash'])[:10]}.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False))
    return doc


def pool(fn, items, workers, label):
    n = [0]; stats = collections.Counter(); res = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fn, r, d): (r, d) for r, d in items}
        for fu in as_completed(futs):
            r, d = futs[fu]
            try: st = fu.result()
            except Exception as e: st = f"err:{type(e).__name__}: {str(e)[:120]}"
            with lock:
                n[0] += 1; stats[st] += 1; res[d] = st
                if n[0] <= 3 or n[0] % 10 == 0 or not st.startswith(("ok", "cached")):
                    print(f"  [{label} {n[0]}/{len(items)}] {r['cve_id']} {norm(r['ci_hash'])[:10]} -> {st}", flush=True)
    print(f"[{a.tag}] {label}: " + ", ".join(f"{k} {v}" for k, v in sorted(stats.items(), key=str)), flush=True)
    return res


stages = a.stages.split(",") if a.stages != "all" else ["slice", "static", "agent", "export"]
if a.skip_static and "static" in stages: stages.remove("static")
t0 = time.time()
if "slice" in stages:
    print(f"[{a.tag}] stage slice: {len(pairs)} cases -> {CASES}  (joern={JOERN})", flush=True)
    pool(build_slice, pairs, a.slice_workers, "slice")

# pairs with a prompts_v3 row for Ci go to the LLM pipeline; the rest are rejected by Phase 2 (empty InterSlice)
llm_pairs, rejected = [], {}
for r, d in pairs:
    row = prompt_row(d, r["ci_hash"])
    if row is None: rejected[d] = "phase2-rejected (empty slice intersection: Ci changes no code inside the slicing scope; no LLM call)"
    else: llm_pairs.append((r, d))
print(f"[{a.tag}] {len(llm_pairs)} pairs reach the LLM pipeline, {len(rejected)} rejected by Phase 2 slicing (empty InterSlice)", flush=True)

# the static prong runs on the pairs whose InterSlice is non-empty
static_pairs = [(r, d) for r, d in llm_pairs if (prompt_row(d, r["ci_hash"]) or {}).get("shared", 0) > 0]
if "static" in stages:
    print(f"[{a.tag}] stage static: CodeQL+Semgrep x {len(static_pairs)} intersecting pairs  (codeql={CODEQL}, semgrep={SEMGREP})", flush=True)
    pool(run_static, static_pairs, a.static_workers, "static")
elif "agent" in stages:
    missing = sum(1 for r, d in static_pairs if not (d / "static" / "static_verdict.auto.json").exists())
    if missing:
        print(f"[{a.tag}] WARNING: {missing}/{len(static_pairs)} intersecting pairs have no static verdict -> Phase 3 runs with "
              f"the static prong silent (v2/v3 never hold); the scores will NOT match the paper (see docstring)", flush=True)

if "agent" in stages:
    print(f"[{a.tag}] stage agent: run_agent.py x {len(llm_pairs)}  (agent={a.model}@{a.base_url}, judge={a.judge_backend}:{a.judge_model}, python={AGENT_PY})", flush=True)
    pool(run_agent, llm_pairs, a.workers, "agent")

if "export" in stages:
    summ = []; nexp = 0
    OUT.mkdir(parents=True, exist_ok=True)
    for r, d in pairs:
        if d in rejected:
            # stub file for a pair rejected by Phase 2 before any LLM call
            doc = {"cve_id": r["cve_id"], "project": r["project"], "c1_hash": r["c1_hash"], "ci_hash": r["ci_hash"],
                   "reference": r["reference"], "ground_truth": r["ground_truth"], "prediction": "no",
                   "status": rejected[d], "phase1": None, "output": None,
                   "final": {"status": "rejected", "label": "not-future-commit", "accept": "phase2-rejected",
                             "reason": "empty slice intersection (Ci changes no code inside the slicing scope)"},
                   "rounds": [], "static_vote": None}
            (OUT / f"{r['cve_id']}__{norm(r['ci_hash'])[:10]}.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False)); nexp += 1
            summ.append({"cve_id": r["cve_id"], "ci": r["ci_hash"], "ground_truth": r["ground_truth"], "pred": "no", "status": doc["status"]}); continue
        doc = export(r, d); nexp += doc is not None
        summ.append({"cve_id": r["cve_id"], "ci": r["ci_hash"], "ground_truth": r["ground_truth"],
                     "pred": doc["prediction"] if doc else None, "status": doc["status"] if doc else "no trace (agent did not finish)"})
    OUT.mkdir(parents=True, exist_ok=True)
    sp = OUT.parent / f"{OUT.name}.summary.jsonl"
    sp.write_text("".join(json.dumps(s) + "\n" for s in summ))
    nf = sum(1 for s in summ if s["pred"] is None)
    print(f"[{a.tag}] exported {nexp} response files -> {OUT}\n[{a.tag}] summary of all {len(summ)} pairs -> {sp}"
          + (f"\n[{a.tag}] WARNING: {nf} pairs have no trace (re-run to resume)" if nf else ""), flush=True)
    if not a.no_score:
        if a.only or a.subset:
            sub = OUT.parent / f"{OUT.name}.test_subset.jsonl"; sub.write_text("".join(json.dumps(r) + "\n" for r in test)); tf = sub
        else: tf = a.test
        print(f"\n== python3 evaluation_reproduction/score_llm_responses.py --test {tf} --responses {OUT}", flush=True)
        subprocess.run([PY, str(ROOT / "evaluation_reproduction" / "score_llm_responses.py"), "--test", str(tf), "--responses", str(OUT)])
print(f"[{a.tag}] done in {(time.time()-t0)/60:.1f} min", flush=True)
