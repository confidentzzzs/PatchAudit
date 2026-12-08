#!/usr/bin/env python3
"""Run CodeQL and Semgrep on the four snapshots of a (C1, C2) pair.

  C1_pre = C1^  C1_post = C1  C2_pre = C2^  C2_post = C2
  CodeQL : database create + analyze with the language's *security-extended* suite  -> static/codeql/<hash>.sarif
  Semgrep: `--config auto` and an explicit per-language security ruleset             -> static/semgrep/<hash>.{auto,explicit}.json
Snapshots are written to <case>/snapshots/<hash>. Existing outputs are reused unless --force.

Usage: python3 tools/static_scan.py --case <case_dir> [--force] [--threads N]
Env  : CODEQL (default ~/codeql-cli/codeql/codeql), SEMGREP (default <project>/.venv/bin/semgrep),
       STATIC_SNAPSHOT=changed (scan only files changed by C1/C2), CODEQL_QUERY_TIMEOUT (seconds per query, default 60)
"""
import json, os, shutil, subprocess, sys, time
from pathlib import Path
from case import load_case, git

CODEQL  = os.environ.get("CODEQL",  str(Path.home() / "codeql-cli/codeql/codeql"))
SEMGREP = os.environ.get("SEMGREP", str(Path(__file__).resolve().parent.parent / ".venv/bin/semgrep"))
SUITES  = {"python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
           "c":      "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
           "java":   "codeql/java-queries:codeql-suites/java-security-extended.qls"}
CODEQL_LANG = {"python": "python", "c": "cpp", "java": "java"}
SEMGREP_EXPLICIT = {"python": ["p/python", "p/security-audit"], "c": ["p/c", "p/security-audit"], "java": ["p/java", "p/security-audit"]}
# C++ cases (case.json language "cpp") use the C/C++ toolchain of both analyzers.
SUITES["cpp"] = SUITES["c"]; CODEQL_LANG["cpp"] = "cpp"; SEMGREP_EXPLICIT["cpp"] = SEMGREP_EXPLICIT["c"]

def run(cmd, log, cwd=None):
    with open(log, "a") as f:
        f.write("$ " + " ".join(map(str, cmd)) + "\n"); f.flush()
        return subprocess.run(cmd, cwd=cwd, stdout=f, stderr=subprocess.STDOUT).returncode

def snapshot(case, commit):
    d = case["dir"] / "snapshots" / commit
    if not (d / ".snapshot_ok").exists():
        d.mkdir(parents=True, exist_ok=True)
        # keep only the snapshot_paths present at this commit (none -> whole tree)
        paths = case.get("snapshot_paths", [])
        if os.environ.get("STATIC_SNAPSHOT") == "changed":
            paths = sorted({f for c in (case["c1"], case["c2"]) for f in
                            subprocess.run(["git", "diff-tree", "--no-commit-id", "--name-only", "-r", c], cwd=case["repo_path"],
                                           capture_output=True, text=True).stdout.split("\n") if f})
        if paths:
            have = subprocess.run(["git", "ls-tree", "-r", "--name-only", commit, "--", *paths], cwd=case["repo_path"],
                                  capture_output=True, text=True).stdout.split("\n")
            have = {h for h in have if h}
            paths = [p for p in paths if p in have or any(h.startswith(p.rstrip("/") + "/") for h in have)]
        ar = subprocess.Popen(["git", "archive", commit, *paths], cwd=case["repo_path"], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "-C", str(d)], stdin=ar.stdout, check=True)
        if ar.wait() != 0: raise subprocess.CalledProcessError(ar.returncode, "git archive")
        (d / ".snapshot_ok").write_text(commit)
    return d

def main():
    case = load_case(); argv = sys.argv[1:]
    if not case.get("c2"):
        print("static_scan: no c2 in case.json (end-to-end 'auto' mode) — skipping advisory static analysis"); return
    force = "--force" in argv; threads = argv[argv.index("--threads") + 1] if "--threads" in argv else "8"
    lang = case["language"]
    st = case["dir"] / "static"; (st / "codeql").mkdir(parents=True, exist_ok=True); (st / "semgrep").mkdir(exist_ok=True); (st / "codeql_db").mkdir(exist_ok=True)
    commits = {"C1_pre": git(case, "rev-parse", f"{case['c1']}^1"), "C1_post": case["c1"],
               "C2_pre": git(case, "rev-parse", f"{case['c2']}^1"), "C2_post": case["c2"]}
    (st / "commits.txt").write_text(" ".join(f"{k}={v}" for k, v in commits.items()) + "\n")
    log = st / "scan.log"; print("log ->", log)
    sem = Path(SEMGREP); env_path = (f"{sem.parent}:" if sem.is_absolute() else "") + os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
    for role, h in commits.items():
        snap = snapshot(case, h); t0 = time.time()
        # ---- CodeQL
        sarif = st / "codeql" / f"{h}.sarif"
        if force or not sarif.exists():
            db = st / "codeql_db" / h
            rc = run([CODEQL, "database", "create", str(db), f"--language={CODEQL_LANG[lang]}", f"--source-root={snap}", "--build-mode=none", "--overwrite", f"--threads={threads}"], log)
            _cqtmo = os.environ.get("CODEQL_QUERY_TIMEOUT", "60")
            rc |= run([CODEQL, "database", "analyze", str(db), SUITES[lang], "--format=sarif-latest",
                       f"--output={sarif}", f"--threads={threads}", f"--timeout={_cqtmo}"], log)
            print(f"  codeql  {role} {h[:10]} rc={rc} {time.time()-t0:6.0f}s")
        else: print(f"  codeql  {role} {h[:10]} cached")
        # ---- Semgrep
        for cfg, args in (("auto", ["--config", "auto"]), ("explicit", sum([["--config", c] for c in SEMGREP_EXPLICIT[lang]], []) + ["--metrics=off"])):
            out = st / "semgrep" / f"{h}.{cfg}.json"
            if force or not out.exists():
                t1 = time.time()
                rc = subprocess.run([SEMGREP, "scan", *args, "--json", "--quiet", "--disable-version-check", "-o", str(out), str(snap)],
                                    env={**os.environ, "PATH": env_path}, capture_output=True, text=True).returncode
                n = len(json.loads(out.read_text())["results"]) if out.exists() else -1
                print(f"  semgrep {role} {h[:10]} {cfg:8s} rc={rc} results={n} {time.time()-t1:5.0f}s")
            else: print(f"  semgrep {role} {h[:10]} {cfg:8s} cached")
    print("done:", commits)

if __name__ == "__main__":
    main()
