"""Shared helpers: load case.json, run git in the case's repository."""
import json, subprocess, sys
from pathlib import Path

def load_case(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    d = Path(argv[argv.index("--case") + 1]) if "--case" in argv else Path.cwd()
    c = json.loads((d / "case.json").read_text())
    c["dir"] = d.resolve(); c["repo_path"] = Path(c["repo_path"])
    return c

def git(case, *args, check=True):
    # -c safe.directory=* lets a container root read a host-owned bind-mounted repo (avoids "dubious ownership" exit 128).
    r = subprocess.run(["git", "-c", "safe.directory=*", *args], cwd=case["repo_path"],
                       capture_output=True, text=True, errors="replace")
    if check and r.returncode != 0:
        sys.stderr.write(f"[git] `git {' '.join(args)}` failed (exit {r.returncode}) in {case['repo_path']}:\n"
                         f"{r.stderr.strip()}\n")
        raise subprocess.CalledProcessError(r.returncode, ["git", *args], r.stdout, r.stderr)
    return r.stdout.strip()

CODE_EXTS = (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hpp", ".hh", ".hxx", ".h++", ".py", ".java")

def later_commits(case):
    """Chronological (commit-date / branch order) later commits of C1 — the C2 candidates.
    "auto"    -> END-TO-END discovery: commits after C1 that modify one of C1's own (non-test) code
                 files, chronological, no merges, capped by `max_candidates` (default 60). C2 is NOT an
                 input here — it is whatever the scan identifies as a future commit (use --stop-at-first-yes).
    "all"     -> every commit after C1 on HEAD;
    "between" -> commits strictly after C1 up to and including C2 (the C1->C2 window, no merges);
    "c2"      -> just [C2] (a known/pinned target)."""
    mode = case.get("later_commits", "c2")
    if mode == "auto":
        c1 = git(case, "rev-parse", case["c1"])
        files = [f for f in git(case, "diff-tree", "--no-commit-id", "--name-only", "-r", c1).split()
                 if f.endswith(CODE_EXTS) and "test" not in f.lower()]
        if not files:
            return []
        cap = int(case.get("max_candidates", 60))
        cs = git(case, "log", "--reverse", "--no-merges", "--format=%H", f"{c1}..HEAD", "--", *files).split()
        return cs[:cap]
    if mode == "all":
        return git(case, "rev-list", "--reverse", f"{case['c1']}..HEAD").split()
    if mode == "between":
        # ancestors of C2 with commit-date strictly after C1's date (robust when C1 and C2 diverge, e.g.
        # a backport fix on a patch branch); chronological, no merges, C2 always included.
        c1 = git(case, "rev-parse", case["c1"]); c2 = git(case, "rev-parse", case["c2"])
        epoch = git(case, "show", "-s", "--format=%ct", c1)
        since = ["--since", f"@{int(epoch) + 1}"] if epoch.isdigit() else []
        cs = [h for h in git(case, "rev-list", "--reverse", "--no-merges", *since, c2).split() if h != c1]
        if c2 not in cs:
            cs.append(c2)
        return cs
    return [case["c2"]] if case.get("c2") else []
