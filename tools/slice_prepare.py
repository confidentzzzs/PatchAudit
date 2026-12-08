#!/usr/bin/env python3
"""Create per-commit snapshots and the manifest consumed by tools/slice3.sc.

For every commit in input_commits.json (C1 and each Ci): a `git archive` snapshot of the commit (if it has
ADDED ranges) and of its parent (if it has REMOVED ranges), and one manifest entry per (commit, side).

Snapshot scope: the whole repository tree by default; if case["snapshot_paths"] is set (see tools/scope_files.py),
only those files plus the commit's own changed files are archived and snapshots are keyed per (hash, commit, side).

Usage: python3 tools/slice_prepare.py --case <case_dir>
       joern --script tools/slice3.sc --param manifest=<case>/manifest.json --param maxDepth=3   (run inside <case>)
"""
import json, shutil, subprocess
from pathlib import Path
from case import load_case, git

OUTNAME = "analyse_result3"

def snapshot(case, sc, extra_paths, tag):
    scope = case.get("snapshot_paths")
    if scope:
        want = list(dict.fromkeys(list(scope) + list(extra_paths)))
        # keep only paths present in this tree
        present = set(subprocess.run(["git", "ls-tree", "-r", "--name-only", sc], cwd=case["repo_path"],
                                     capture_output=True, text=True, errors="replace").stdout.split("\n"))
        paths = [p for p in want if p in present]
        d = case["dir"] / "snapshots" / f"{sc}__{tag}"
    else:
        paths = []
        d = case["dir"] / "snapshots" / sc
    if scope and not paths:
        return None
    if not (d / ".snapshot_ok").exists():
        d.mkdir(parents=True, exist_ok=True)
        tarf = d / "_a.tar"
        ga = subprocess.run(["git", "archive", "-o", str(tarf), sc, *paths], cwd=case["repo_path"],
                            capture_output=True, text=True, errors="replace")
        if ga.returncode != 0:
            shutil.rmtree(d, ignore_errors=True); return None
        subprocess.run(["tar", "-xf", str(tarf), "-C", str(d)], check=True); tarf.unlink(missing_ok=True)
        alias_unparsed_sources(d)
        (d / ".snapshot_ok").write_text(sc)
    return d

# c2cpg does not parse ".c++" files: give each a "<name>.c++.cpp" twin; slice3.sc maps the twin back to the real name.
ALIAS_EXT = {".c++": ".cpp"}

def alias_unparsed_sources(d):
    for src, add in ALIAS_EXT.items():
        for f in d.rglob(f"*{src}"):
            twin = f.with_name(f.name + add)
            if not twin.exists():
                shutil.copyfile(f, twin)

def main():
    case = load_case()
    pairs = json.loads((case["dir"] / "input_commits.json").read_text())
    base = case["dir"] / "same_file" / case["owner"] / case["repo"] / case["c1"]
    commit_dirs = [(case["c1"], base)] + [(p["later_commit"], base / "latercommit" / p["later_commit"]) for p in pairs]
    manifest = []
    for h, cd in commit_dirs:
        rjson = cd / f"{h}.json"
        if not rjson.exists():
            continue   # commit has no code-file changes
        ranges = json.loads(rjson.read_text())
        for side, key in (("ADDED", "added"), ("REMOVED", "removed")):
            files = [f for f, v in ranges[key].items() if v]
            if not files: continue
            sc = h if side == "ADDED" else git(case, "rev-parse", f"{h}^1")
            snap = snapshot(case, sc, files, tag=f"{h[:10]}_{side}")
            if snap is None: continue
            manifest.append({"commit": h, "side": side, "project": snap.name, "language": case["language"],
                             "snapshot": str(snap), "ranges": str(cd / f"{h}.json"),
                             "out_dir": str(cd / OUTNAME / side)})
    (case["dir"] / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"manifest.json: {len(manifest)} (commit, side) entries over {len({m['snapshot'] for m in manifest})} snapshots")

if __name__ == "__main__":
    main()
