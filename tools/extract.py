#!/usr/bin/env python3
"""Materialise per-commit inputs (diff, changed-line ranges, changed-file snapshots).

Output layout under <case>:
  same_file/{owner}/{repo}/{C1}/{C1}.diff, {C1}.json, current/, parent/
  same_file/{owner}/{repo}/{C1}/latercommit/{Ci}/...
Also writes input_commits.json (the (C1, Ci) pair list every later stage consumes).

Usage: python3 tools/extract.py --case <case_dir>   (case.json: later_commits = "auto" | "between" | "all" | "c2")
"""
import json, re, subprocess
from pathlib import Path
from case import load_case, git, later_commits

CODE_EXT = {'.c', '.cpp', '.cc', '.cxx', '.c++', '.h', '.hpp', '.hh', '.hxx', '.h++', '.py', '.java'}

def modified_code_files(case, commit):
    out = git(case, "diff-tree", "--no-commit-id", "--name-only", "-r", commit)
    return {f for f in out.split("\n") if f and any(f.endswith(e) for e in CODE_EXT)}

def is_code_file(filename):
    lower = filename.lower()
    return not lower.endswith(('.md', '.txt')) and "test" not in lower

def parse_diff(diff_text):
    diff_file_re = re.compile(r"^diff --git a/(.*?) b/(.*?)$")
    hunk_re = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
    result, cur_file, cur_hunk, old_ln, new_ln = [], None, None, None, None
    for line in diff_text.splitlines():
        m = diff_file_re.match(line)
        if m:
            if cur_file is not None:
                if cur_hunk is not None: cur_file["hunks"].append(cur_hunk); cur_hunk = None
                result.append(cur_file)
            cur_file = {"old_file": m.group(1), "new_file": m.group(2), "hunks": []}; continue
        if line.startswith("--- ") or line.startswith("+++ "): continue
        h = hunk_re.match(line)
        if h:
            if cur_file is None: continue
            if cur_hunk is not None: cur_file["hunks"].append(cur_hunk)
            old_ln, new_ln = int(h.group(1)), int(h.group(3)); cur_hunk = {"changes": []}; continue
        if cur_hunk is not None and cur_file is not None:
            if line.startswith("+"):
                cur_hunk["changes"].append({"type": "add", "line_number": new_ln, "content": line[1:]}); new_ln += 1
            elif line.startswith("-"):
                cur_hunk["changes"].append({"type": "remove", "line_number": old_ln, "content": line[1:]}); old_ln += 1
            elif line.startswith(" "):
                old_ln += 1; new_ln += 1
    if cur_file is not None:
        if cur_hunk is not None: cur_file["hunks"].append(cur_hunk)
        result.append(cur_file)
    return result

def group_lines(changes):
    if not changes: return []
    changes = sorted(changes, key=lambda x: x["line_number"])
    grouped, start, end, content = [], changes[0]["line_number"], changes[0]["line_number"], [changes[0]["content"]]
    for i in range(1, len(changes)):
        if changes[i]["line_number"] == changes[i-1]["line_number"] + 1:
            end = changes[i]["line_number"]; content.append(changes[i]["content"])
        else:
            grouped.append({"start": start, "end": end, "content": content})
            start = end = changes[i]["line_number"]; content = [changes[i]["content"]]
    grouped.append({"start": start, "end": end, "content": content})
    return grouped

def diff_to_json(diff_text):
    add_by, rem_by = {}, {}
    for fe in (f for f in parse_diff(diff_text) if is_code_file(f["new_file"])):
        fn = fe["new_file"]; add_by[fn] = []; rem_by[fn] = []
        for hunk in fe["hunks"]:
            for ch in hunk["changes"]:
                (add_by if ch["type"] == "add" else rem_by)[fn].append({"line_number": ch["line_number"], "content": ch["content"]})
    return {"added": {f: group_lines(c) for f, c in add_by.items()}, "removed": {f: group_lines(c) for f, c in rem_by.items()}}

def save_file_version(case, commit, path, dest_dir):
    r = subprocess.run(["git", "show", f"{commit}:{path}"], cwd=case["repo_path"], capture_output=True, text=True, errors="replace")
    if r.returncode != 0: return False
    dest = dest_dir / path; dest.parent.mkdir(parents=True, exist_ok=True); dest.write_text(r.stdout, encoding="utf-8"); return True

def process_commit(case, commit, out_dir):
    files = modified_code_files(case, commit)
    if not files: return None
    out_dir.mkdir(parents=True, exist_ok=True)
    parent = git(case, "rev-parse", f"{commit}^1")
    diff = subprocess.run(["git", "show", commit], cwd=case["repo_path"], capture_output=True, text=True, errors="replace", check=True).stdout
    (out_dir / f"{commit}.diff").write_text(diff, encoding="utf-8")
    for f in files:
        save_file_version(case, commit, f, out_dir / "current"); save_file_version(case, parent, f, out_dir / "parent")
    j = diff_to_json(diff)
    (out_dir / f"{commit}.json").write_text(json.dumps(j, indent=4), encoding="utf-8")
    return {"parent": parent, "files": sorted(files), "added_ranges": sum(len(v) for v in j["added"].values()),
            "removed_ranges": sum(len(v) for v in j["removed"].values())}

def main():
    case = load_case()
    base_out = case["dir"] / "same_file" / case["owner"] / case["repo"] / case["c1"]
    summary = {"C1": process_commit(case, case["c1"], base_out), "later": {}}
    later = later_commits(case)
    for h in later:
        summary["later"][h] = process_commit(case, h, base_out / "latercommit" / h)
    (case["dir"] / "extract_summary.json").write_text(json.dumps(summary, indent=1))
    pairs = [{"author": case["owner"], "repo": case["repo"], "base_commit": case["c1"], "later_commit": h, "cve_id": case["cve"]}
             for h, s in summary["later"].items() if s]
    (case["dir"] / "input_commits.json").write_text(json.dumps(pairs, indent=2))
    print(f"C1 {case['c1'][:10]}: {summary['C1']}")
    print(f"later commits: {len(later)} listed, {len(pairs)} touch code files -> input_commits.json")
    for p in pairs[:40]:
        s = summary["later"][p["later_commit"]]
        print(f"  {p['later_commit'][:10]} +{s['added_ranges']:2d}/-{s['removed_ranges']:2d} ranges  {', '.join(s['files'])[:100]}")

if __name__ == "__main__":
    main()
