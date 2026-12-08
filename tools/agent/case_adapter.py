#!/usr/bin/env python3
"""Build the agent's three input files (<case>/agent_inputs/) for one (C1, Ci) pair from a case directory:
  - cve_description.json : [{cve_id, description, cwe_id, all_urls}]
  - commits_data.jsonl   : per commit {commit_hash, author, repo, message, diff, issues, pulls}
  - slicing.jsonl        : per pair {base_commit, later_commit, intersection_snippets}
"""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from case import git
from intent_scope import diff_no_msg


def _diff_path(case, ci):
    base = case["dir"] / "same_file" / case["owner"] / case["repo"] / case["c1"]
    return base / f"{case['c1']}.diff" if ci == case["c1"] else base / "latercommit" / ci / f"{ci}.diff"


def _read_diff(case, ci):
    p = _diff_path(case, ci)
    if p.exists():
        raw = p.read_text(errors="ignore")
    else:
        try:
            raw = git(case, "show", "--no-color", ci)
        except Exception:
            raw = ""
    # Diff without the commit-message header and documentation/release-notes files; capped (env AGENT_DIFF_CAP).
    return diff_no_msg(raw, int(os.environ.get("AGENT_DIFF_CAP", "6000"))) if raw else ""


def _commit_row(case, h):
    # Only the commit subject line is passed as the message.
    try:
        subject = git(case, "log", "-1", "--format=%s", h).strip()
    except Exception:
        subject = ""
    return {"commit_hash": h, "author": case["owner"], "repo": case["repo"],
            "message": subject, "diff": _read_diff(case, h), "issues": [], "pulls": []}


def _slice_snippets(case, ci):
    pv = case["dir"] / "result" / "prompts_v3.jsonl"
    if not pv.exists():
        return ""
    for line in pv.read_text().splitlines():
        r = json.loads(line)
        if r.get("later_commit") == ci:
            # The full Phase-2 user turn (CVE header + slice-intersection stats + snippets).
            msgs = (r.get("body") or {}).get("messages", [])
            full = next((m.get("content") for m in msgs if m.get("role") == "user"), None)
            return full or r.get("intersection_snippets", "") or ""
    return ""


def build_agent_inputs(case, ci, out_dir=None):
    """Write the 3 files for the (c1, ci) pair; return their paths + the slice snippets."""
    out = Path(out_dir) if out_dir else (case["dir"] / "agent_inputs")
    out.mkdir(parents=True, exist_ok=True)
    cve = case["cve"]

    cve_json = [{
        "cve_id": cve,
        "description": case.get("cve_description", ""),
        "cwe_id": case.get("cwe", ""),
        "all_urls": [f"https://nvd.nist.gov/vuln/detail/{cve}"],
    }]
    (out / "cve_description.json").write_text(json.dumps(cve_json, indent=2))

    rows = [_commit_row(case, case["c1"]), _commit_row(case, ci)]
    (out / "commits_data.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))

    snippets = _slice_snippets(case, ci)
    (out / "slicing.jsonl").write_text(json.dumps(
        {"base_commit": case["c1"], "later_commit": ci, "intersection_snippets": snippets}, ensure_ascii=False) + "\n")

    return {
        "cve_json_path": str(out / "cve_description.json"),
        "commits_jsonl_path": str(out / "commits_data.jsonl"),
        "slicing_jsonl_path": str(out / "slicing.jsonl"),
        "snippets": snippets,
    }
