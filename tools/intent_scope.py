#!/usr/bin/env python3
"""Compute the Intent Scope (intersection of the C1 slice and each Ci slice) and write the Phase-2 prompts.

Reads <case>/manifest.json and the slice3.sc outputs; writes <case>/result/prompts_v3.jsonl (one request per Ci)
and the per-pair intersection JSON under same_file/<owner>/<repo>/<c1>/mincover_v3/. Shared lines are split into
CORE (on a changed line of C1 or Ci) and CONTEXT (other reached lines).

Usage: python3 tools/intent_scope.py --case <case_dir>
"""
import json, re, sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from case import load_case

SLICE_DIR = "analyse_result3"
MINCOVER  = "mincover_v3"
MODEL     = "qwen3-14b"
MAX_CONTEXT_LINES = 40
KEEP_LABELS = {"IDENTIFIER", "CALL", "LITERAL", "RETURN", "METHOD_PARAMETER_IN"}
TRIVIAL = re.compile(r"^(else:?|pass|try:|finally:|break|continue|return|\}|\{|\)|\]|\);|end|#.*)$")

Identifier = Tuple[Optional[str], Optional[int], str, str]
ItemKey    = Tuple[str, str]

_lines_cache: Dict[Path, List[str]] = {}
def read_line(path: Path, ln: int) -> Optional[str]:
    if ln <= 0: return None
    if path not in _lines_cache:
        try: _lines_cache[path] = path.read_text(encoding="utf-8", errors="replace").split("\n")
        except Exception: _lines_cache[path] = []
    xs = _lines_cache[path]
    return xs[ln - 1] if ln <= len(xs) else None

def is_trivial(code: str) -> bool:
    c = code.strip(); return len(c) < 3 or bool(TRIVIAL.match(c))

def snapshot_root(manifest, commit, side) -> Optional[Path]:
    for e in manifest:
        if e["commit"] == commit and e["side"] == side: return Path(e["snapshot"])
    return None

def changed_lines(commit_dir: Path, commit: str, side: str) -> Set[Tuple[str, int]]:
    j = json.loads((commit_dir / f"{commit}.json").read_text()); out = set()
    for f, ranges in j["added" if side == "ADDED" else "removed"].items():
        for r in ranges: out.update((f, ln) for ln in range(r["start"], r["end"] + 1))
    return out

def collect_occurrences(commit_dir: Path, commit: str, label: str, manifest) -> List[Dict[str, Any]]:
    occs = []
    for side in ("ADDED", "REMOVED"):
        side_dir = commit_dir / SLICE_DIR / side
        if not side_dir.is_dir(): continue
        snap = snapshot_root(manifest, commit, side)
        if snap is None: continue
        changed = changed_lines(commit_dir, commit, side)
        for jp in sorted(side_dir.glob("*.json")):
            d = json.loads(jp.read_text()); a = d.get("analysis", {}); seen = set()
            for n in d.get("firstLayer", []):
                if n.get("label") not in KEEP_LABELS: continue
                ln_s = str(n.get("lineNumber", "")); f = n.get("file") or a.get("file_name")
                if not ln_s.isdigit() or not f: continue
                ln = int(ln_s)
                if (f, ln) in seen: continue
                seen.add((f, ln))
                src = read_line(snap / f, ln)
                if src is None: continue
                code = src.strip()
                if not code or is_trivial(code): continue
                occs.append({"commit": label, "side": side, "file": f, "hit": ln, "code": code,
                             "depth": int(n.get("depth", 0)), "method": n.get("method", "?"), "changed": (f, ln) in changed,
                             "identifier_name": a.get("identifier"), "identifier_decl_line": a.get("line")})
    return occs

def build_identifier_index(shared, occs, commit, side):
    key_to_idx = {k: i for i, k in enumerate(shared)}
    id_to_items: Dict[Identifier, Set[int]] = defaultdict(set); bucket = defaultdict(list)
    for o in occs:
        if o["commit"] != commit or o["side"] != side: continue
        k = (o["file"], o["code"])
        if k not in key_to_idx: continue
        ident = (o["identifier_name"], o["identifier_decl_line"], o["commit"], o["side"])
        id_to_items[ident].add(key_to_idx[k]); bucket[(ident, key_to_idx[k])].append(o)
    rep = {k: sorted(v, key=lambda o: (o["depth"], o["hit"]))[0] for k, v in bucket.items()}
    return id_to_items, rep

def greedy_min_cover(shared, occs, commit, side):
    id_to_items, rep = build_identifier_index(shared, occs, commit, side)
    uncovered = set(range(len(shared))); chosen = []; cov = {}
    while uncovered:
        best = best_key = None; best_gain = set()
        for ident, covered in id_to_items.items():
            gain = covered & uncovered
            if not gain: continue
            k = (-len(gain), ident[1] if isinstance(ident[1], int) else 10**9, str(ident[0] or ""), ident[3])
            if best_key is None or k < best_key: best, best_key, best_gain = ident, k, gain
        if best is None: break
        chosen.append(best); cov[best] = sorted(best_gain); uncovered -= best_gain
    return chosen, cov, rep

def process_pair(case, ci, manifest) -> Optional[Dict]:
    c1 = case["c1"]
    base_dir = case["dir"] / "same_file" / case["owner"] / case["repo"] / c1; later_dir = base_dir / "latercommit" / ci
    if not (base_dir / SLICE_DIR).is_dir() or not (later_dir / SLICE_DIR).is_dir(): return None
    base_occs = collect_occurrences(base_dir, c1, "BASE", manifest); later_occs = collect_occurrences(later_dir, ci, "LATER", manifest)
    if not base_occs or not later_occs: return None
    shared = sorted({(o["file"], o["code"]) for o in base_occs} & {(o["file"], o["code"]) for o in later_occs})
    all_occs = base_occs + later_occs; blocks = {"BASE": [], "LATER": []}
    for commit in ("BASE", "LATER"):
        for side in ("ADDED", "REMOVED"):
            chosen, cov, rep = greedy_min_cover(shared, all_occs, commit, side)
            for ident in chosen:
                lines = [{"file": rep[(ident, i)]["file"], "line": rep[(ident, i)]["hit"], "code": rep[(ident, i)]["code"], "depth": rep[(ident, i)]["depth"],
                          "method": rep[(ident, i)]["method"], "changed_here": rep[(ident, i)]["changed"]} for i in cov[ident]]
                blocks[commit].append({"identifier": {"name": ident[0], "decl_line": ident[1]}, "side": side,
                                       "lines": sorted(lines, key=lambda l: (l["depth"], l["file"], l["line"]))})
    changed_keys = {(o["file"], o["code"]) for o in all_occs if o["changed"]}
    core = [k for k in shared if k in changed_keys]; shared_files = sorted({k[0] for k in shared})
    later_cur = snapshot_root(manifest, ci, "ADDED") or (case["dir"] / "snapshots" / ci)
    deleted = [f for f in shared_files if not (later_cur / f).exists()]
    return {"author": case["owner"], "repository": case["repo"], "base_commit_hash": c1, "later_commit_hash": ci,
            "shared_items_count": len(shared), "core_items_count": len(core), "shared_files": shared_files, "files_deleted_in_later": deleted,
            "base_slice_size": len({(o['file'], o['hit']) for o in base_occs}), "later_slice_size": len({(o['file'], o['hit']) for o in later_occs}),
            "final": blocks}

def intersection_text(mc: Optional[Dict]) -> str:
    if not mc or mc["shared_items_count"] == 0: return "No code intersections found between C1 and C2."
    out = []
    if mc.get("files_deleted_in_later"):
        out.append("**Note:** C2 deletes the following file(s) entirely, so every C1 line in them is trivially 'shared': "
                   + ", ".join(mc["files_deleted_in_later"]) + ". Treat this as removal, not as a fix continuation, unless the same logic is re-added elsewhere.\n")
    for label, tag in (("BASE", "C1"), ("LATER", "C2")):
        for blk in mc["final"][label]:
            core = [l for l in blk["lines"] if l["changed_here"]]; ctx = [l for l in blk["lines"] if not l["changed_here"]][:MAX_CONTEXT_LINES]
            out.append(f"### {tag} slice from `{blk['identifier']['name']}` (line {blk['identifier']['decl_line']}, {blk['side'].lower()} side)")
            if core:
                out.append(f"**Core (changed lines of {tag} that C{'2' if tag == 'C1' else '1'}'s slice also reaches):**")
                out += [f"/* {l['file']}:{l['line']} d{l['depth']} {l['method']} */ {l['code']}" for l in core]
            if ctx:
                out.append("**Context (reached by data flow):**")
                out += [f"/* {l['file']}:{l['line']} d{l['depth']} {l['method']} */ {l['code']}" for l in ctx]
                if len(blk["lines"]) - len(core) > MAX_CONTEXT_LINES: out.append(f"... ({len(blk['lines']) - len(core) - MAX_CONTEXT_LINES} more context lines omitted)")
            out.append("")
    return "\n".join(out).strip()

CODE_EXT = ('.c', '.cpp', '.cc', '.cxx', '.c++', '.h', '.hpp', '.hh', '.hxx', '.h++', '.py', '.java')
MAX_DIFF_CHARS = 9000

def split_diff(diff_text: str, priority_files=()):
    """Return (commit message, diff restricted to non-test code files; hunks of priority_files first)."""
    head, _, rest = diff_text.partition("diff --git")
    msg = "\n".join(l.strip() for l in head.splitlines()[4:] if l.strip()) or "(no message)"
    keep = []
    for chunk in ("diff --git" + rest).split("diff --git")[1:]:
        fname = chunk.split(" b/", 1)[1].split("\n", 1)[0] if " b/" in chunk else ""
        if fname.endswith(CODE_EXT) and "test" not in fname.lower(): keep.append((0 if fname in priority_files else 1, "diff --git" + chunk))
    diff = "".join(c for _, c in sorted(keep, key=lambda x: x[0]))
    if len(diff) > MAX_DIFF_CHARS: diff = diff[:MAX_DIFF_CHARS] + f"\n... (diff truncated, {len(diff) - MAX_DIFF_CHARS} more chars)\n"
    return msg, diff or "(no code-file changes)"

# System prompt of the Phase-2 request.
TRAIN_SYSTEM = ("You audit security patches. Given a CVE's initial patch C1 and a later commit Ci (with their "
 "diffs and the interprocedural forward-slice intersection), decide whether Ci is a FUTURE COMMIT of C1.\n"
 "- A future commit shares C1's PATCHING INTENT: the same vulnerability CONTEXT and the same security PROPERTY "
 "(implementation may differ). If a true future commit exists, C1 is a bad patch.\n"
 "- INCOMPLETE: C1 left the same vulnerability reachable (a path/branch was missed); Ci extends the fix.\n"
 "- INCORRECT: C1's own change introduced a new defect; Ci repairs it.\n"
 "- Otherwise Ci is unrelated (negative).\n"
 "Reason step by step inside <think>...</think>, then output exactly:\nDECISION: YES|NO\nPATCH_TYPE: "
 "incomplete|incorrect|n/a\nCONFIDENCE: high|medium|low")

# documentation / release-notes / changelog files excluded from the diffs shown to the model
_DOC_RE = re.compile(r"(^|/)(docs?|release[-_]?notes?|changelog|changes|news|history|whatsnew)(/|[._-]|$)"
                     r"|\.(rst|md|markdown|adoc|textile|pot|po|rdoc)$", re.I)

def is_doc_file(path: str) -> bool:
    return bool(_DOC_RE.search(path or ""))

def diff_no_msg(diff_text: str, cap: int) -> str:
    """Diff with the commit-message header and documentation files removed, capped at `cap` chars."""
    idx = diff_text.find("diff --git")
    body = (diff_text[idx:] if idx >= 0 else diff_text).strip()
    kept = []
    for chunk in body.split("diff --git")[1:]:
        fname = chunk.split(" b/", 1)[1].split("\n", 1)[0].strip() if " b/" in chunk else ""
        if not is_doc_file(fname):
            kept.append("diff --git" + chunk)
    body = "".join(kept).strip() or "(no non-documentation file changes)"
    return (body[:cap] + f"\n... (diff truncated, {len(body) - cap} more chars)") if len(body) > cap else body

def make_prompt(case, ci, mc) -> Dict:
    text = intersection_text(mc); a, r, c1 = case["owner"], case["repo"], case["c1"]
    base_dir = case["dir"] / "same_file" / a / r / c1
    st = mc or {}
    c1_diff = diff_no_msg((base_dir / f"{c1}.diff").read_text(errors="ignore"), 20000)
    ci_diff = diff_no_msg((base_dir / "latercommit" / ci / f"{ci}.diff").read_text(errors="ignore"), 20000)
    shared_files = ", ".join(st.get("shared_files", [])) or "(none)"
    prompt = "\n".join([
        f"**Repository:** {a}/{r}", f"**CVE:** {case['cve']}",
        f"**CVE Description:** {case.get('cve_description', '(not available)')}",
        f"**CWE:** {case.get('cwe', '(unknown)')}", f"**Language:** {case.get('language', '')}", "",
        "## Slice intersection (interprocedural forward slices of C1 and Ci)",
        f"shared items: {st.get('shared_items_count', 0)} | core (on a changed line): {st.get('core_items_count', 0)} | "
        f"shared files: {shared_files}", "", text, "",
        "## C1 diff (the initial patch under audit)", "```diff", c1_diff, "```", "",
        "## Ci diff (the later candidate commit)", "```diff", ci_diff, "```", "",
        "Decide whether Ci is a *future commit* of C1. Reason step by step inside <think>...</think>, then output "
        "exactly three lines: DECISION: YES|NO / PATCH_TYPE: incomplete|incorrect|n/a / CONFIDENCE: high|medium|low."])
    stats_keys = ("shared_items_count", "core_items_count", "shared_files", "files_deleted_in_later", "base_slice_size", "later_slice_size")
    return {"custom_id": f"{a}_{r}_{c1}_{ci}", "repository": f"{a}/{r}", "base_commit": c1, "later_commit": ci,
            "intersection_snippets": text, "intersection_stats": {k: mc[k] for k in stats_keys} if mc else None,
            "body": {"model": MODEL, "messages": [{"role": "system", "content": TRAIN_SYSTEM}, {"role": "user", "content": prompt}]}}

def main():
    case = load_case()
    pairs = json.loads((case["dir"] / "input_commits.json").read_text()); manifest = json.loads((case["dir"] / "manifest.json").read_text())
    out_jsonl = case["dir"] / "result" / "prompts_v3.jsonl"; out_jsonl.parent.mkdir(exist_ok=True)
    base_dir = case["dir"] / "same_file" / case["owner"] / case["repo"] / case["c1"]; rows = []
    with out_jsonl.open("w") as pout:
        for p in pairs:
            ci = p["later_commit"]; mc = process_pair(case, ci, manifest)
            if mc:
                d = base_dir / MINCOVER; d.mkdir(exist_ok=True); (d / f"{case['c1']}_{ci}.json").write_text(json.dumps(mc, indent=2))
            pout.write(json.dumps(make_prompt(case, ci, mc), ensure_ascii=False) + "\n")
            rows.append((ci[:10], mc["shared_items_count"] if mc else 0, mc["core_items_count"] if mc else 0, mc["base_slice_size"] if mc else 0,
                         mc["later_slice_size"] if mc else 0, (",".join(mc["shared_files"]) + (" [DELETED in Ci]" if mc["files_deleted_in_later"] else "")) if mc else "-"))
    print(f"{'later':10} {'shared':>6} {'core':>4} {'|C1|':>5} {'|Ci|':>5}  shared files")
    for row in rows: print(f"{row[0]:10} {row[1]:6d} {row[2]:4d} {row[3]:5d} {row[4]:5d}  {row[5]}")
    print(f"-> {out_jsonl}")

if __name__ == "__main__":
    main()
