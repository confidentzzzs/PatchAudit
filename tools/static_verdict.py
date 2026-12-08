#!/usr/bin/env python3
"""Compute the static-analysis verdict for a (C1, C2) pair from the CodeQL / Semgrep outputs of tools/static_scan.py.

  scope     = files changed by C1 or C2  ∪  files reached by their slices (when tools/slice3.sc has run)
  state(X)  = {(file, function, rule)} findings of snapshot X inside scope   (function via Python ast; "*" otherwise)
  Δ1        = state(C1_pre) -> state(C1_post)     what C1 removed / introduced
  Δ2        = state(C2_pre) -> state(C2_post)     what C2 removed / introduced
  R         = state(C1_post) ∩ state(C2_pre)       findings that survived C1 and were still there before C2
  family    = CWE ids of the rule (CodeQL tags / Semgrep metadata), else the rule id
  POSITIVE     Δ2.removed shares file (+function) and CWE family with Δ1.removed or R
  NEGATIVE     Δ2 only touches families unrelated to Δ1 / R
  INCONCLUSIVE analyzer sees nothing in scope, or Δ2 is empty (nothing to relate)
Dual consistency = conclusive analyzers do not contradict each other; an inconclusive analyzer abstains.

Usage: python3 tools/static_verdict.py --case <case_dir> [--codeql-levels error,warning] [--semgrep-cfg auto|explicit] [--file-level]
"""
import ast, json, re, sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from case import load_case

argv = sys.argv[1:]
CODEQL_LEVELS = set((argv[argv.index("--codeql-levels") + 1] if "--codeql-levels" in argv else "error,warning").split(","))
SEMGREP_CFG   = argv[argv.index("--semgrep-cfg") + 1] if "--semgrep-cfg" in argv else "auto"
FILE_LEVEL    = "--file-level" in argv
Finding = Tuple[str, str, str]

case = load_case(); STATIC = case["dir"] / "static"
if not case.get("c2") or not (STATIC / "commits.txt").exists():
    print("static_verdict: no c2 / no static scan (end-to-end 'auto' mode) — skipping advisory verdict"); sys.exit(0)
commits = dict(kv.split("=") for kv in (STATIC / "commits.txt").read_text().split())
C1, C2 = commits["C1_post"], commits["C2_post"]
SNAP = {k: case["dir"] / "snapshots" / v for k, v in commits.items()}

def changed_files(commit_dir: Path, h: str) -> Set[str]:
    p = commit_dir / f"{h}.json"
    if not p.exists(): return set()
    j = json.loads(p.read_text()); return {f for side in ("added", "removed") for f, r in j[side].items() if r}

def slice_files(commit_dir: Path) -> Set[str]:
    return {n["file"] for jp in (commit_dir / "analyse_result3").rglob("*.json") for n in json.loads(jp.read_text()).get("firstLayer", []) if n.get("file")}

base_dir = case["dir"] / "same_file" / case["owner"] / case["repo"] / C1; c2_dir = base_dir / "latercommit" / C2
SCOPE = changed_files(base_dir, C1) | changed_files(c2_dir, C2) | slice_files(base_dir) | slice_files(c2_dir)

_fn_cache: Dict[Path, List[Tuple[int, int, str]]] = {}
def enclosing_function(path: Path, line: Optional[int]) -> str:
    if FILE_LEVEL or line is None or path.suffix != ".py": return "*"
    if path not in _fn_cache:
        spans = []
        try:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8", errors="replace"))):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)): spans.append((node.lineno, getattr(node, "end_lineno", node.lineno), node.name))
        except Exception: pass
        _fn_cache[path] = spans
    best = None
    for s, e, name in _fn_cache[path]:
        if s <= line <= e and (best is None or (s, -e) > (best[0], -best[1])): best = (s, e, name)
    return best[2] if best else "<module>"

def codeql_findings(role: str):
    _p = STATIC / "codeql" / f"{commits[role]}.sarif"
    if not _p.exists(): return set(), {}, []   # snapshot not scanned -> no findings
    sarif = json.loads(_p.read_text()); st, fam, detail = set(), {}, []
    for run in sarif.get("runs", []):
        rules = {r["id"]: r for r in run["tool"]["driver"].get("rules", [])}
        for r in run.get("results", []):
            rid = r["ruleId"]; rule = rules.get(rid, {})
            level = r.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
            if level not in CODEQL_LEVELS: continue
            cwes = {t.split("/")[-1].upper() for t in rule.get("properties", {}).get("tags", []) if t.startswith("external/cwe/")}; fam[rid] = cwes or {rid}
            for loc in r.get("locations", []):
                f = loc["physicalLocation"]["artifactLocation"]["uri"].lstrip("/")
                if f not in SCOPE: continue
                ln = loc["physicalLocation"].get("region", {}).get("startLine"); fn = enclosing_function(SNAP[role] / f, ln)
                st.add((f, fn, rid)); detail.append({"file": f, "fn": fn, "line": ln, "rule": rid, "level": level, "cwe": sorted(cwes), "msg": r["message"]["text"][:160]})
    return st, fam, detail

def semgrep_findings(role: str):
    _p = STATIC / "semgrep" / f"{commits[role]}.{SEMGREP_CFG}.json"
    if not _p.exists(): return set(), {}, []   # snapshot not scanned -> no findings
    d = json.loads(_p.read_text()); st, fam, detail = set(), {}, []
    for r in d.get("results", []):
        f = r["path"].split(f"snapshots/{commits[role]}/", 1)[-1]
        if f not in SCOPE: continue
        rid = r["check_id"]; raw = r["extra"].get("metadata", {}).get("cwe", []); raw = [raw] if isinstance(raw, str) else raw
        cwes = {m.group(0).upper() for c in raw for m in [re.search(r"CWE-\d+", str(c), re.I)] if m}; fam[rid] = cwes or {rid}
        ln = r["start"]["line"]; fn = enclosing_function(SNAP[role] / f, ln)
        st.add((f, fn, rid)); detail.append({"file": f, "fn": fn, "line": ln, "rule": rid.split(".")[-1], "severity": r["extra"].get("severity"), "cwe": sorted(cwes), "msg": r["extra"].get("message", "")[:160]})
    return st, fam, detail

def related(a: Finding, b: Finding, fam) -> bool:
    if a[0] != b[0]: return False
    if a[1] != "*" and b[1] != "*" and a[1] != b[1]: return False
    return bool(fam.get(a[2], {a[2]}) & fam.get(b[2], {b[2]}))

def evaluate(fn) -> Dict:
    states, fam, details = {}, {}, {}
    for role in ("C1_pre", "C1_post", "C2_pre", "C2_post"): states[role], f, details[role] = fn(role); fam.update(f)
    d1_removed, d1_added = states["C1_pre"] - states["C1_post"], states["C1_post"] - states["C1_pre"]
    d2_removed, d2_added = states["C2_pre"] - states["C2_post"], states["C2_post"] - states["C2_pre"]
    residual = states["C1_post"] & states["C2_pre"]; anchors = d1_removed | residual
    pos_links = [(x, y) for x in d2_removed for y in anchors if related(x, y, fam)]
    neg_links = [x for x in d2_removed | d2_added if not any(related(x, y, fam) for y in anchors)]
    if not any(states.values()): verdict, why = "inconclusive", "analyzer reports nothing inside the intent scope in any snapshot (blind to this vulnerability class)"
    elif not (d2_removed | d2_added):
        verdict, why = "inconclusive", ("C2 changes nothing the analyzer can see inside the scope" if not residual else f"C2 leaves the {len(residual)} in-scope finding(s) that survived C1 untouched; no delta to relate")
    elif pos_links: verdict, why = "positive", f"C2 removes {len({x for x, _ in pos_links})} finding(s) in the same file/function and CWE family as C1's fix or its residue"
    elif neg_links: verdict, why = "negative", "C2's static delta lies in CWE families unrelated to C1"
    else: verdict, why = "inconclusive", "mixed evidence"
    return {"verdict": verdict, "why": why, "scope_state_sizes": {k: len(v) for k, v in states.items()},
            "delta_C1": {"removed": sorted(d1_removed), "added": sorted(d1_added)}, "delta_C2": {"removed": sorted(d2_removed), "added": sorted(d2_added)},
            "residual_after_C1_before_C2": sorted(residual), "positive_links": [(list(x), list(y)) for x, y in pos_links], "unrelated_delta": sorted(neg_links),
            "in_scope_findings": details}

report = {"case": case["cve"], "commits": commits, "scope_files": sorted(SCOPE), "codeql_levels": sorted(CODEQL_LEVELS), "semgrep_cfg": SEMGREP_CFG,
          "granularity": "file" if FILE_LEVEL else "function", "analyzers": {}}
for name, fn in (("codeql", codeql_findings), ("semgrep", semgrep_findings)):
    r = evaluate(fn); report["analyzers"][name] = r
    print(f"== {name:8s} verdict = {r['verdict'].upper():13s} {r['why']}")
    print(f"   in-scope state sizes: {r['scope_state_sizes']}")
    print(f"   Δ1 (C1): -{r['delta_C1']['removed']} +{r['delta_C1']['added']}")
    print(f"   Δ2 (C2): -{r['delta_C2']['removed']} +{r['delta_C2']['added']}")
    print(f"   residual after C1 / before C2: {r['residual_after_C1_before_C2']}")
    if r["positive_links"]: print(f"   positive links: {r['positive_links']}")
vs = {k: v["verdict"] for k, v in report["analyzers"].items()}; conclusive = {k: v for k, v in vs.items() if v != "inconclusive"}
report["dual_consistency"] = len(set(conclusive.values())) <= 1
report["static_vote"] = next(iter(set(conclusive.values())), "inconclusive") if report["dual_consistency"] else "conflict"
print(f"scope ({len(SCOPE)} files): {sorted(SCOPE)}")
print(f"dual-consistency: {report['dual_consistency']}  ->  static vote: {report['static_vote'].upper()}")
out = STATIC / f"static_verdict.{SEMGREP_CFG}.json"; out.write_text(json.dumps(report, indent=1)); print("->", out)
