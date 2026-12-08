#!/usr/bin/env python3
"""Phase 3 verification of one prediction: the LLM judge (AGREE/DISAGREE on the agent's reasoning) and the
static vulnerability-state checks on the snapshots C1_pre / C1_post / C2_pre (from static/static_verdict.<cfg>.json):
  future-commit prediction : v2 = CheckSameVuln(C1_post, C2_pre)   v3 = CheckSameVuln(C1_pre, C2_pre)
  not-future prediction    : v2 = CheckSafe(C2_pre)                v3 = CheckDiffVuln(C2_pre, C1_post)
Accepted when the judge agrees and v2 or v3 holds; otherwise `unresolved` with feedback for the re-analysis.
"Same vulnerability" = a finding whose rule maps to the CVE's CWE family (else the families C1's fix removed).
"""
import json, re, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_judge import build_judge_prompt

ROLES = ("C1_pre", "C1_post", "C2_pre")


def _cwe_int(s):
    m = re.search(r"(\d+)", str(s) or "")
    return int(m.group(1)) if m else None


def _load_static(case, cfg="auto", ci=None):
    """The case's static report; it covers the (C1, C2) pair only, so None for any other candidate `ci`."""
    if ci and not _same_commit(ci, case.get("c2")):
        return None
    p = case["dir"] / "static" / f"static_verdict.{cfg}.json"
    return json.loads(p.read_text()) if p.exists() else None


def _same_commit(a, b):
    a, b = (a or "").lower(), (b or "").lower()
    return bool(a) and bool(b) and (a.startswith(b) or b.startswith(a))


def _target_cwes(case, report):
    """The CVE's CWE (preferred) else the CWE families C1's fix touched (delta_C1.removed)."""
    tc = _cwe_int(case.get("cwe"))
    if tc is not None:
        return {tc}
    fams = set()
    for a in (report or {}).get("analyzers", {}).values():
        for _f, _fn, rule in a.get("delta_C1", {}).get("removed", []):
            for det in a.get("in_scope_findings", {}).get("C1_pre", []):
                if det.get("rule") == rule:
                    fams.update(c for c in (_cwe_int(x) for x in det.get("cwe", [])) if c is not None)
    return fams


def get_vuln_states(case, cfg="auto", ci=None):
    """Per-snapshot in-scope findings keyed (analyzer, file, fn, rule); `relevant[role]` = those matching the
    target CWE family; `per_analyzer` = counts/rules shown to the agent."""
    report = _load_static(case, cfg, ci)
    if not report:
        return {"available": False, "target_cwes": [], "all": {r: set() for r in ROLES},
                "relevant": {r: set() for r in ROLES}, "per_analyzer": {}}
    target = _target_cwes(case, report)
    allf = {r: set() for r in ROLES}; rel = {r: set() for r in ROLES}; per = {}
    for name, a in report.get("analyzers", {}).items():
        fnd = a.get("in_scope_findings", {})
        pa = {"findings": {}, "relevant": {}, "rules": {}}
        for r in ROLES:
            keys, rk = set(), set()
            for f in fnd.get(r, []) or []:
                key = (name, f.get("file"), f.get("fn"), f.get("rule"))
                keys.add(key)
                cwes = {c for c in (_cwe_int(x) for x in f.get("cwe", [])) if c is not None}
                if (not target) or (cwes & target):
                    rk.add(key)
            allf[r] |= keys; rel[r] |= rk
            pa["findings"][r] = len(keys); pa["relevant"][r] = len(rk)
            pa["rules"][r] = sorted({k[3] for k in keys if k[3]})
        pa["c1_pre_detected"] = pa["relevant"]["C1_pre"] > 0
        per[name] = pa
    return {"available": True, "target_cwes": sorted(target), "all": allf, "relevant": rel, "per_analyzer": per}


def vuln_state_prongs(case, prediction, cfg="auto", ci=None):
    """The two vulnerability-state checks for the prediction direction. Returns v2, v3 plus the facts shown to
    the agent; without a static report for `ci` both checks fail."""
    st = get_vuln_states(case, cfg, ci)
    facts = {"available": st["available"], "target_cwes": st["target_cwes"], "per_analyzer": st["per_analyzer"],
             "relevant_counts": {r: len(st["relevant"][r]) for r in ROLES},
             "c1_pre_detected": len(st["relevant"]["C1_pre"]) > 0}
    if not st["available"]:
        why = ("no static report for this candidate (the static stage scans the pinned C1/C2 pair only)"
               if ci and not _same_commit(ci, case.get("c2")) else "no static report (static stage not run)")
        return {"v2": False, "v3": False, **facts, "detail": why}
    rel, allf = st["relevant"], st["all"]
    same_c1post = bool(rel["C1_post"] & rel["C2_pre"])            # CheckSameVuln(C1_post, C2_pre)
    same_c1pre = bool(rel["C1_pre"] & rel["C2_pre"])              # CheckSameVuln(C1_pre,  C2_pre)
    safe_c2pre = not rel["C2_pre"]                                # CheckSafe(C2_pre): no relevant vuln reported
    diff_vuln = bool(allf["C2_pre"] - allf["C1_post"]) and not same_c1post   # CheckDiffVuln(C2_pre, C1_post)
    v2, v3 = (same_c1post, same_c1pre) if prediction == "future-commit" else (safe_c2pre, diff_vuln)
    return {"v2": v2, "v3": v3, **facts,
            "detail": f"prediction={prediction} v2={v2} v3={v3} target={st['target_cwes']}"}


CHECK_NAMES = {"future-commit": {"v2": "CheckSameVuln(C1_post, C2_pre)", "v3": "CheckSameVuln(C1_pre, C2_pre)"},
               "not-future-commit": {"v2": "CheckSafe(C2_pre)", "v3": "CheckDiffVuln(C2_pre, C1_post)"}}


def static_states_for_agent(prongs, prediction):
    """Text for the agent's re-analysis: which checks held/failed and what each analyzer reported per snapshot."""
    names = CHECK_NAMES[prediction]
    if not prongs.get("available"):
        return f"Static vulnerability states: not available ({prongs.get('detail', 'no static report')}) — both checks fail."
    tgt = prongs.get("target_cwes") or []
    tgt_s = ("CWE-" + "/".join(str(c) for c in tgt)) if tgt else "unknown CWE (all findings counted)"
    lines = [f"Static consistency checks for your prediction ({prediction}): "
             + ", ".join(f"{k} {names[k]} = {'HOLDS' if prongs.get(k) else 'FAILED'}" for k in ("v2", "v3")),
             f"Vulnerability states (in-scope findings matching the CVE's {tgt_s}; C1_pre = before C1, C1_post = after C1, "
             f"C2_pre = just before C2): " + ", ".join(f"{r}={prongs['relevant_counts'][r]}" for r in ROLES)]
    for name, pa in prongs.get("per_analyzer", {}).items():
        lines.append(f"- {name}: " + "; ".join(
            f"{r}: {pa['findings'][r]} finding(s), {pa['relevant'][r]} matching {tgt_s}"
            + (f" [{', '.join(pa['rules'][r][:4])}]" if pa['rules'][r] else "") for r in ROLES)
            + (". It detected the CVE's CWE at C1_pre." if pa["c1_pre_detected"] else
               ". It did NOT report the CVE's CWE at C1_pre (before the fix)."))
    return "\n".join(lines)


def audit_logic(case, evidence_prompt, ans, judge_fn, judge_model, max_tokens=6000):
    """LLM judge over (agent_reasoning, agent_prediction). Returns (agree, judge_text, grounding)."""
    jt, _ = judge_fn(judge_model, build_judge_prompt(evidence_prompt, ans), max_tokens)
    agree = (re.findall(r"JUDGE\W{0,6}(AGREE|DISAGREE)", jt.upper()) or ["UNKNOWN"])[-1] == "AGREE"
    grounding = (re.findall(r"GROUNDING\W{0,6}(\d+\s*/\s*\d+)", jt) or ["?"])[-1].replace(" ", "")
    return agree, jt, grounding


def dual_consistency_validate(case, ci, ans, evidence_prompt, judge_fn, judge_model, cfg="auto",
                              max_tokens=6000, static_required=False):
    """One verification step. Returns (verdict, feedback, detail), verdict in {future-commit, not-future-commit,
    unresolved}. Accept iff judge AGREE and (v2 or v3). `static_required` is accepted for CLI compatibility and unused."""
    prediction = "future-commit" if ans["decision"] == "YES" else "not-future-commit"
    agree, jt, grounding = audit_logic(case, evidence_prompt, ans, judge_fn, judge_model, max_tokens)
    prongs = vuln_state_prongs(case, prediction, cfg, ci)
    v2, v3 = prongs["v2"], prongs["v3"]; corroborate = v2 or v3
    detail = {"judge_agree": agree, "grounding": grounding, "prediction": prediction, "corroborate": corroborate,
              **prongs, "static_facts": static_states_for_agent(prongs, prediction)}

    if agree and corroborate:
        return prediction, {}, {**detail, "judge_text": jt[:2000], "accept": "mutual-support"}
    failed = [n for n, ok in (("v2", v2), ("v3", v3)) if not ok]
    feedback = {"judge_agree": agree, "failed_static_checks": failed,
                "why": "judge disagreed" if not agree else "static checks did not corroborate"}
    return "unresolved", feedback, {**detail, "judge_text": jt[:4000]}
