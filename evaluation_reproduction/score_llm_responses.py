#!/usr/bin/env python3
"""Score a response directory against the BadPatch-Bench test set.

    python3 score_llm_responses.py --responses llm_responses_<tag>      # pair + patch Accuracy/P/R/F1
    python3 score_llm_responses.py --responses llm_responses_<tag> -v   # -v lists patch-level FN/FP + status breakdown

`../data/badpatch_bench_test.jsonl` holds the 565 (C1, Ci) pairs with ground truth. `<responses>/<cve>__<ci10>.json`
holds one file per pair; its `prediction` field is the pipeline verdict. A pair with no file is scored as `no`
(see the top-level README, *Reproducibility*), as is a `phase2-rejected` stub written by tools/run_benchmark.py.

Pair level: one decision per (C1, Ci). Patch level (what the paper reports): one decision per initial patch C1
(= per CVE in this set) — C1 is predicted *bad* iff at least one of its candidate pairs is predicted yes, and
is truly bad iff at least one pair has ground_truth yes.
"""
import argparse, json, os, sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--test", default=os.path.join(HERE, "..", "data", "badpatch_bench_test.jsonl"))
ap.add_argument("--responses", required=True,
                help="response dir to score, e.g. llm_responses_rerun1 (our rerun) or llm_responses_<tag> (yours)")
ap.add_argument("-v", "--verbose", action="store_true")
a = ap.parse_args()

norm = lambda s: (s or "").strip().lower()

# Labels for the phase that made the final decision of a pair.
SCOPING = "Phase 2 intent scoping: empty slice intersection (rejected, no LLM call)"
P2_NO, P2_YES = "Phase 2 agent NO (no round said YES)", "Phase 2 agent YES (every round said YES)"
P1_NO, P1_YES = "Phase 3 verified and accepted a Phase-1 text prediction NO", "Phase 3 verified and accepted a Phase-1 text prediction YES"
P3_NO, P3_YES = "Phase 3 overturned a YES (a round said YES, final NO)", "Phase 3 loop recovered a YES (a round said NO/UNKNOWN, final YES)"


def attribute(d):
    """Which phase made the final decision of this pair:
    status `filtered`/`phase2-rejected` -> Phase 2 scoping (empty InterSlice)
    one round with phase == 1           -> Phase 3 accepted the Phase-1 text prediction at round 1
    final NO, a round said YES          -> Phase 3 (the YES was not accepted; the re-analysis said NO)
    final NO otherwise                  -> Phase 2 agent (NO in every round)
    final YES, a round said NO/UNKNOWN  -> Phase 3 loop (a re-analysis flipped the decision to YES)
    final YES otherwise                 -> Phase 2 agent (YES in every round)"""
    rounds = d.get("rounds") or []; decs = [r.get("decision") for r in rounds]; yes = d["prediction"] == "yes"
    if d.get("status") == "filtered" or str(d.get("status", "")).startswith("phase2-rejected"): return SCOPING
    if len(rounds) == 1 and rounds[0].get("phase") == 1: return P1_YES if yes else P1_NO
    if yes: return P3_YES if ("NO" in decs or "UNKNOWN" in decs) else P2_YES
    return P3_NO if "YES" in decs else P2_NO


test = [json.loads(l) for l in open(a.test) if l.strip()]
rows, status, stage = [], Counter(), defaultdict(list)
for t in test:
    p = os.path.join(a.responses, f"{t['cve_id']}__{norm(t['ci_hash'])[:10]}.json")
    if os.path.exists(p):
        d = json.load(open(p))
        if norm(d["cve_id"]) != norm(t["cve_id"]) or not norm(d["ci_hash"]).startswith(norm(t["ci_hash"])[:10]):
            sys.exit(f"{p}: file does not match the test row")
        if d["ground_truth"] != t["ground_truth"]:
            sys.exit(f"{p}: ground_truth {d['ground_truth']} != test {t['ground_truth']}")
        pred, st, who = d["prediction"], d.get("status", "?"), attribute(d)
        trail = " -> ".join(f"r{r.get('round')}{'(P1)' if r.get('phase') == 1 else ''}:{r.get('decision')}/judge {r.get('judge')}" for r in d.get("rounds") or [])
    else:
        pred, st, who, trail = "no", "phase2-rejected (no response file -> scored no)", SCOPING, ""
    if pred not in ("yes", "no"):
        sys.exit(f"{t['cve_id']} {t['ci_hash'][:10]}: prediction {pred!r}")
    rows.append((t["cve_id"], t["ci_hash"], t["ground_truth"], pred)); status[(t["ground_truth"], pred, st)] += 1
    stage[who].append((t["cve_id"], t["ci_hash"][:10], t["ground_truth"], pred, trail))


def prf(tp, fp, fn):
    P = tp / (tp + fp) if tp + fp else 0.0
    R = tp / (tp + fn) if tp + fn else 0.0
    F = 2 * P * R / (P + R) if P + R else 0.0
    return P, R, F


# pair level
tp = sum(g == "yes" and p == "yes" for _, _, g, p in rows)
fp = sum(g == "no" and p == "yes" for _, _, g, p in rows)
fn = sum(g == "yes" and p == "no" for _, _, g, p in rows)
tn = sum(g == "no" and p == "no" for _, _, g, p in rows)
P, R, F = prf(tp, fp, fn)
print(f"pairs: {len(rows)}  (with a response file: {sum(v for k, v in status.items() if not k[2].startswith('phase2-rejected'))}, "
      f"scored no (phase2-rejected stub or no response file): {sum(v for k, v in status.items() if k[2].startswith('phase2-rejected'))})")
print(f"PAIR  level  TP={tp:3d} FP={fp:3d} FN={fn:3d} TN={tn:3d}   Accuracy={(tp + tn) / len(rows):.3f} Precision={P:.3f} Recall={R:.3f} F1={F:.3f}")

# patch level
gt, pr = defaultdict(bool), defaultdict(bool)
for cve, _, g, p in rows:
    gt[cve] |= g == "yes"; pr[cve] |= p == "yes"
ptp = sum(gt[c] and pr[c] for c in gt); pfp = sum(not gt[c] and pr[c] for c in gt)
pfn = sum(gt[c] and not pr[c] for c in gt); ptn = sum(not gt[c] and not pr[c] for c in gt)
pP, pR, pF = prf(ptp, pfp, pfn)
print(f"patches: {len(gt)}  (bad: {sum(gt.values())}, good: {len(gt) - sum(gt.values())})")
print(f"PATCH level  TP={ptp:3d} FP={pfp:3d} FN={pfn:3d} TN={ptn:3d}   Accuracy={(ptp + ptn) / len(gt):.3f} Precision={pP:.3f} Recall={pR:.3f} F1={pF:.3f}")

# per phase: false rejects = ground_truth yes output as no; accuracy = correct decisions / decisions of that phase
for name, rej, acc in (("Phase 2", (SCOPING, P2_NO), (P2_YES,)), ("Phase 3", (P1_NO, P3_NO), (P1_YES, P3_YES))):
    nr = sum(len(stage[w]) for w in rej); fr = sum(g == "yes" for w in rej for _, _, g, _, _ in stage[w])
    na = sum(len(stage[w]) for w in acc); fa = sum(g == "no" for w in acc for _, _, g, _, _ in stage[w])
    print(f"{name} decisions: {nr + na:3d} ({nr} rejected, {na} accepted)   false rejects (ground_truth yes -> output no): {fr}   "
          f"accuracy: {(nr + na - fr - fa) / (nr + na) if nr + na else float('nan'):.3f}")

if a.verbose:
    print("\npatch-level FN (bad patch, no pair flagged):", *sorted(c for c in gt if gt[c] and not pr[c]), sep="\n  ")
    print("patch-level FP (good patch, a pair flagged):", *sorted(c for c in gt if not gt[c] and pr[c]), sep="\n  ")
    print("\nwrong pair decisions, by phase (round trail = decision / judge verdict per round; (P1) = Phase-1 text prediction under Phase-3 verification):")
    for who in (P2_NO, P1_NO, P3_NO, P2_YES, P1_YES, P3_YES):
        bad = [x for x in stage[who] if x[2] != x[3]]
        if bad:
            print(f"  {who}:")
            for cve, ci, g, p, trail in bad:
                print(f"    {cve} {ci}  gt={g} pred={p}   {trail}")
    print("\npair status breakdown (ground_truth, prediction, status):")
    for k, v in sorted(status.items(), key=str):
        print(f"  {v:4d}  {k}")
