#!/usr/bin/env python3
"""Phase 1 -> Phase 2 -> Phase 3 refinement loop for one case directory (non-agentic Phase 2: single prompt,
conversation history kept). Writes result/phase23_loop.<tag>.jsonl, one record per later commit.

Usage: python3 tools/refine_loop.py --case <case_dir> [--only <prefix>[,<prefix>...]] [--stop-at-first-yes] [--tag loop] [--max-rounds 3]
       [--model phase2] [--phase1-model phase1] [--no-phase1]
       [--judge-backend openai|anthropic|vllm] [--judge-model gpt-5]
"""
import json, re, sys, time, os
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from case import load_case
from llm_phase2 import chat, decision_of, field_of
from llm_judge import build_judge_prompt, BACKENDS
from phase1 import run_phase1, phase1_text_confident, phase1_analysis_text, PHASE1_CONF_THRESHOLD
from phase3 import dual_consistency_validate

FINALIZE_MSG = ("You reached the length limit before giving a verdict. Do not add analysis. "
                "Output ONLY these three lines, based on the reasoning so far:\n"
                "DECISION: YES or NO\nPATCH_TYPE: incomplete, incorrect, or n/a\nCONFIDENCE: high, medium, or low")

# Report turn after an accepted future-commit verdict (PATCH_TYPE / JUSTIFICATION / ISSUE / CAUSE).
FORMAT_MSG = ("The verdict is accepted: Ci is a future commit, so C1 is a BAD PATCH. Produce the final report in the "
 "paper's output format — no new analysis, base it strictly on your reasoning above. Output exactly these four "
 "concise lines:\nPATCH_TYPE: incomplete or incorrect\n"
 "JUSTIFICATION: one sentence on why Ci shares C1's patching intent (the same vulnerability context and the same "
 "security property).\nISSUE: one sentence naming the deficiency in the initial patch C1 (the vulnerability path "
 "C1 left reachable if incomplete, or the defect/over-correction C1 introduced if incorrect).\n"
 "CAUSE: one sentence on the root cause — what in C1's change or its placement made it deficient.")

def finalize_if_truncated(url, model, messages, content, ans, max_tokens):
    """If the response hit the token cap without a verdict, ask for the three verdict lines only."""
    if ans["decision"] != "UNKNOWN" and ans["agent_tokens"] and ans["agent_tokens"] < max_tokens:
        return ans, None
    conv = messages + [{"role": "user", "content": FINALIZE_MSG + "\n\nYour reasoning so far (truncated):\n" + content[-1200:]}]
    r = chat(url, model, conv, 120, False)
    m = r["choices"][0]["message"]; c = m.get("content") or m.get("reasoning_content") or ""
    ans["decision"] = decision_of(c); ans["patch_type"] = field_of(c, "PATCH_TYPE", ["INCOMPLETE", "INCORRECT", "N/A"])
    ans["confidence"] = field_of(c, "CONFIDENCE", ["HIGH", "MEDIUM", "LOW"]); ans["finalized"] = c.strip()[-120:]
    return ans, c

def arg(name, default=None):
    a = sys.argv[1:]; return a[a.index(name) + 1] if name in a else default

def line_of(text: str, label: str) -> str:
    """Free text after a 'LABEL:' line."""
    m = re.search(rf"^\s*{label}\s*[:\-]\s*(.+)$", text, re.I | re.M)
    return m.group(1).strip() if m else ""

def current_prediction(rounds):
    """The agent's current prediction: the re-analysis after the last round if there was one, else the last round."""
    last = rounds[-1]
    return last.get("reanalysis") or last

def judge_agreed_yes(rounds):
    """The last verified round with a YES prediction that the LLM judge marked AGREE, if any."""
    hits = [r for r in rounds if r.get("decision") == "YES" and r.get("judge") == "AGREE"]
    return hits[-1] if hits else None

def fallback_final(rounds, static_vote, max_rounds):
    """Final decision when the iteration budget is exhausted without an accepted verdict: a judge-agreed YES
    round if one exists, otherwise the agent's current prediction."""
    agreed = judge_agreed_yes(rounds)
    if agreed is not None:
        return {"status": "accepted", "label": "future-commit", "confidence": "medium",
                "accept": "fallback (budget exhausted; judge-agreed future-commit prediction)",
                "patch_type": agreed.get("patch_type"), "static": static_vote, "rounds": len(rounds), "max_rounds": max_rounds,
                "agreed_round": agreed.get("round"),
                "note": "Phase-3 budget exhausted without static corroboration; returned the future-commit prediction the "
                        f"LLM judge agreed with in round {agreed.get('round')} (§3.4.3 fallback)"}
    pred = current_prediction(rounds)
    return {"status": "accepted", "label": ("future-commit" if pred["decision"] == "YES" else "not-future-commit"),
            "confidence": "low", "accept": "fallback (budget exhausted; agent prediction)",
            "patch_type": pred.get("patch_type"), "static": static_vote, "rounds": len(rounds), "max_rounds": max_rounds,
            "note": "Phase-3 budget exhausted without mutual support; returned agent's current prediction (§3.4.3 fallback)"}

def present_output(final, rounds, phase1=None):
    """User-facing summary: phase2 response -> phase3 outcome -> final answer (details stay in rounds/final)."""
    if final.get("phase") == 1:
        p2 = {"source": "phase1-text-classifier", "response": (phase1 or {}).get("intent", {}).get("prediction"),
              "confidence": (phase1 or {}).get("confidence")}
    elif final.get("status") == "filtered":
        p2 = {"source": "phase1-text-classifier -> phase2-filtered" if rounds else "phase2-filtered",
              "response": "filtered (empty intent scope)"}
        if rounds: p2["initial_response"] = rounds[0]["decision"]
    elif rounds:
        cur = current_prediction(rounds); first = rounds[0]
        if "judge-agreed" in final.get("accept", ""):
            cur = judge_agreed_yes(rounds) or cur
        p2 = {"source": "phase1-text-classifier -> phase2-qwen" if first.get("phase") == 1 else "phase2-qwen",
              "response": cur["decision"], "patch_type": cur.get("patch_type")}
        if first["decision"] != cur["decision"]:
            p2["initial_response"] = first["decision"]; p2["refined_over_rounds"] = len(rounds)
    else:
        p2 = {"source": "phase2-filtered", "response": "filtered (empty intent scope)"}
    status = final.get("status")
    if status == "filtered":
        p3 = ("Phase-1 prediction unresolved (round 1); its re-analysis was filtered (empty intent scope)" if rounds
              else "n/a (filtered before verification)")
    elif "judge-agreed" in final.get("accept", ""):
        p3 = (f"unresolved after refinement (static prong silent) -> fell back to the future-commit prediction the judge "
              f"agreed with in round {final.get('agreed_round')}")
    elif final.get("accept", "").startswith("fallback"):
        p3 = "unresolved after refinement -> fell back to agent prediction"
    elif status == "accepted":
        p3 = "verification accepted the prediction"
    else:
        p3 = status
    label = final.get("label")
    return {"phase2": p2, "phase3": p3,
            "final_answer": {"label": label, "is_bad_patch": label == "future-commit",
                             "patch_type": final.get("patch_type") if label == "future-commit" else None,
                             "justification": (final.get("report") or {}).get("justification"),
                             "issue": (final.get("report") or {}).get("issue"),
                             "cause": (final.get("report") or {}).get("cause")}}

def report_turn(url, model, conv_or_analysis, report_max_tokens):
    """Report turn: PATCH_TYPE + JUSTIFICATION + ISSUE + CAUSE. Accepts a message list or a plain analysis string."""
    conv = (conv_or_analysis + [{"role": "user", "content": FORMAT_MSG}]) if isinstance(conv_or_analysis, list) else [
        {"role": "system", "content": "You format a completed security-patch analysis into the required fields."},
        {"role": "user", "content": "Your completed analysis:\n\n" + str(conv_or_analysis)[-6000:] + "\n\n" + FORMAT_MSG}]
    rr = chat(url, model, conv, report_max_tokens, False)
    rm = rr["choices"][0]["message"]; t = (rm.get("content") or rm.get("reasoning_content") or "").split("</think>", 1)[-1].strip()
    pt = field_of(t, "PATCH_TYPE", ["INCOMPLETE", "INCORRECT"])
    return {"patch_type": pt if pt != "unknown" else None, "justification": line_of(t, "JUSTIFICATION"),
            "issue": line_of(t, "ISSUE"), "cause": line_of(t, "CAUSE"), "text": t[:1400]}

def static_evidence(case, ci):
    sv = case["dir"] / "static" / "static_verdict.auto.json"
    if ci != case.get("c2") or not sv.exists(): return "n/a", "(no static analysis was run for this pair)"
    d = json.loads(sv.read_text())
    lines = [f"- {name}: {a['verdict'].upper()} — {a['why']}" for name, a in d["analyzers"].items()]
    return d.get("static_vote", "n/a"), "\n".join(lines)

STATIC_CAVEAT = ("Static analyzers are imprecise — they can miss a vulnerability (false negative) or report unrelated "
                 "ones — so decide for yourself how much weight this evidence deserves against the code you read.")

def feedback_message(judge_text: str, static_vote: str, static_lines: str, round_no: int,
                     judge_agree: bool = True, failed_checks=None) -> str:
    """Phase-3 feedback turn for the re-analysis: judge outcome, failed static checks, per-snapshot static facts."""
    audit = [l for l in judge_text.splitlines() if "NOT-GROUNDED" in l.upper()]
    cons = [l for l in judge_text.splitlines() if l.upper().startswith(("CONSISTENCY", "DEFINITIONS"))]
    failed = list(failed_checks or [])
    static_head = (f"**Static consistency checks (CodeQL/Semgrep vulnerability states): FAILED {', '.join(failed)}; "
                   f"patch-local static vote = {static_vote}**" if failed else
                   f"**Static consistency checks (CodeQL/Semgrep vulnerability states): held; patch-local static vote = {static_vote}**")
    if not judge_agree:
        return "\n".join([
            f"Phase-3 verification of your round-{round_no} analysis is unresolved.",
            "", "**LLM judge: DISAGREE** — it could not ground some of your claims in the evidence.",
            "**Claims the LLM judge could not ground:**", *(audit or ["- (none listed)"]),
            "**LLM judge's consistency / definition assessment:**", *(cons or ["- (none)"]),
            "", static_head, static_lines, STATIC_CAVEAT,
            "", "Re-read the two diffs and the Intent Scope; remove or correct every claim that is not visible in the "
            "evidence and cite file:line for each code claim; keep the definitions (incomplete / incorrect / patching "
            "intent) exactly; change your decision only if, weighing all the evidence, you conclude it is warranted.",
            "Re-state Steps 0–6 and finish again with exactly the three lines DECISION / PATCH_TYPE / CONFIDENCE."])
    return "\n".join([
        f"Phase-3 verification of your round-{round_no} analysis is unresolved.",
        "", "**LLM judge: AGREE** — your reasoning was found grounded and consistent.",
        "", static_head + " — the analyzers' vulnerability states did not corroborate your prediction:", static_lines,
        STATIC_CAVEAT,
        "", "Refine your reasoning and supporting evidence: cite the exact file:line in C1/C2 behind each decisive "
        "claim. Keep or change your decision according to your own weighing of the static evidence against the code.",
        "Re-state Steps 0–6 and finish again with exactly the three lines DECISION / PATCH_TYPE / CONFIDENCE."])

def main():
    case = load_case(); only = arg("--only"); tag = arg("--tag", "loop"); max_rounds = int(arg("--max-rounds", "3"))
    agent_url = arg("--base-url", "http://localhost:8000/v1"); agent_model = arg("--model", "Qwen/Qwen3-14B"); max_tokens = int(arg("--max-tokens", "4096"))
    phase1_model = arg("--phase1-model", os.environ.get("PHASE1_MODEL", "phase1"))
    jb = arg("--judge-backend", "openai"); judge_fn, judge_default = BACKENDS[jb]; judge_model = arg("--judge-model", judge_default)
    stop_first = "--stop-at-first-yes" in sys.argv
    SEMGREP_CFG = arg("--semgrep-cfg", "auto"); static_required = "--static-required" in sys.argv
    only_prefixes = [x for x in (only or "").split(",") if x]
    prompts = [json.loads(l) for l in (case["dir"] / "result" / "prompts_v3.jsonl").read_text().splitlines()]
    out = case["dir"] / "result" / f"phase23_loop.{tag}.jsonl"; results = []
    p1_disabled = "--no-phase1" in sys.argv
    for rec in prompts:
        ci = rec["later_commit"]
        if only_prefixes and not any(ci.startswith(x) for x in only_prefixes): continue
        static_vote, static_lines = static_evidence(case, ci)

        # Phase 1: reference filter + text classifier; a text-confident prediction goes straight to Phase 3.
        p1_record = None; p1_rounds = []; p1_feedback_turns = []
        evidence = rec["body"]["messages"][1]["content"]           # CVE + C1/C2 diffs + Intent Scope
        if not p1_disabled:
            try:
                p1_status, p1_refs, p1_conf, p1_intent, p1_raw = run_phase1(case, ci, agent_url, phase1_model)
            except Exception as e:
                print(f"{ci[:10]} Phase1 error ({e}) -> Phase 2"); p1_status, p1_refs, p1_conf, p1_intent, p1_raw = "error", [], 0.0, None, {}
            confident = phase1_text_confident(p1_conf, p1_intent)
            p1_record = {"status": p1_status, "references": p1_refs, "confidence": p1_conf, "threshold": PHASE1_CONF_THRESHOLD,
                         "intent": p1_intent, "text_confident": confident, "classifier": {k: v for k, v in (p1_raw or {}).items() if k != "bundle"}}
            print(f"{ci[:10]} Phase1: {p1_status} refs={[r['type'] + ':' + r['value'] for r in p1_refs][:5]}"
                  + (f" -> classifier {p1_intent['label']} conf={p1_conf:.3f} ({'text-confident -> Phase 3' if confident else 'text-uncertain -> Phase 2'})"
                     if p1_intent else " -> Phase 2"))
            if confident:
                pred = p1_intent["prediction"]
                p1_text = phase1_analysis_text(case, ci, p1_refs, p1_conf, p1_intent, p1_raw)
                ans = {"content": p1_text, "decision": pred, "patch_type": "n/a", "confidence": "high"}
                verdict, feedback, vdet = dual_consistency_validate(case, ci, ans, p1_text + "\n\n" + evidence, judge_fn, judge_model,
                    cfg=SEMGREP_CFG, max_tokens=int(arg("--judge-max-tokens", "6000")), static_required=static_required)
                judge = "AGREE" if vdet.get("judge_agree") else "DISAGREE"
                print(f"{ci[:10]} round 1: Phase1(text)={pred}  ->  Phase3 judge={judge}  verdict={verdict}")
                p1_rounds = [{"round": 1, "phase": 1, "decision": pred, "patch_type": "n/a", "confidence": "high", "verdict": verdict,
                              "judge": judge, "grounding": vdet.get("grounding", "?"),
                              "prongs": {k: vdet.get(k) for k in ("v2", "v3", "c1_pre_detected", "relevant_counts", "target_cwes", "accept")},
                              "judge_text": vdet.get("judge_text", "")}]
                if verdict in ("future-commit", "not-future-commit"):
                    final = {"status": "accepted", "label": verdict, "confidence": "high" if vdet.get("accept") == "mutual-support" else "medium",
                             "accept": vdet.get("accept"), "static": static_vote, "rounds": 1, "phase": 1}
                    if final.get("label") == "future-commit":
                        rep = report_turn(agent_url, agent_model, p1_text, int(arg("--report-max-tokens", "600")))
                        final["patch_type"] = rep["patch_type"]; final["report"] = rep
                    output = present_output(final, p1_rounds, p1_record)
                    results.append({"custom_id": rec["custom_id"], "later_commit": ci, "output": output,
                                    "final": final, "rounds": p1_rounds, "static_vote": static_vote, "phase1": p1_record,
                                    "agent_model": agent_model, "judge_backend": jb, "judge_model": judge_model})
                    fa = output["final_answer"]
                    print(f"  OUTPUT  Phase1(text): {output['phase2'].get('response')}  |  Phase3: {output['phase3']}"
                          f"  |  FINAL: {fa['label']}" + (f" (BAD PATCH: {fa['patch_type']})" if fa['is_bad_patch'] else ""))
                    if stop_first and final.get("label") == "future-commit":
                        print(f"  first future commit found at {ci[:10]} — stopping the scan"); break
                    continue
                # unresolved: the Phase-1 prediction and its feedback are re-analysed by the Phase-2 model (iteration 1 used)
                print(f"{ci[:10]} Phase-1 prediction unresolved -> Phase 2 re-analysis (iteration 1 of {max_rounds})")
                fb_static = (vdet.get("static_facts") or "") + "\nPatch-local static verdicts (three-valued, patch-local):\n" + static_lines
                p1_feedback_turns = [{"role": "assistant", "content": p1_text},
                                     {"role": "user", "content": feedback_message(vdet.get("judge_text", ""), static_vote, fb_static, 1,
                                                 judge_agree=bool(vdet.get("judge_agree")), failed_checks=feedback.get("failed_static_checks"))}]

        # Phase 2: an empty slice intersection is recorded as not-future-commit without an LLM call (--only overrides).
        st = rec.get("intersection_stats") or {}
        if not only_prefixes and st.get("shared_items_count", 0) == 0:
            ffinal = {"status": "filtered", "label": "not-future-commit", "confidence": "high", "rounds": len(p1_rounds),
                      "note": "empty slice intersection — filtered by Phase 2 (no LLM call)" + (
                          " (re-analysis of the unresolved Phase-1 prediction: InScope = ∅)" if p1_rounds else "")}
            if p1_rounds:
                p1_rounds[0]["reanalysis"] = {"decision": "NO", "patch_type": "n/a", "confidence": "high", "source": "phase2-filtered (InScope = ∅)"}
            results.append({"custom_id": rec["custom_id"], "later_commit": ci, "output": present_output(ffinal, p1_rounds, p1_record),
                            "final": ffinal, "rounds": p1_rounds, "static_vote": "n/a", "phase1": p1_record,
                            "phase2_filtered": True, "agent_model": agent_model})
            print(f"{ci[:10]} shared=0 -> phase2-filtered (no agent call)")
            continue
        messages = list(rec["body"]["messages"])
        messages += p1_feedback_turns
        def agent_turn():
            """One Phase-2 answer on the current conversation."""
            t0 = time.time(); resp = chat(agent_url, agent_model, messages, max_tokens, True)
            msg = resp["choices"][0]["message"]; content = (msg.get("content") or msg.get("reasoning_content") or "").split("</think>", 1)[-1]
            a = {"content": content, "decision": decision_of(content), "patch_type": field_of(content, "PATCH_TYPE", ["INCOMPLETE", "INCORRECT", "N/A"]),
                 "confidence": field_of(content, "CONFIDENCE", ["HIGH", "MEDIUM", "LOW"]), "agent_seconds": round(time.time() - t0, 1),
                 "agent_tokens": resp.get("usage", {}).get("completion_tokens")}
            a, _fin = finalize_if_truncated(agent_url, agent_model, messages, content, a, max_tokens)
            messages.append({"role": "assistant", "content": content})
            return a

        rounds = list(p1_rounds); final = None
        ans = agent_turn()
        if p1_rounds:
            rounds[-1]["reanalysis"] = {k: ans.get(k) for k in ("decision", "patch_type", "confidence", "agent_seconds", "agent_tokens", "finalized") if k in ans}
            print(f"{ci[:10]}   re-analysis after round 1 (Phase 2): Phase2(Qwen)={ans['decision']}/{ans['patch_type']}")
        # Phase 3 loop: verify; accepted -> stop; unresolved -> feedback turn + re-analysis, up to max_rounds.
        for r in range(len(p1_rounds) + 1, max_rounds + 1):
            t1 = time.time()
            verdict, feedback, vdet = dual_consistency_validate(case, ci, ans, evidence, judge_fn, judge_model,
                cfg=SEMGREP_CFG, max_tokens=int(arg("--judge-max-tokens", "6000")), static_required=static_required)
            judge = "AGREE" if vdet.get("judge_agree") else "DISAGREE"; grounding = vdet.get("grounding", "?")
            rounds.append({"round": r, **ans, "verdict": verdict, "judge": judge, "grounding": grounding,
                           "prongs": {k: vdet.get(k) for k in ("v2", "v3", "c1_pre_detected", "relevant_counts", "target_cwes", "accept")},
                           "judge_text": vdet.get("judge_text", ""), "judge_seconds": round(time.time() - t1, 1)})
            print(f"{ci[:10]} round {r}: Phase2(Qwen)={ans['decision']}/{ans['patch_type']}  ->  Phase3 judge={judge}  verdict={verdict}")
            if verdict in ("future-commit", "not-future-commit"):
                conf = "high" if vdet.get("accept") == "mutual-support" else "medium"
                final = {"status": "accepted", "label": verdict, "confidence": conf, "patch_type": ans.get("patch_type"),
                         "accept": vdet.get("accept"), "static": static_vote, "rounds": r}; break
            fb_static = (vdet.get("static_facts") or "") + "\nPatch-local static verdicts (three-valued, patch-local):\n" + static_lines
            messages.append({"role": "user", "content": feedback_message(vdet.get("judge_text", ""), static_vote, fb_static, r,
                                      judge_agree=bool(vdet.get("judge_agree")), failed_checks=feedback.get("failed_static_checks"))})
            ans = agent_turn()
            rounds[-1]["reanalysis"] = {k: ans.get(k) for k in ("decision", "patch_type", "confidence", "agent_seconds", "agent_tokens", "finalized") if k in ans}
            print(f"{ci[:10]}   re-analysis after round {r}: Phase2(Qwen)={ans['decision']}/{ans['patch_type']}")
        if final is None:
            final = fallback_final(rounds, static_vote, max_rounds)
        if final.get("label") == "future-commit":
            rep = report_turn(agent_url, agent_model, messages, int(arg("--report-max-tokens", "600")))
            final["patch_type"] = rep["patch_type"] or final.get("patch_type")
            final["report"] = rep
        output = present_output(final, rounds, p1_record)
        results.append({"custom_id": rec["custom_id"], "later_commit": ci, "output": output,
                        "final": final, "rounds": rounds, "static_vote": static_vote,
                        "phase1": p1_record, "agent_model": agent_model, "judge_backend": jb, "judge_model": judge_model})
        fa = output["final_answer"]
        print(f"  OUTPUT  Phase2(Qwen): {output['phase2'].get('response')}/{output['phase2'].get('patch_type')}"
              f"  |  Phase3: {output['phase3']}"
              f"  |  FINAL: {fa['label']}" + (f" (BAD PATCH: {fa['patch_type']})" if fa['is_bad_patch'] else ""))
        if stop_first and final["status"] == "accepted" and final.get("label") == "future-commit":
            print(f"  first future commit found at {ci[:10]} — stopping the chronological scan"); break
    out.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in results)); print("->", out)

if __name__ == "__main__":
    main()
