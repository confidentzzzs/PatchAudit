#!/usr/bin/env python3
"""Phase 1 -> Phase 2 (planning agent with MCP tools) -> Phase 3 for one case directory.

For each later commit Ci in result/prompts_v3.jsonl:
  Phase 1  reference filter -> text classifier `phase1`; a text-confident prediction goes to the Phase-3 loop directly,
           otherwise Phase 2.
  Phase 2  empty slice intersection -> not-future-commit (no agent call); else the agent (plan -> tools -> gap check ->
           analysis) answers YES/NO. An unresolved Phase-1 prediction is re-analysed here with the verification feedback.
  Phase 3  dual_consistency_validate (LLM judge + static prong); unresolved -> feedback -> re-analysis, up to --max-rounds
           iterations in total; budget exhausted -> fallback_final.
  Output   on future-commit: the report turn (PATCH_TYPE / JUSTIFICATION / ISSUE / CAUSE).
Writes result/phase23_loop.<tag>.jsonl.

Usage: python3 tools/agent/run_agent.py --case <case_dir> [--only <prefix>] [--stop-at-first-yes]
        [--tag agent] [--max-rounds 3] [--retrieval-rounds 2] [--model phase2] [--phase1-model phase1] [--no-phase1]
        [--base-url URL] [--judge-backend openai|anthropic|vllm] [--judge-model gpt-5]
        [--semgrep-cfg auto] [--static-required] [--judge-max-tokens 6000] [--report-max-tokens 600]
"""
import asyncio, json, os, re, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from case import load_case
from llm_judge import BACKENDS
from llm_phase2 import field_of, decision_of
from refine_loop import static_evidence, feedback_message, report_turn, present_output, fallback_final, judge_agreed_yes
from phase1 import run_phase1, phase1_text_confident, phase1_analysis_text, PHASE1_CONF_THRESHOLD
from phase3 import dual_consistency_validate
from case_adapter import build_agent_inputs
from cve_analysis_agent import CVEAnalysisAgent


def arg(name, default=None):
    a = sys.argv[1:]; return a[a.index(name) + 1] if name in a else default


async def main():
    case = load_case()
    only = arg("--only"); tag = arg("--tag", "agent")
    max_rounds = int(arg("--max-rounds", "3")); retrieval_rounds = int(arg("--retrieval-rounds", "2"))
    model = arg("--model", "phase2"); url = arg("--base-url", "http://localhost:8000/v1")
    phase1_model = arg("--phase1-model", os.environ.get("PHASE1_MODEL", "phase1"))
    jb = arg("--judge-backend", "openai"); judge_fn, judge_default = BACKENDS[jb]
    judge_model = arg("--judge-model", judge_default); stop_first = "--stop-at-first-yes" in sys.argv
    SEMGREP_CFG = arg("--semgrep-cfg", "auto"); static_required = "--static-required" in sys.argv
    p1_disabled = "--no-phase1" in sys.argv
    jmax = int(arg("--judge-max-tokens", "6000")); rmax = int(arg("--report-max-tokens", "600"))
    only_prefixes = [x for x in (only or "").split(",") if x]
    owner = case.get("owner", ""); repo = case.get("repo", "")
    cid = lambda ci: f"{owner}_{repo}_{case['c1']}_{ci}"

    # Candidates come from result/prompts_v3.jsonl (produced by the scope stage).
    pv = case["dir"] / "result" / "prompts_v3.jsonl"
    prompts = [json.loads(l) for l in pv.read_text().splitlines()] if pv.exists() else []
    if not prompts:
        print(f"ERROR: no {pv} — run extract+slice+scope first (tools/run_case.sh <case> scope)."); return
    commits_json = str(case["dir"] / "input_commits.json")
    os.environ.setdefault("COMMITS_JSON_PATH", commits_json)
    os.environ.setdefault("REPO_PATH", str(case["repo_path"]))

    agent = CVEAnalysisAgent(model_name=model, vllm_base_url=url,
                             allowed_directory=str(case["dir"] / "agent_work"),
                             results_dir=str(case["dir"] / "agent_work"),
                             repo_path=str(case["repo_path"]), commits_json_path=commits_json)
    await agent.initialize()

    def record(ci, final, rounds, p1, extra=None):
        out = present_output(final, rounds, p1)
        rec = {"custom_id": cid(ci), "later_commit": ci, "output": out, "final": final, "rounds": rounds,
               "static_vote": static_evidence(case, ci)[0], "phase1": p1, "agent_model": model, "judge_model": judge_model}
        if extra: rec.update(extra)
        fa = out["final_answer"]
        print(f"  OUTPUT  Phase2(Qwen): {out['phase2'].get('response')}/{out['phase2'].get('patch_type')}"
              f"  |  Phase3: {out['phase3']}  |  FINAL: {fa['label']}"
              + (f" (BAD PATCH: {fa['patch_type']})" if fa['is_bad_patch'] else ""))
        return rec

    results = []
    try:
        for rec in prompts:
            ci = rec["later_commit"]
            if only_prefixes and not any(ci.startswith(x) for x in only_prefixes):
                continue
            evidence_prompt = rec["body"]["messages"][1]["content"]
            shared = (rec.get("intersection_stats") or {}).get("shared_items_count", 0)
            static_vote, static_lines = static_evidence(case, ci)

            # Phase 1
            p1_record = None; p1_rounds = []; p1_feedback = None
            if not p1_disabled:
                try:
                    p1_status, p1_refs, p1_conf, p1_intent, p1_raw = run_phase1(case, ci, url, phase1_model)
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
                    verdict, feedback, vdet = dual_consistency_validate(case, ci, ans, p1_text + "\n\n" + evidence_prompt, judge_fn, judge_model,
                        cfg=SEMGREP_CFG, max_tokens=jmax, static_required=static_required)
                    judge = "AGREE" if vdet.get("judge_agree") else "DISAGREE"
                    print(f"{ci[:10]} round 1: Phase1(text)={pred}  ->  Phase3 judge={judge}  verdict={verdict}")
                    p1_rounds = [{"round": 1, "phase": 1, "decision": pred, "patch_type": "n/a", "confidence": "high", "verdict": verdict,
                                  "judge": judge, "grounding": vdet.get("grounding", "?"),
                                  "prongs": {k: vdet.get(k) for k in ("v2", "v3", "c1_pre_detected", "relevant_counts", "target_cwes", "accept")},
                                  "judge_text": vdet.get("judge_text", "")}]
                    if verdict in ("future-commit", "not-future-commit"):
                        final = {"status": "accepted", "label": verdict, "confidence": "high" if vdet.get("accept") == "mutual-support" else "medium",
                                 "accept": vdet.get("accept"), "static": static_vote, "rounds": 1, "phase": 1}
                        if final["label"] == "future-commit":
                            rep = report_turn(url, model, p1_text, rmax)
                            final["patch_type"] = rep["patch_type"]; final["report"] = rep
                        results.append(record(ci, final, p1_rounds, p1_record))
                        if stop_first and final["label"] == "future-commit":
                            print(f"  first future commit found at {ci[:10]} — stopping the scan"); break
                        continue
                    # unresolved: the agent run below re-analyses with the Phase-1 prediction + feedback in its prompt
                    print(f"{ci[:10]} Phase-1 prediction unresolved -> Phase 2 re-analysis (agent; iteration 1 of {max_rounds})")
                    fb_static = (vdet.get("static_facts") or "") + "\nPatch-local static verdicts (three-valued, patch-local):\n" + static_lines
                    p1_feedback = ("Previous (Phase-1, text-only) prediction under review:\n" + p1_text[-900:] + "\n\n"
                                   + feedback_message(vdet.get("judge_text", ""), static_vote, fb_static, 1,
                                                      judge_agree=bool(vdet.get("judge_agree")), failed_checks=feedback.get("failed_static_checks")))

            # Phase 2: empty slice intersection -> not-future-commit without an agent call, except that a Phase-1
            # future-commit prediction the judge AGREEd with is kept as the final decision.
            if shared == 0:
                agreed = judge_agreed_yes(p1_rounds)
                if agreed is not None:
                    ffinal = {"status": "accepted", "label": "future-commit", "confidence": "medium",
                              "accept": "fallback (InScope = ∅; judge-agreed Phase-1 future-commit prediction)", "static": static_vote,
                              "rounds": len(p1_rounds), "phase": 1, "agreed_round": agreed.get("round"),
                              "note": "empty slice intersection — nothing to re-analyse in Phase 2; the LLM judge agreed with the "
                                      "Phase-1 (reference-based) future-commit prediction, static prong silent (§3.4.3 fallback)"}
                    rep = report_turn(url, model, p1_text, rmax)
                    ffinal["patch_type"] = rep["patch_type"]; ffinal["report"] = rep
                    results.append(record(ci, ffinal, p1_rounds, p1_record, {"phase2_filtered": True}))
                    print(f"{ci[:10]} shared=0 but Phase-1 prediction judge-agreed -> future-commit (fallback)")
                    if stop_first:
                        print(f"  first future commit found at {ci[:10]} — stopping the scan"); break
                    continue
                ffinal = {"status": "filtered", "label": "not-future-commit", "confidence": "high", "rounds": len(p1_rounds),
                          "note": "empty slice intersection — no agent call" + (
                              " (re-analysis of the unresolved Phase-1 prediction: InScope = ∅)" if p1_rounds else "")}
                if p1_rounds:
                    p1_rounds[0]["reanalysis"] = {"decision": "NO", "patch_type": "n/a", "confidence": "high", "source": "phase2-filtered (InScope = ∅)"}
                results.append(record(ci, ffinal, p1_rounds, p1_record, {"phase2_filtered": True}))
                print(f"{ci[:10]} shared=0 -> phase2-filtered (no agent call)")
                continue

            print(f"\n{'#'*70}\n# AGENT (Phase 2) on candidate {ci[:12]}\n{'#'*70}")
            paths = build_agent_inputs(case, ci)
            t0 = time.time()
            res = await agent.analyze(cve_id=case["cve"], c1_hash=case["c1"], c2_hash=ci,
                                      cve_json_path=paths["cve_json_path"], commits_jsonl_path=paths["commits_jsonl_path"],
                                      slicing_jsonl_path=paths["slicing_jsonl_path"], auto_confirm=True,
                                      max_retrieval_rounds=retrieval_rounds, extra_feedback=p1_feedback)
            analysis = res.get("analysis", "") or ""
            decision = decision_of(analysis)
            if decision == "UNKNOWN":
                decision = agent.agent.collector.extract_decision_from_reasoning(analysis) or "UNKNOWN"
            tools_used = sorted({e.get("action") for e in agent.agent.collector.data.get("execution_results", {}).values()
                                 if e.get("action") and e.get("status") == "success"})

            # Phase 3 loop: verify; accepted -> stop; unresolved -> feedback + re-analysis, up to max_rounds in total.
            def current(analysis, decision):
                return {"content": analysis, "decision": decision,
                        "patch_type": field_of(analysis, "PATCH_TYPE", ["INCOMPLETE", "INCORRECT", "N/A"]),
                        "confidence": field_of(analysis, "CONFIDENCE", ["HIGH", "MEDIUM", "LOW"])}
            rounds = list(p1_rounds); final = None
            ans = current(analysis, decision)
            if p1_rounds:
                rounds[-1]["reanalysis"] = {k: ans[k] for k in ("decision", "patch_type", "confidence")}
                print(f"{ci[:10]}   re-analysis after round 1 (Phase 2 agent): Phase2(Qwen)={ans['decision']}/{ans['patch_type']}")
            for rnd in range(len(p1_rounds) + 1, max_rounds + 1):
                verdict, feedback, vdet = dual_consistency_validate(case, ci, ans, evidence_prompt, judge_fn, judge_model,
                    cfg=SEMGREP_CFG, max_tokens=jmax, static_required=static_required)
                judge = "AGREE" if vdet.get("judge_agree") else "DISAGREE"
                rounds.append({"round": rnd, "decision": ans["decision"], "patch_type": ans["patch_type"], "verdict": verdict,
                               "judge": judge, "grounding": vdet.get("grounding", "?"),
                               "prongs": {k: vdet.get(k) for k in ("v2", "v3", "c1_pre_detected", "relevant_counts", "target_cwes", "accept")},
                               "judge_text": vdet.get("judge_text", "")})
                print(f"{ci[:10]} round {rnd}: Phase2(Qwen)={ans['decision']}/{ans['patch_type']}  ->  Phase3 judge={judge}  verdict={verdict}  tools={tools_used}")
                if verdict in ("future-commit", "not-future-commit"):
                    final = {"status": "accepted", "label": verdict, "patch_type": ans["patch_type"],
                             "confidence": "high" if vdet.get("accept") == "mutual-support" else "medium",
                             "accept": vdet.get("accept"), "static": static_vote, "rounds": rnd}; break
                fb_static = (vdet.get("static_facts") or "") + "\nPatch-local static verdicts (three-valued, patch-local):\n" + static_lines
                fb = feedback_message(vdet.get("judge_text", ""), static_vote, fb_static, rnd,
                                      judge_agree=bool(vdet.get("judge_agree")), failed_checks=feedback.get("failed_static_checks"))
                analysis = await agent.agent.resummarize_with_feedback(fb)
                d2 = decision_of(analysis)
                decision = d2 if d2 != "UNKNOWN" else (agent.agent.collector.extract_decision_from_reasoning(analysis) or ans["decision"])
                ans = current(analysis, decision)
                rounds[-1]["reanalysis"] = {k: ans[k] for k in ("decision", "patch_type", "confidence")}
                print(f"{ci[:10]}   re-analysis after round {rnd}: Phase2(Qwen)={ans['decision']}/{ans['patch_type']}")
            if final is None:
                final = fallback_final(rounds, static_vote, max_rounds)

            if final.get("label") == "future-commit":
                rep = report_turn(url, model, analysis, rmax)
                final["patch_type"] = rep["patch_type"] or final.get("patch_type"); final["report"] = rep

            results.append(record(ci, final, rounds, p1_record,
                                  {"agent": {"tools_used": tools_used,
                                             "retrieval_rounds": agent.agent.collector.data.get("retrieval_rounds", []),
                                             "analysis": analysis[:4000]}, "agent_seconds": round(time.time() - t0, 1)}))
            if stop_first and final["status"] == "accepted" and final.get("label") == "future-commit":
                print(f"  first future commit found at {ci[:10]} — stopping the scan"); break
    finally:
        await agent.cleanup()

    out = case["dir"] / "result" / f"phase23_loop.{tag}.jsonl"
    out.parent.mkdir(exist_ok=True)
    out.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in results))
    print("->", out)


if __name__ == "__main__":
    asyncio.run(main())
