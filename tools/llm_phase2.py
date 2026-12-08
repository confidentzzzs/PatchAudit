#!/usr/bin/env python3
"""Send the Intent-Scope prompts to an OpenAI-compatible vLLM server and record the decisions.

Reads <case>/result/prompts_v3.jsonl (from tools/intent_scope.py), asks the model, and writes
<case>/result/phase2_answers.<tag>.jsonl with the raw response, the extracted YES/NO decision and
the reasoning trace. Qwen3 thinking mode is switched through chat_template_kwargs.

Usage: python3 tools/llm_phase2.py --case <case_dir> [--base-url http://localhost:8000/v1] [--model Qwen/Qwen3-14B]
                                   [--thinking] [--max-tokens 4096] [--only <commit-prefix>] [--tag base]
"""
import json, re, sys, time, urllib.request
from pathlib import Path
from case import load_case

def arg(name, default=None):
    a = sys.argv[1:]; return a[a.index(name) + 1] if name in a else default

def chat(base_url, model, messages, max_tokens, thinking):
    body = {"model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0.0,
            "chat_template_kwargs": {"enable_thinking": thinking}}
    req = urllib.request.Request(f"{base_url}/chat/completions", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r:
        return json.loads(r.read())

def field_of(text: str, name: str, choices) -> str:
    m = re.findall(name + r"\W{0,6}(" + "|".join(choices) + r")\b", text.upper())
    return m[-1].lower() if m else "unknown"

def decision_of(text: str) -> str:
    """Prefer the strict `DECISION: YES|NO` line; else an explicit verdict line; else the last bare YES/NO."""
    t = text.upper()
    m = re.findall(r"DECISION\W{0,6}(YES|NO)\b", t)
    if m: return m[-1]
    m = re.findall(r"(?:FINAL ANSWER|CONCLUSION|ANSWER|VERDICT)\W{0,12}(YES|NO)\b", t)
    if m: return m[-1]
    m = re.findall(r"\*\*\s*(YES|NO)\s*\*\*", t)
    if m: return m[-1]
    m = re.findall(r"\b(YES|NO)\b", t)
    return m[-1] if m else "UNKNOWN"

def main():
    case = load_case(); tag = arg("--tag", "base"); only = arg("--only")
    base_url = arg("--base-url", "http://localhost:8000/v1"); model = arg("--model", "Qwen/Qwen3-14B")
    thinking = "--thinking" in sys.argv; max_tokens = int(arg("--max-tokens", "4096"))
    src = case["dir"] / "result" / "prompts_v3.jsonl"; out = case["dir"] / "result" / f"phase2_answers.{tag}.jsonl"
    n = 0
    with out.open("w") as fo:
        for line in src.read_text().splitlines():
            rec = json.loads(line)
            if only and not rec["later_commit"].startswith(only): continue
            t0 = time.time()
            resp = chat(base_url, model, rec["body"]["messages"], max_tokens, thinking)
            msg = resp["choices"][0]["message"]; content = msg.get("content") or ""
            reasoning = msg.get("reasoning_content") or msg.get("reasoning") or ""
            # some reasoning parsers return a non-thinking answer under reasoning_content
            if not content and reasoning and not thinking: content, reasoning = reasoning, ""
            if "</think>" in content: reasoning, content = content.split("</think>", 1)
            ans = {"custom_id": rec["custom_id"], "later_commit": rec["later_commit"], "model": model, "thinking": thinking,
                   "decision": decision_of(content), "patch_type": field_of(content, "PATCH_TYPE", ["INCOMPLETE", "INCORRECT", "N/A"]),
                   "confidence": field_of(content, "CONFIDENCE", ["HIGH", "MEDIUM", "LOW"]), "content": content, "reasoning": reasoning,
                   "usage": resp.get("usage"), "seconds": round(time.time() - t0, 1),
                   "intersection_stats": rec.get("intersection_stats")}
            fo.write(json.dumps(ans, ensure_ascii=False) + "\n"); n += 1
            print(f"{rec['later_commit'][:10]} -> {ans['decision']:8s} {ans['patch_type']:10s} {ans['confidence']:7s} {ans['seconds']:6.1f}s tokens={resp.get('usage', {}).get('completion_tokens')}")
    print(f"{n} answers -> {out}")

if __name__ == "__main__":
    main()
