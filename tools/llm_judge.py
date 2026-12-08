#!/usr/bin/env python3
"""Phase-3 LLM judge: prompt builder and model backends (used by phase3.py / refine_loop.py / agent/run_agent.py).

Backends: openai (default, gpt-5, env OPENAI_API_KEY) | anthropic (env ANTHROPIC_API_KEY) | vllm (local server).
"""
import json, os, re, sys, time, urllib.request
from pathlib import Path
from case import load_case

def arg(name, default=None):
    a = sys.argv[1:]; return a[a.index(name) + 1] if name in a else default

JUDGE_INSTRUCTIONS = """You are the verification judge in a patch-auditing pipeline. An analysis agent has decided whether a later commit C2 is a *future commit* of an initial security patch C1 (i.e. C2 completes an incomplete C1 or corrects an incorrect C1 for the same vulnerability, sharing C1's patching intent = same vulnerability context + same security property).

Your role is strictly bounded. Do NOT produce your own analysis of the commits and do NOT propose alternative explanations. Audit the agent's reasoning against the evidence only:

1. Snippet grounding — for every code line, identifier, file or behaviour the agent cites, check that it actually appears in the evidence (the diffs or the Intent Scope). Cite each as GROUNDED or NOT-GROUNDED.
2. Logical consistency — do Steps 0–6 support the final DECISION and PATCH_TYPE without contradiction or unsupported leaps?
3. Definition fidelity — if the agent claims C2 shares C1's context and security property (or claims it does not), is that claim supported by the cited code and the definitions above? Removal of C1's code without re-establishing the property is NOT a future commit; refactors, backports, duplicates are NOT future commits.

Minor inaccuracies that do not affect the decision should be listed but do not force DISAGREE. DISAGREE only when a decisive claim is not grounded, the steps contradict the decision, or the decision violates the definitions.

Output format (exactly):
AUDIT:
- <claim> — GROUNDED | NOT-GROUNDED — <one line>
- ...
CONSISTENCY: <one or two sentences>
DEFINITIONS: <one or two sentences>
JUDGE: AGREE or DISAGREE
GROUNDING: <n_grounded>/<n_checked>
"""

def build_judge_prompt(evidence_prompt: str, agent_answer: dict) -> str:
    return "\n".join([
        "## Evidence given to the agent (CVE, C1/C2 diffs, Intent Scope)", evidence_prompt.split("\n## Definitions", 1)[0].strip(),
        "\n## Agent's analysis and decision", agent_answer["content"].strip(),
        "\n---\n", JUDGE_INSTRUCTIONS])

def call_openai(model, prompt, max_tokens):
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_completion_tokens": max_tokens}
    if model.startswith(("gpt-5", "o1", "o3", "o4")): body["reasoning_effort"] = arg("--effort", "medium")
    else: body["temperature"] = 0
    req = urllib.request.Request("https://api.openai.com/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"})
    with urllib.request.urlopen(req, timeout=600) as r: d = json.loads(r.read())
    return d["choices"][0]["message"]["content"], d.get("usage")

def call_anthropic(model, prompt, max_tokens):
    body = {"model": model, "max_tokens": max_tokens, "temperature": 0, "messages": [{"role": "user", "content": prompt}]}
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"})
    with urllib.request.urlopen(req, timeout=600) as r: d = json.loads(r.read())
    return "".join(b.get("text", "") for b in d["content"]), d.get("usage")

def call_vllm(model, prompt, max_tokens):
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": max_tokens, "temperature": 0,
            "chat_template_kwargs": {"enable_thinking": True}}
    req = urllib.request.Request(arg("--base-url", "http://localhost:8000/v1") + "/chat/completions", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r: d = json.loads(r.read())
    m = d["choices"][0]["message"]; c = m.get("content") or m.get("reasoning_content") or ""
    return c.split("</think>", 1)[-1], d.get("usage")

BACKENDS = {"openai": (call_openai, "gpt-5"), "anthropic": (call_anthropic, "claude-opus-4-1"),
            "vllm": (call_vllm, "Qwen/Qwen3-14B")}
