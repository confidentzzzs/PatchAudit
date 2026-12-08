#!/usr/bin/env python3
"""Phase 1 — explicit intent identification from commit messages.

Step 1.1 extract_references: regex filter over C2's commit message for CVE ids, commit hashes (C1's own hash is
         flagged), issue/PR/advisory ids and links, and follow-up phrasing. status != 'Success' when nothing is
         found; the candidate then goes to Phase 2.
Step 1.2 validate_intent: the text classifier served under model name `phase1` (models/phase1_lora) reads the
         textual bundle (C1's CVE id / hash / message + C2's hash / message) and predicts `true` / `false`;
         confidence = output probability of the predicted label (first-token logprobs).
Routing: confidence >= PHASE1_CONF_THRESHOLD (env, default 0.85) -> text-confident -> Phase 3; otherwise Phase 2.
"""
import json, math, os, re, sys, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from case import git

PHASE1_CONF_THRESHOLD = float(os.environ.get("PHASE1_CONF_THRESHOLD", "0.85"))

# ---------------------------------------------------------------- Step 1.1: reference filter
CVE_RE   = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
# a hex word of 7-40 chars containing both a digit and a letter (a commit hash, short or full)
HASH_RE  = re.compile(r"\b(?=[0-9a-fA-F]*[a-fA-F])(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{7,40}\b")
GHSA_RE  = re.compile(r"\bGHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}\b", re.I)
LINK_RE  = re.compile(r"https?://[^\s<>()\"']*?/(?:issues?|pulls?|pull-requests?|merge_requests?|advisories|security/"
                      r"advisories|commits?|bugs?|show_bug\.cgi|tickets?|discussions?|-/issues)[^\s<>()\"']*", re.I)
# "Fixed #32718", "Fixes: #12", "Closes gh-123", "Bug: 1234", "Refs #5", "(#987)", "PR #42", "Ticket 77"
ISSUE_RE = re.compile(r"(?:\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?|refs?|see|bug|issue|ticket|pr|gh|patch)\b"
                      r"[\s:.\-]*(?:#|gh-|bug\s*)?\s*(\d{1,7})\b|(?<![\w/])(?:#|gh-)(\d{1,7})\b)", re.I)
PHRASE_RE = re.compile(r"\b(follow[\s\-]?up|regression|incomplete|partial(?:ly)?|previous(?:ly)?\s+(?:fix|commit|patch|"
                       r"change)|earlier\s+(?:fix|commit|patch|change)|original\s+(?:fix|commit|patch)|remaining|"
                       r"complete[sd]?\s+the\s+fix|finish(?:e[sd])?\s+the\s+fix|revert(?:s|ed)?|re-?fix|fix-?up|"
                       r"amend(?:s|ed|ment)?|introduced\s+(?:in|by)|broke(?:n)?\s+(?:by|in)|missed|missing\s+case|"
                       r"also\s+(?:handle|fix|check)|continu(?:e[sd]?|ation)|left\s*over|leftover|second\s+(?:fix|attempt)|"
                       r"further\s+fix|additional\s+fix|still\s+(?:vulnerable|possible|reachable)|bypass)\b", re.I)

REFERENCE_TYPES = ("C1_COMMIT_HASH", "CVE_ID", "OTHER_CVE_ID", "COMMIT_HASH", "ADVISORY_ID", "LINK", "ISSUE_PR_ID",
                   "FOLLOWUP_PHRASE")


def _commit_msg(case, h):
    try:
        return git(case, "log", "-1", "--format=%B", h).strip()
    except Exception:
        return ""


def extract_references(c2_msg: str, cve_id: str, c1_hash: str):
    """Step 1.1 — returns (status, references); status='Success' iff at least one reference was found."""
    msg = c2_msg or ""; refs = []; seen = set()

    def add(t, v):
        k = (t, v.lower())
        if k not in seen:
            seen.add(k); refs.append({"type": t, "value": v})

    c1p = (c1_hash or "").lower()[:8]; cid = (cve_id or "").upper()
    for m in CVE_RE.findall(msg):
        add("CVE_ID" if (cid and m.upper() == cid) else "OTHER_CVE_ID", m.upper())
    for h in HASH_RE.findall(msg):
        hl = h.lower()
        add("C1_COMMIT_HASH" if c1p and (hl.startswith(c1p) or c1p.startswith(hl[:8])) else "COMMIT_HASH", h)
    for g in GHSA_RE.findall(msg):
        add("ADVISORY_ID", g.upper())
    for u in LINK_RE.findall(msg):
        add("LINK", u)
    for a, b in ISSUE_RE.findall(msg):
        add("ISSUE_PR_ID", "#" + (a or b))
    for p in PHRASE_RE.findall(msg):
        add("FOLLOWUP_PHRASE", p.lower())
    refs.sort(key=lambda r: REFERENCE_TYPES.index(r["type"]))
    return ("Success" if refs else "NoReference"), refs


# ---------------------------------------------------------------- Step 1.2: text classifier
INSTRUCTION = (
    "Does the **Candidate Commit Message** state that its primary purpose is to correct a bug, fix a "
    "regression, or resolve an issue directly caused by the **Initial Patch**?\n\n"
    "- Answer **true** if the message indicates a direct corrective action (e.g., using phrases like "
    "\"fixes regression in commit X\", \"commit Y introduced a bug\", or \"complete the fix from commit Z, "
    "fixing CVE_ID\").\n"
    "- Answer **false** if the message only mentions the initial patch for context, as a reference, or as "
    "part of a related but separate task like adding documentation, or providing a \"recipe\" for "
    "backporting, or the duplicate in number.\n\n"
    'Respond with only "true" or "false"')
ALPACA = ("Below is an instruction that describes a task, paired with an input that provides further "
          "context. Write a response that appropriately completes the request.\n\n"
          "### Instruction:\n{}\n\n### Input:\n{}\n\n### Response:\n{}")
MSG_CAP = 3000


def text_bundle(cve_id, c1_hash, c1_msg, c2_hash, c2_msg):
    """The textual bundle handed to the classifier."""
    cap = lambda m: (m[:MSG_CAP] + "\n...[truncated]") if len(m) > MSG_CAP else m
    return (f"### Initial Security Patch:\n- CVE ID: {cve_id}\n- Commit Hash: {c1_hash}\n"
            f"- Commit Message:\n```\n{cap(c1_msg)}\n```\n\n"
            f"### Candidate Commit:\n- Commit Hash: {c2_hash}\n- Commit Message:\n```\n{cap(c2_msg)}\n```")


def classifier_prompt(bundle):
    return ALPACA.format(INSTRUCTION, bundle, "")


def _completion_logprobs(url, model, prompt, top=10):
    """One single-token /v1/completions request; returns (text, top_logprobs)."""
    body = {"model": model, "prompt": prompt, "max_tokens": 1, "temperature": 0.0, "logprobs": top}
    req = urllib.request.Request(f"{url}/completions", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        d = json.loads(r.read())
    ch = d["choices"][0]
    top_lp = ((ch.get("logprobs") or {}).get("top_logprobs") or [{}])[0] or {}
    return ch.get("text", ""), top_lp


def label_probabilities(top_logprobs):
    """Probability mass of the first generated token on the two labels."""
    p = {"true": 0.0, "false": 0.0}
    for tok, lp in (top_logprobs or {}).items():
        n = (tok or "").strip().lower()
        if not n:
            continue
        for lab in p:
            if lab.startswith(n) or n.startswith(lab):
                p[lab] += math.exp(float(lp)); break
    return p


def validate_intent(case, ci, references, url, model, c1_msg=None, c2_msg=None):
    """Step 1.2 — returns (confidence, intent, raw); intent is None when the model puts no mass on either label."""
    c1_msg = _commit_msg(case, case["c1"]) if c1_msg is None else c1_msg
    c2_msg = _commit_msg(case, ci) if c2_msg is None else c2_msg
    bundle = text_bundle(case.get("cve", ""), case["c1"], c1_msg, ci, c2_msg)
    text, top_lp = _completion_logprobs(url, model, classifier_prompt(bundle))
    p = label_probabilities(top_lp)
    raw = {"generated": text, "p_true": round(p["true"], 6), "p_false": round(p["false"], 6),
           "top_logprobs": {k: round(float(v), 4) for k, v in list((top_lp or {}).items())[:10]}, "bundle": bundle}
    if p["true"] == 0.0 and p["false"] == 0.0:
        return 0.0, None, raw
    label = "true" if p["true"] >= p["false"] else "false"
    conf = min(1.0, p[label])
    intent = {"prediction": "YES" if label == "true" else "NO", "label": "continues" if label == "true" else "does_not_continue",
              "p_true": round(p["true"], 6), "p_false": round(p["false"], 6),
              "p_normalized": round(conf / (p["true"] + p["false"]), 6), "references": references}
    return round(conf, 6), intent, raw


def phase1_text_confident(confidence, intent, threshold=None) -> bool:
    """True iff Phase 1 produced a prediction with confidence >= threshold."""
    t = PHASE1_CONF_THRESHOLD if threshold is None else threshold
    return intent is not None and intent.get("prediction") in ("YES", "NO") and float(confidence or 0.0) >= t


def phase1_analysis_text(case, ci, refs, conf, intent, raw):
    """Format the Phase-1 prediction as the analysis text consumed by Phase 3."""
    pred = intent["prediction"]; b = raw.get("bundle", "")
    rt = ", ".join(f"{r['type']}={r['value']}" for r in refs) or "(none)"
    return (f"Phase 1 — Explicit Intent Identification (text only; no code was read).\n\n{b}\n\n"
            f"Step 1.1 extracted references from C2's message: {rt}\n"
            f"Step 1.2 fine-tuned textual-intent classifier: label = {intent['label']} "
            f"(P(true)={intent['p_true']}, P(false)={intent['p_false']}; confidence {conf:.3f} ≥ threshold "
            f"{PHASE1_CONF_THRESHOLD}) — C2's message {'states' if pred == 'YES' else 'does not state'} that its purpose "
            f"is to correct, complete or fix a regression of the initial patch C1 for {case.get('cve', 'the CVE')}.\n\n"
            f"DECISION: {pred}\nPATCH_TYPE: n/a — not claimed at this phase (Phase 1 is text-only; the patch type is "
            f"classified by ClassifyAndExplain after acceptance and is not part of this decision)\nCONFIDENCE: high")


def run_phase1(case, ci, url, model):
    """Returns (status, references, confidence, intent, raw); the classifier runs only when a reference was found."""
    c2_msg = _commit_msg(case, ci)
    status, refs = extract_references(c2_msg, case.get("cve", ""), case["c1"])
    if status != "Success":
        return status, refs, 0.0, None, {}
    conf, intent, raw = validate_intent(case, ci, refs, url, model, c2_msg=c2_msg)
    return status, refs, conf, intent, raw


if __name__ == "__main__":   # usage: python3 tools/phase1.py --case <dir> [--only <c2 prefix>] [--model phase1] [--base-url URL]
    from case import load_case, later_commits
    a = sys.argv[1:]; arg = lambda n, d=None: a[a.index(n) + 1] if n in a else d
    case = load_case(); url = arg("--base-url", "http://localhost:8000/v1"); model = arg("--model", "phase1")
    only = arg("--only")
    for ci in later_commits(case):
        if only and not ci.startswith(only):
            continue
        st, refs, conf, intent, raw = run_phase1(case, ci, url, model)
        print(f"{ci[:10]} {st:11s} conf={conf:.3f} pred={(intent or {}).get('prediction')} "
              f"confident={phase1_text_confident(conf, intent)} refs={[r['type'] + ':' + r['value'] for r in refs][:6]}")
