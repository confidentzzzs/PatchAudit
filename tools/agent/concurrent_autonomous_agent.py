import asyncio
import os
import json
import re
from typing import Any, List, Optional, Dict
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain.agents import create_agent
from langgraph.checkpoint.memory import InMemorySaver
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import BaseMessage, AIMessage, HumanMessage, SystemMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.callbacks.manager import CallbackManagerForLLMRun
from datetime import datetime
import uuid
from planning_prompt import generate_planning_prompt, generate_information_prompt
from information_collector import AnalysisCollector
class ConcurrentAutonomousAgent:
    """Autonomous CVE analysis agent with simple concurrent execution"""
    
    def __init__(self, llm, tools):
        # Tools are executed from the JSON plan via self.tool_map; the chat agent itself has no bound tools.
        self.memory = InMemorySaver()
        self.agent = create_agent(llm, [], checkpointer=self.memory)
        self.llm = llm
        
        self.session_id = str(uuid.uuid4())
        self.thread_id = f"cve_analysis_{self.session_id}"
        self.config = {"configurable": {"thread_id": self.thread_id}}
        
        self.context = {
            "cve_id": None,
            "plan": None,
            "c1_info": {
                "issue": None,
                "functions_added": {},
                "functions_modified": {},
                "variables": {}
            },
            "c2_info": {
                "issue": None,
                "functions_added": {},
                "functions_modified": {},
                "variables": {}
            },
            "execution_log": [],
            "step_results": {}
        }
        
        self.context_lock = asyncio.Lock()
        
        self.tool_map = {tool.name: tool for tool in tools}
        
        self.collector = AnalysisCollector()
        
        print(f"✓ Initialized concurrent autonomous agent with memory & collector")
        print(f"  Session ID: {self.session_id}")
        print(f"  Thread ID: {self.thread_id}\n")
    
    async def generate_plan(self, cve_id, c1_hash, c2_hash, cve_json_path, commits_jsonl_path, slicing_jsonl_path=None):        
        """Planning: ask the model for a JSON list of retrieval steps."""
        print("=" * 70)
        print("AGENT STAGE 1: PLANNING")
        print("=" * 70 + "\n")
        
        self.context["cve_id"] = cve_id
        self.context["c1_hash"] = c1_hash
        self.context["c2_hash"] = c2_hash

        self.collector.set_metadata(cve_id, c1_hash, c2_hash)
        
        print("🔧 Collecting task information...")
        try:
            task_info = generate_information_prompt(
                cve_id=cve_id,
                c1_hash=c1_hash,
                c2_hash=c2_hash,
                cve_json_path=cve_json_path,
                commits_jsonl_path=commits_jsonl_path,
                slicing_jsonl_path=slicing_jsonl_path
            )
            self.collector.set_task_info(task_info)
            print("✅ Task information collected\n")
        except Exception as e:
            print(f"⚠️  Failed to collect task info: {e}\n")
        
        print("🔧 Building planning prompt from data files...")
        try:
            planning_prompt = generate_planning_prompt(
                cve_id=cve_id,
                c1_hash=c1_hash,
                c2_hash=c2_hash,
                cve_json_path=cve_json_path,
                commits_jsonl_path=commits_jsonl_path
            )
            print("✅ Prompt generated successfully\n")
        except Exception as e:
            print(f"❌ Failed to generate prompt: {e}")
            raise
        
        print("🤖 Agent generating plan with memory context...\n")

        # Restrict the plan to the loaded tools.
        available = sorted(self.tool_map)
        tool_constraint = (
            "You are an autonomous planning agent. Analyze the CVE and generate a comprehensive JSON plan.\n"
            f"You may ONLY use these tool actions (exact names): {available}. "
            "Do NOT invent any other action name. Every step's \"action\" MUST be one of these. "
            "If a tool is not in the list, do not plan a step that needs it.")

        result = await self.agent.ainvoke({
            "messages": [
                SystemMessage(content=tool_constraint),
                HumanMessage(content=planning_prompt + f"\n\nIMPORTANT: allowed actions are exactly {available}. "
                                                       "Any step using another action will be discarded.")
            ]
        }, self.config)
        
        plan_text = self._extract_response(result)
        
        print("📋 Generated Plan:")
        print("-" * 70)
        print(plan_text)
        print("-" * 70 + "\n")
        
        plan_json = None
        try:
            json_match = re.search(r'\[\s*\{.*\}\s*\]', plan_text, re.DOTALL)
            if json_match:
                plan_json = json.loads(json_match.group())
                self.context["plan"] = plan_json
                
                self.collector.set_plan(plan_json)
                
                print("✅ Plan parsed and stored in memory!")
                print(f"📊 Total steps: {len(plan_json)}")
                print(f"💾 Plan stored in agent memory & collector\n")
                
                self._display_plan_details(plan_json)
                
                async with self.context_lock:
                    self.context["execution_log"].append({
                        "phase": "planning",
                        "timestamp": datetime.now().isoformat(),
                        "status": "success",
                        "steps_count": len(plan_json)
                    })
            else:
                print("⚠️  Could not extract JSON from response")
                plan_json = json.loads(plan_text)
                self.context["plan"] = plan_json
                self.collector.set_plan(plan_json)
        except json.JSONDecodeError as e:
            print(f"⚠️  JSON parsing failed: {e}")
        except Exception as e:
            print(f"⚠️  Unexpected error: {e}")
        
        return plan_json
    
    async def execute_plan_concurrently(self, plan_json):
        """Retrieval: run all plan steps concurrently."""
        print("\n" + "=" * 70)
        print("AGENT STAGE 2: RETRIEVAL (all steps in parallel)")
        print("=" * 70)
        print(f"🚀 Executing all {len(plan_json)} steps concurrently\n")
        
        start_time = datetime.now()
        
        validated_plan = []
        for idx, step in enumerate(plan_json, 1):
            if 'step_number' not in step:
                step['step_number'] = idx
            
            if 'reasoning' not in step:
                step['reasoning'] = f"Execute {step.get('action', 'unknown action')}"
            
            if 'expected_output' not in step:
                step['expected_output'] = "Result from tool execution"
            
            if 'action' not in step:
                print(f"⚠️  Step {step.get('step_number', idx)} missing 'action', skipping...")
                continue

            if 'parameters' not in step:
                print(f"⚠️  Step {step.get('step_number', idx)} missing 'parameters', skipping...")
                continue

            # Skip steps that name a tool that is not loaded.
            if step['action'] not in self.tool_map:
                print(f"⚠️  Step {step.get('step_number', idx)} uses unknown tool "
                      f"'{step['action']}' (available: {sorted(self.tool_map)}) — skipping.")
                continue

            validated_plan.append(step)
        
        if not validated_plan:
            print("❌ No valid steps to execute!")
            return
        
        print(f"✅ Validated {len(validated_plan)} steps (skipped {len(plan_json) - len(validated_plan)} invalid)\n")
        
        tasks = [
            self._execute_single_step(step, len(validated_plan))
            for step in validated_plan
        ]
        
        print(f"⚡ Starting {len(tasks)} concurrent API calls...")
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        elapsed = (datetime.now() - start_time).total_seconds()
        
        print(f"\n{'='*70}")
        print("EXECUTION RESULTS")
        print(f"{'='*70}")
        
        successful = 0
        failed = 0
        
        for step, result in zip(validated_plan, results):
            step_num = step['step_number']
            if isinstance(result, Exception):
                print(f"❌ Step {step_num}: Failed - {result}")
                failed += 1
            else:
                print(f"✅ Step {step_num}: Completed successfully")
                successful += 1
        
        print(f"\n📊 Summary:")
        print(f"   Total time: {elapsed:.2f}s")
        print(f"   Successful: {successful}/{len(validated_plan)}")
        print(f"   Failed: {failed}/{len(validated_plan)}")
        print(f"{'='*70}\n")
    
    async def iterative_retrieve(self, max_rounds=2, max_steps_per_round=5):
        """Gap check: ask the model whether the collected information suffices; run the extra steps it
        requests (deduplicated), up to max_rounds times."""
        print("\n" + "=" * 70)
        print("AGENT STAGE 2b: GAP CHECK & ADDITIONAL RETRIEVAL")
        print("=" * 70)
        print(f"🔁 Max rounds: {max_rounds} | Max new steps/round: {max_steps_per_round}\n")

        for round_num in range(1, max_rounds + 1):
            print(f"\n{'─'*70}")
            print(f"🔁 Retrieval Round {round_num}/{max_rounds}")
            print(f"{'─'*70}")

            sufficiency_prompt = self._build_sufficiency_prompt(
                round_num, max_rounds, max_steps_per_round
            )

            result = await self.agent.ainvoke(
                {"messages": [HumanMessage(content=sufficiency_prompt)]},
                self.config,
            )
            response = self._extract_response(result)

            preview = response[:600].replace("\n", " ")
            print(f"💭 Sufficiency reply (preview): {preview}...\n")

            sufficient, missing, candidate_steps = self._parse_sufficiency_response(response)

            round_info = {
                "round": round_num,
                "timestamp": datetime.now().isoformat(),
                "sufficient": sufficient,
                "missing": missing,
                "raw_response": response[:2000],
                "requested_steps": [
                    {"action": s.get("action"), "parameters": s.get("parameters", {})}
                    for s in candidate_steps
                ],
                "executed_steps": [],
            }

            if sufficient:
                print("✅ LLM reports information is SUFFICIENT. Stopping retrieval.")
                self.collector.add_retrieval_round(round_info)
                break

            if not candidate_steps:
                print("⚠️  Marked INSUFFICIENT but no valid additional steps. Stopping.")
                self.collector.add_retrieval_round(round_info)
                break

            capped = candidate_steps[:max_steps_per_round]
            new_steps = self._dedupe_steps(capped)
            print(f"📥 Requested {len(candidate_steps)} (capped to {len(capped)}); "
                  f"{len(new_steps)} remain after dedup.")

            if not new_steps:
                print("⚠️  All requested steps already executed earlier. Stopping.")
                self.collector.add_retrieval_round(round_info)
                break

            existing = self.collector.data.get("execution_results", {})
            existing_nums = []
            for k in existing.keys():
                try:
                    existing_nums.append(int(k))
                except (TypeError, ValueError):
                    continue
            next_num = (max(existing_nums) if existing_nums else 0) + 1
            for offset, step in enumerate(new_steps):
                step["step_number"] = next_num + offset
                step.setdefault("reasoning", f"Iterative retrieval round {round_num}")
                step.setdefault("expected_output", "Result from tool execution")

            print(f"⚡ Executing {len(new_steps)} additional step(s) concurrently...")
            await self.execute_plan_concurrently(new_steps)

            round_info["executed_steps"] = [
                {
                    "step_number": s.get("step_number"),
                    "action": s.get("action"),
                    "parameters": s.get("parameters", {}),
                }
                for s in new_steps
            ]
            self.collector.add_retrieval_round(round_info)

        rounds_run = len(self.collector.data.get("retrieval_rounds", []))
        print(f"\n📊 Iterative retrieval complete: {rounds_run} round(s) recorded.\n")

    def _build_sufficiency_prompt(self, round_num, max_rounds, max_steps):
        """Prompt asking Qwen to self-assess information sufficiency."""
        return f"""Sufficiency check (round {round_num}/{max_rounds}).

Based on every retrieval result you have collected so far in this session, can you confidently perform the Step 0-6 chain-of-thought security analysis comparing C1 and C2?

Decide one of:
1. SUFFICIENT — you have enough function bodies, variable definitions, issue/PR context, etc. to reason about whether C2 fixes/enhances C1's patch.
2. INSUFFICIENT — there is missing context (e.g., a callee whose body you have not seen, a variable whose definition is unclear, an unread issue/PR, a referenced URL, related code in another file).

Respond with valid JSON only, in exactly one of these two shapes.

If SUFFICIENT:
{{
  "sufficient": true,
  "rationale": "Brief explanation of why you have enough."
}}

If INSUFFICIENT, list ONLY the new retrieval steps you need. Do NOT repeat steps already executed. Use the same action schema as the original plan. Cap at {max_steps} steps.
{{
  "sufficient": false,
  "missing": "What information is missing and why it matters.",
  "additional_steps": [
    {{
      "action": "extract_function_with_info",
      "parameters": {{"function_name": "...", "commit_hash": "...", "filepath": "..."}},
      "reasoning": "Why this is needed."
    }}
  ]
}}

Allowed actions: get_issue, extract_function_with_info, search_variable, firecrawl_scrape.
Be honest — only request steps you genuinely need.

Output ONLY the JSON object, no other prose."""

    def _parse_sufficiency_response(self, response):
        """Return (sufficient: bool, missing: str, valid_steps: list[dict])."""
        if not response:
            return True, "", []

        cleaned = re.sub(r"<think>.*?</think>", "", response, flags=re.DOTALL)

        json_text = None
        fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
        if fenced:
            json_text = fenced.group(1)
        else:
            brace = re.search(r"\{.*\}", cleaned, re.DOTALL)
            if brace:
                json_text = brace.group(0)

        if not json_text:
            print("⚠️  No JSON found in sufficiency response. Treating as sufficient.")
            return True, "", []

        try:
            data = json.loads(json_text)
        except json.JSONDecodeError as e:
            print(f"⚠️  JSON parse error in sufficiency response: {e}. Treating as sufficient.")
            return True, "", []

        sufficient = bool(data.get("sufficient", True))
        missing = str(data.get("missing", "") or "")
        raw_steps = data.get("additional_steps", []) or []

        valid_steps = []
        for step in raw_steps:
            if not isinstance(step, dict):
                continue
            action = step.get("action")
            params = step.get("parameters")
            if not action or not isinstance(params, dict):
                continue
            if action not in self.tool_map:
                print(f"   ⚠️  Skipping step with unknown action: {action}")
                continue
            valid_steps.append(step)

        return sufficient, missing, valid_steps

    def _dedupe_steps(self, candidate_steps):
        """Filter out steps whose (action, parameters) match an already-run step."""
        existing_keys = set()
        for entry in self.collector.data.get("execution_results", {}).values():
            existing_keys.add(
                self._step_key(entry.get("action"), entry.get("parameters", {}))
            )

        new_steps = []
        seen_in_batch = set()
        for step in candidate_steps:
            key = self._step_key(step.get("action"), step.get("parameters", {}))
            if key in existing_keys or key in seen_in_batch:
                continue
            seen_in_batch.add(key)
            new_steps.append(step)
        return new_steps

    @staticmethod
    def _step_key(action, params):
        """Stable dedup key from action + sorted params."""
        if not isinstance(params, dict):
            return (action, str(params))
        items = tuple(sorted((k, str(v)) for k, v in params.items()))
        return (action, items)

    async def _execute_single_step(self, step, total_steps):
        """Execute a single step with error handling"""
        step_num = step.get('step_number', '?')
        action = step.get('action', '')
        params = step.get('parameters', {})
        reasoning = step.get('reasoning', 'No reasoning provided')
        
        start_time = datetime.now()
        
        try:
            print(f"[Step {step_num}] 🏃 Starting {action}")
            
            execution_message = f"""Executing step {step_num}/{total_steps} of our CVE analysis.

Action: {action}
Parameters: {json.dumps(params)}
Reasoning: {reasoning}

Execute this step using the appropriate tool."""
            
            if action in self.tool_map:
                tool = self.tool_map[action]
                tool_result = await tool.ainvoke(params)
                
                processed_result = tool_result
                self.collector.add_execution_result(
                    step_num=step_num,
                    action=action,
                    params=params,
                    result=processed_result,
                    status="success"
                )

                await self._store_result_safe(step_num, action, params, processed_result)
                
                elapsed = (datetime.now() - start_time).total_seconds()
                print(f"[Step {step_num}] ✅ Completed in {elapsed:.2f}s")
                
                async with self.context_lock:
                    self.context["execution_log"].append({
                        "step": step_num,
                        "action": action,
                        "timestamp": datetime.now().isoformat(),
                        "status": "success",
                        "duration_seconds": elapsed
                    })
                
                return {"step": step_num, "status": "success", "result": processed_result}
            else:
                raise ValueError(f"Tool '{action}' not found")
                
        except Exception as e:
            elapsed = (datetime.now() - start_time).total_seconds()
            print(f"[Step {step_num}] ❌ Failed after {elapsed:.2f}s: {e}")
            
            self.collector.add_execution_result(
                step_num=step_num,
                action=action,
                params=params,
                result=None,
                status="error",
                error=str(e)
            )
            
            async with self.context_lock:
                self.context["execution_log"].append({
                    "step": step_num,
                    "action": action,
                    "timestamp": datetime.now().isoformat(),
                    "status": "error",
                    "error": str(e),
                    "duration_seconds": elapsed
                })
            
            raise
    
    async def _store_result_safe(self, step_num, action, params, result):
        """Thread-safe result storage"""
        async with self.context_lock:
            self._store_result(step_num, action, params, result)
    
    def _store_result(self, step_num, action, params, result):
        """Store results in structured context"""
        self.context["step_results"][step_num] = {
            "action": action,
            "params": params,
            "result": str(result)[:1000]
        }
        
        # Attribute the result to C1 or C2 by the commit_hash parameter.
        commit_hash = str(params.get("commit_hash", ""))
        c1h = self.context.get("c1_hash") or ""
        c2h = self.context.get("c2_hash") or ""
        def _match(h, ref):
            return bool(h) and bool(ref) and (h[:12] in ref or ref[:12] in h)
        if _match(commit_hash, c2h):
            target_context = self.context["c2_info"]
        else:
            target_context = self.context["c1_info"]
        
        if action == "get_issue":
            target_context["issue"] = str(result)[:500]
        elif action == "extract_function_with_info":
            func_name = params.get("function_name")
            if func_name:
                target_context["functions_added"][func_name] = str(result)[:500]
        elif action == "search_variable":
            var_name = params.get("variable_name")
            if var_name:
                target_context["variables"][var_name] = str(result)[:500]
  
    def _collected_evidence(self):
        """Format the function/variable/issue context retrieved by the tools."""
        out = []
        for label, info in (("C1", self.context["c1_info"]), ("C2", self.context["c2_info"])):
            parts = []
            if info.get("issue"):
                parts.append(f"- Issue/PR context:\n{str(info['issue'])[:1200]}")
            for fname, body in list(info.get("functions_added", {}).items())[:8]:
                parts.append(f"- Function `{fname}`:\n{str(body)[:1200]}")
            for vname, body in list(info.get("variables", {}).items())[:8]:
                parts.append(f"- Variable `{vname}`:\n{str(body)[:800]}")
            if parts:
                out.append(f"### {label} retrieved context\n" + "\n".join(parts))
        return "\n\n".join(out)

    async def generate_summary(self, extra_feedback=None):
        """Analysis: one standalone call (fresh thread) with the case evidence and the retrieved context inlined."""
        print("\n" + "=" * 70)
        print("AGENT STAGE 3: ANALYSIS")
        print("=" * 70 + "\n")
        task_info = self.collector.data.get("task_information", "") or ""
        collected = self._collected_evidence()
        # Character caps so the prompt fits the model context (env AGENT_TASKINFO_CAP / AGENT_COLLECTED_CAP).
        task_info = task_info[:int(os.environ.get("AGENT_TASKINFO_CAP", "34000"))]
        collected = collected[:int(os.environ.get("AGENT_COLLECTED_CAP", "8000"))]
        summary_prompt = f"""You audit security patches. Decide whether the later commit Ci (C2) is a FUTURE COMMIT of the initial patch C1 for THIS CVE.

A future commit shares C1's PATCHING INTENT — the same vulnerability context and the same security property (the implementation may differ; a rewrite that enforces the same property still counts):
- INCOMPLETE: C1 left the same vulnerability reachable (a path/branch/case/platform was missed); Ci extends the fix.
- INCORRECT: C1's own change introduced a defect or over-correction (wrong condition, wrong placement, regression with security impact); Ci repairs it while keeping the vulnerability closed.
Otherwise Ci is unrelated → NO (duplicates/cherry-picks/backports, refactors, or changes to a different vulnerability are NO).

Most later commits are NOT future commits, so require concrete evidence from the code. But do NOT default to NO when the evidence shows Ci completing or correcting C1's fix for the same vulnerability.

## Case evidence (CVE, C1 & C2 diffs, Intent Scope slice)
{task_info}

## Additional context retrieved by your tools (function bodies, variable definitions, issue/PR, web)
{collected if collected.strip() else '(no additional tool context was collected)'}

Reason step by step INSIDE <think>...</think>. Cover: (0) are C1 and C2 the same logical change? (1) the vulnerability; (2) C1's fix and any limitation/defect; (3) where the two commits' code intersects; (4) what C2 changes; (5) does C2 exist because C1 was incomplete or incorrect for the same attack vector; (6) is the vulnerability still reachable after C1 alone, and closed after C2.

Then output EXACTLY these three lines and nothing after them:
DECISION: YES or NO
PATCH_TYPE: incomplete, incorrect, or n/a
CONFIDENCE: high, medium, or low"""
        if extra_feedback:
            summary_prompt += ("\n\n## Verification feedback to address (a judge and/or static checks "
                               "challenged your previous analysis):\n" + str(extra_feedback)[:3000])

        temp_config = {"configurable": {"thread_id": f"summary_{uuid.uuid4()}"}}
        result = await self.agent.ainvoke({"messages": [HumanMessage(content=summary_prompt)]}, temp_config)
        
        # Keep the raw content (plan/sufficiency parsing uses _extract_response, which strips <think>).
        last = result["messages"][-1] if isinstance(result, dict) and "messages" in result else None
        raw = getattr(last, "content", None) if last is not None else None
        if isinstance(raw, list):
            raw = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in raw)
        analysis = (raw or self._extract_response(result)).strip()
        # AGENT_JUDGE_SEES_REASONING=1: prepend the server-side reasoning_content (vLLM --reasoning-parser) to the analysis.
        if os.environ.get("AGENT_JUDGE_SEES_REASONING") == "1" and last is not None and "<think>" not in analysis:
            rc = (getattr(last, "additional_kwargs", None) or {}).get("reasoning_content") or \
                 (getattr(last, "response_metadata", None) or {}).get("reasoning_content") or ""
            if rc.strip():
                analysis = "<think>\n" + rc.strip() + "\n</think>\n" + analysis

        self.collector.set_analysis_reasoning(analysis)
        decision = self.collector.extract_decision_from_reasoning(analysis)
        
        print("📊 COMMIT RELATIONSHIP ANALYSIS")
        print("=" * 70)
        print(analysis)
        print("=" * 70)
        
        if decision:
            print(f"\n🎯 Extracted Decision: {decision}")
        
        return analysis
    
    def _display_plan_details(self, plan_json):
        """Display detailed plan information"""
        print("\n📝 Detailed Plan:")
        print("=" * 70)
        for idx, step in enumerate(plan_json, 1):
            step_num = step.get('step_number', idx)
            action = step.get('action', 'N/A')
            params = step.get('parameters', {})
            reasoning = step.get('reasoning', 'N/A')
            
            print(f"\n[Step {step_num}] {action.upper()}")
            print(f"Parameters: {json.dumps(params, indent=2)}")
            print(f"Reasoning: {reasoning}")
        print("=" * 70)
    
    def _extract_response(self, result):
        """Extract content from agent result (strip Qwen <think>...</think> reasoning block)."""
        content = None
        if isinstance(result, dict) and "messages" in result:
            last_msg = result["messages"][-1]
            content = getattr(last_msg, "content", None)
        if content is None:
            content = str(result)
        if isinstance(content, list):
            content = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
        return re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip() or content

    async def resummarize_with_feedback(self, judge_feedback):
        """Re-run the analysis with the verification feedback appended to the prompt."""
        return await self.generate_summary(extra_feedback=judge_feedback)
    
    def display_memory_statistics(self):
        """Display comprehensive memory statistics"""
        print("\n" + "=" * 70)
        print("📈 MEMORY & PERFORMANCE STATISTICS")
        print("=" * 70)
        print(f"Session ID: {self.session_id}")
        print(f"Thread ID: {self.thread_id}")
        print(f"CVE Analyzed: {self.context['cve_id']}")
        print(f"\nPlan:")
        print(f"  - Total steps: {len(self.context['plan']) if self.context['plan'] else 0}")
        print(f"\nC1 Information Retrieved:")
        print(f"  - Issue: {'✓' if self.context['c1_info']['issue'] else '✗'}")
        print(f"  - Functions: {len(self.context['c1_info']['functions_added'])}")
        print(f"  - Variables: {len(self.context['c1_info']['variables'])}")
        print(f"\nC2 Information Retrieved:")
        print(f"  - Issue: {'✓' if self.context['c2_info']['issue'] else '✗'}")
        print(f"  - Functions: {len(self.context['c2_info']['functions_added'])}")
        print(f"  - Variables: {len(self.context['c2_info']['variables'])}")
        print(f"\nExecution Log:")
        print(f"  - Total actions: {len(self.context['execution_log'])}")
        
        successful = [log for log in self.context['execution_log'] 
                     if log.get('status') == 'success' and 'duration_seconds' in log]
        failed_count = sum(1 for log in self.context['execution_log'] 
                          if log.get('status') in ['failed', 'error'])
        
        print(f"  - Successful: {len(successful)}")
        print(f"  - Failed: {failed_count}")
        
        if successful:
            durations = [log['duration_seconds'] for log in successful]
            total_time = max(durations)
            sequential_time = sum(durations)
            
            print(f"\n⚡ Performance:")
            print(f"  - Concurrent execution time: {total_time:.2f}s")
            print(f"  - Sequential would take: {sequential_time:.2f}s")
            print(f"  - Time saved: {sequential_time - total_time:.2f}s")
            print(f"  - Speed improvement: {sequential_time/total_time:.1f}x faster")
        
        print("=" * 70)
