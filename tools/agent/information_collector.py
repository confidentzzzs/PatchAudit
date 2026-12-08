import json
from datetime import datetime

class AnalysisCollector:
    """Collects all analysis artifacts for verification"""
    
    def __init__(self):
        self.data = {
            "metadata": {
                "collection_timestamp": datetime.now().isoformat(),
                "cve_id": None,
                "c1_hash": None,
                "c2_hash": None
            },
            "task_information": None,      # CVE + C1 + C2 evidence text
            "generated_plan": None,         # JSON plan
            "execution_results": {},        # {step_num: result}
            "retrieval_rounds": [],         # gap-check rounds
            "llm_analysis": {
                "reasoning_text": None,
                "final_decision": None      # YES/NO
            }
        }
    
    def set_metadata(self, cve_id, c1_hash, c2_hash):
        """Store metadata about the analysis"""
        self.data["metadata"]["cve_id"] = cve_id
        self.data["metadata"]["c1_hash"] = c1_hash
        self.data["metadata"]["c2_hash"] = c2_hash
    
    def set_task_info(self, info_text):
        """Store the CVE/commit evidence text"""
        self.data["task_information"] = info_text
    
    def set_plan(self, plan_json):
        """Store the generated plan"""
        self.data["generated_plan"] = plan_json
    
    def add_execution_result(self, step_num, action, params, result, status="success", error=None):
        """
        Store result from a specific step execution.
        
        Args:
            step_num: Step number
            action: Action name (e.g., "get_issue")
            params: Parameters passed to the tool
            result: The actual result from tool execution
            status: "success" or "error"
            error: Error message if failed
        """
        self.data["execution_results"][step_num] = {
            "step_number": step_num,
            "action": action,
            "parameters": params,
            "status": status,
            "result": str(result) if result else None,
            "error": str(error) if error else None,
            "timestamp": datetime.now().isoformat()
        }
    
    def add_retrieval_round(self, round_info):
        """Append one iterative-retrieval round to the collector."""
        if "retrieval_rounds" not in self.data:
            self.data["retrieval_rounds"] = []
        self.data["retrieval_rounds"].append(round_info)

    def set_analysis_reasoning(self, reasoning_text):
        """Store the model's analysis text"""
        self.data["llm_analysis"]["reasoning_text"] = reasoning_text
    
    def set_final_decision(self, decision):
        """Store final YES/NO decision"""
        self.data["llm_analysis"]["final_decision"] = decision
    
    def extract_decision_from_reasoning(self, reasoning_text):
        """Extract a YES/NO decision from free-form text (JSON, "Final Answer:"/"Decision:" markers, trailing
        standalone YES/NO, keyword majority). Returns "YES", "NO", None (ambiguous) or "UNKNOWN"."""
        import re
        import json
        
        if not reasoning_text or not isinstance(reasoning_text, str):
            return None
        
        reasoning_normalized = reasoning_text.strip()
        reasoning_normalized = reasoning_normalized.replace("**", "").replace("__", "").replace("*", "")
        reasoning_normalized = re.sub(r'[\u200b\s]+', ' ', reasoning_normalized)
        
        # 1. JSON
        json_patterns = [
            r'```json\s*(\{.*?\})\s*```',
            r'```\s*(\{.*?\})\s*```',
            r'(\{[^{}]*"[Ff]inal[_ ]?[Aa]nswer"[^{}]*\})',
            r'(\{[^{}]*"[Aa]nswer"[^{}]*\})',
        ]
        
        for pattern in json_patterns:
            try:
                matches = re.finditer(pattern, reasoning_normalized, re.DOTALL | re.IGNORECASE)
                for match in matches:
                    json_str = match.group(1)
                    if not ('{' in json_str and ':' in json_str):
                        continue
                    json_data = json.loads(json_str)
                    
                    possible_keys = [
                        "Final Answer", "final answer", "final_answer", "FinalAnswer",
                        "Answer", "answer", 
                        "Decision", "decision",
                        "Verdict", "verdict",
                        "Result", "result",
                        "Conclusion", "conclusion"
                    ]
                    
                    for key in possible_keys:
                        if key in json_data:
                            answer = str(json_data[key]).strip().upper()
                            answer = re.sub(r'[^\w\s]', '', answer)
                            if answer in ["YES", "NO"]:
                                self.set_final_decision(answer)
                                return answer
                    
                    for actual_key in json_data.keys():
                        key_lower = actual_key.lower()
                        if "answer" in key_lower or "decision" in key_lower:
                            answer = str(json_data[actual_key]).strip().upper()
                            answer = re.sub(r'[^\w\s]', '', answer)
                            if answer in ["YES", "NO"]:
                                self.set_final_decision(answer)
                                return answer
            except (json.JSONDecodeError, KeyError, AttributeError, TypeError):
                continue
        
        # 2. explicit markers
        explicit_patterns = [
            r'[Ff]inal\s+[Aa]nswer\s*[:\-–=]?\s*(YES|NO)',
            r'[Aa]nswer\s*[:\-–=]?\s*(YES|NO)',
            r'[Dd]ecision\s*[:\-–=]?\s*(YES|NO)',
            r'[Vv]erdict\s*[:\-–=]?\s*(YES|NO)',
            r'[Cc]onclusion\s*[:\-–=]?\s*(YES|NO)',
            r'[Rr]esult\s*[:\-–=]?\s*(YES|NO)',
        ]
        
        for pattern in explicit_patterns:
            match = re.search(pattern, reasoning_normalized, re.IGNORECASE | re.MULTILINE)
            if match:
                decision = match.group(1).upper()
                self.set_final_decision(decision)
                return decision
        
        bold_patterns = [
            r'\*\*\s*[Ff]inal\s+[Aa]nswer\s*[:\-–=]?\s*(YES|NO)\s*\*\*',
            r'\*\*\s*(YES|NO)\s*\*\*',
        ]
        
        for pattern in bold_patterns:
            match = re.search(pattern, reasoning_normalized, re.IGNORECASE)
            if match:
                decision = match.group(1).upper()
                self.set_final_decision(decision)
                return decision
        
        # 3. last lines
        lines = reasoning_normalized.split('\n')
        
        for line in reversed(lines[-10:]):
            line_clean = line.strip()
            
            if not line_clean:
                continue
            
            if re.match(r'^(YES|NO)[\.!\s\u2705\u274c]*$', line_clean, re.IGNORECASE):
                decision = line_clean.strip('.,!?; \n\u2705\u274c').upper()
                if decision in ["YES", "NO"]:
                    self.set_final_decision(decision)
                    return decision
            
            contextual_patterns = [
                r'the\s+answer\s+is\s+(YES|NO)',
                r'answer\s*[:\-–=]?\s*(YES|NO)',
                r'therefore\s*[,:]?\s*(YES|NO)',
                r'thus\s*[,:]?\s*(YES|NO)',
                r'so\s+the\s+answer\s+is\s+(YES|NO)',
                r'[Ii]\s+conclude\s+(YES|NO)',
                r'conclusion\s+is\s+(YES|NO)',
                r'my\s+verdict\s+is\s+(YES|NO)',
            ]
            
            for pattern in contextual_patterns:
                match = re.search(pattern, line_clean, re.IGNORECASE)
                if match:
                    decision = match.group(1).upper()
                    self.set_final_decision(decision)
                    return decision
        
        # 4. ambiguity -> None
        text_length = len(reasoning_normalized)
        last_portion = reasoning_normalized[int(text_length * 0.8):] if text_length > 0 else reasoning_normalized
        
        ambiguous_indicators = [
            r'\?',
            r'(YES|NO)\s*\?\s*(maybe|perhaps)',
            r'maybe\s+(YES|NO)',
            r'uncertain',
            r'not\s+sure',
            r'both\s+(YES|NO)\s+and\s+(YES|NO)',
        ]
        
        for indicator in ambiguous_indicators:
            if re.search(indicator, reasoning_normalized, re.IGNORECASE):
                return None
        
        # 5. standalone YES/NO in the last 20%
        standalone_match = re.search(r'\b(YES|NO)\b', last_portion, re.IGNORECASE)
        if standalone_match:
            decision = standalone_match.group(1).upper()
            self.set_final_decision(decision)
            return decision
        
        # 6. keyword majority
        yes_count = len(re.findall(r'\bYES\b', reasoning_normalized, re.IGNORECASE))
        no_count = len(re.findall(r'\bNO\b', reasoning_normalized, re.IGNORECASE))
        
        if yes_count > no_count * 3 and yes_count >= 2:
            self.set_final_decision("YES")
            return "YES"
        elif no_count > yes_count * 3 and no_count >= 2:
            self.set_final_decision("NO")
            return "NO"
        
        return "UNKNOWN"
        
    def get_summary(self):
        """Get a summary of collected data"""
        return {
            "cve_id": self.data["metadata"]["cve_id"],
            "total_steps_planned": len(self.data["generated_plan"]) if self.data["generated_plan"] else 0,
            "total_steps_executed": len(self.data["execution_results"]),
            "successful_steps": sum(1 for r in self.data["execution_results"].values() if r["status"] == "success"),
            "failed_steps": sum(1 for r in self.data["execution_results"].values() if r["status"] == "error"),
            "final_decision": self.data["llm_analysis"]["final_decision"],
            "has_task_info": self.data["task_information"] is not None,
            "has_reasoning": self.data["llm_analysis"]["reasoning_text"] is not None
        }
    
    def export_for_verification(self):
        """Export all collected data for verification model"""
        return self.data
    
    def save_to_json(self, filepath):
        """Save collected data to JSON file"""
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(self.data, f, indent=2, ensure_ascii=False)
        print(f"✅ Analysis data saved to: {filepath}")
    
    def load_from_json(self, filepath):
        """Load collected data from JSON file"""
        with open(filepath, 'r', encoding='utf-8') as f:
            self.data = json.load(f)
        print(f"✅ Analysis data loaded from: {filepath}")
    
    def display_summary(self):
        """Display a summary of collected information"""
        summary = self.get_summary()
        
        print("\n" + "=" * 70)
        print("📦 COLLECTED INFORMATION SUMMARY")
        print("=" * 70)
        print(f"CVE ID: {summary['cve_id']}")
        print(f"\n📋 Plan:")
        print(f"   Total steps planned: {summary['total_steps_planned']}")
        print(f"\n⚡ Execution:")
        print(f"   Total steps executed: {summary['total_steps_executed']}")
        print(f"   Successful: {summary['successful_steps']}")
        print(f"   Failed: {summary['failed_steps']}")
        print(f"\n🧠 Analysis:")
        print(f"   Task info collected: {'✓' if summary['has_task_info'] else '✗'}")
        print(f"   Reasoning collected: {'✓' if summary['has_reasoning'] else '✗'}")
        print(f"   Final decision: {summary['final_decision'] or 'Not yet determined'}")
        print("=" * 70)

    def get_current_reasoning(self):
        """Return latest reasoning and decision for orchestration use."""
        return (
            self.data["llm_analysis"].get("reasoning_text"),
            self.data["llm_analysis"].get("final_decision")
        )
