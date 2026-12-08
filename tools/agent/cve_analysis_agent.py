import asyncio
import os
import sys
from pathlib import Path
from typing import Optional, Dict, Any
from langchain_mcp_adapters.client import MultiServerMCPClient
from datetime import datetime

from qwen_vllm_openai_model import Qwen3VLLMOpenAI
from concurrent_autonomous_agent import ConcurrentAutonomousAgent

_HERE = Path(__file__).resolve().parent


class CVEAnalysisAgent:
    """CVE analysis agent driven through a vLLM OpenAI-compatible API."""
    
    def __init__(
        self,
        github_token: Optional[str] = None,
        firecrawl_api_key: Optional[str] = None,
        allowed_directory: str = "/workspace/agent/agent/python",
        model_name: str = "Qwen/Qwen3-14B",
        vllm_base_url: str = "http://localhost:8000/v1",
        enable_thinking: bool = True,
        results_dir: str = "/workspace/agent/agent/python",
        repo_path: Optional[str] = None,
        commits_json_path: Optional[str] = None,
    ):
        """Initialize configuration (not async resources yet)"""
        # Tokens are optional: without them only the local code-search tools (extract_function_with_info,
        # search_variable) are wired; with them get_issue / firecrawl_scrape are added.
        self.github_token = github_token or os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN")
        self.firecrawl_api_key = firecrawl_api_key or os.environ.get("FIRECRAWL_API_KEY")
        self.allowed_directory = allowed_directory
        self.model_name = model_name
        self.vllm_base_url = vllm_base_url
        self.enable_thinking = enable_thinking
        self.results_dir = results_dir
        # repo path and commit->repo map for the local tools
        self.repo_path = repo_path or os.environ.get("REPO_PATH")
        self.commits_json_path = commits_json_path or os.environ.get("COMMITS_JSON_PATH")
        
        # These will be initialized in initialize()
        self.client = None
        self.tools = None
        self.llm = None
        self.agent = None
        self.is_initialized = False
    
    async def initialize(self):
        """
        Setup MCP clients, load tools, and initialize LLM.
        Must be called before analyze().
        """
        if self.is_initialized:
            print("⚠️  Agent already initialized")
            return
        
        print("🔧 Initializing CVE Analysis Agent...")
        
        # Set environment variables
        if self.github_token:
            os.environ["GITHUB_PERSONAL_ACCESS_TOKEN"] = self.github_token
        
        # Ensure directory exists
        os.makedirs(self.allowed_directory, exist_ok=True)
        os.makedirs(self.results_dir, exist_ok=True)
        
        # Connect to MCP servers
        print("📡 Connecting to MCP servers...")
        # environment of the local MCP servers
        local_env = {
            **({"REPO_PATH": self.repo_path} if self.repo_path else {}),
            **({"COMMITS_JSON_PATH": self.commits_json_path} if self.commits_json_path else {}),
            "BASE_REPOS_PATH": os.environ.get("BASE_REPOS_PATH", str(Path(self.repo_path).parent) if self.repo_path else ""),
            "FUNCTION_CODE_DIR": os.path.join(self.results_dir, "function_index"),
            "PATH": os.environ.get("PATH", ""),
        }
        # MCP_FUNC_URL / MCP_VAR_URL set (tools/agent/start_mcp_servers.sh): connect to standalone servers;
        # otherwise spawn the two local servers as stdio subprocesses.
        func_url = os.environ.get("MCP_FUNC_URL"); var_url = os.environ.get("MCP_VAR_URL")
        if func_url and var_url:
            print(f"🔌 Connecting to STANDALONE MCP servers: func={func_url} var={var_url}")
            servers = {
                "function_parser": {"transport": "streamable_http", "url": func_url},
                "variable_parser":  {"transport": "streamable_http", "url": var_url},
            }
        else:
            servers = {
                "function_parser": {
                    "command": sys.executable,
                    "args": [str(_HERE / "extract_function_mcp.py")],
                    "transport": "stdio",
                    "env": local_env,
                },
                "variable_parser": {
                    "command": sys.executable,
                    "args": [str(_HERE / "extract_var_mcp.py")],
                    "transport": "stdio",
                    "env": local_env,
                },
            }
        # GitHub issue/PR retrieval (requires a token)
        if self.github_token:
            servers["github"] = {
                "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                "transport": "stdio",
                "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": self.github_token, "PATH": os.environ.get("PATH", "")},
            }
        # web retrieval (requires a Firecrawl key)
        if self.firecrawl_api_key:
            servers["firecrawl"] = {
                "command": "npx", "args": ["-y", "firecrawl-mcp"],
                "transport": "stdio",
                "env": {"FIRECRAWL_API_KEY": self.firecrawl_api_key, "PATH": os.environ.get("PATH", "")},
            }
        self.client = MultiServerMCPClient(servers)

        # Load tools
        print("🔨 Loading tools from MCP servers...")
        all_tools = await self.client.get_tools()

        required_tool_names = ["get_issue", "extract_function_with_info", "search_variable", "firecrawl_scrape"]
        self.tools = [t for t in all_tools if t.name in required_tool_names]
        print(f"   (github={'on' if self.github_token else 'off'}, firecrawl={'on' if self.firecrawl_api_key else 'off'})")
        
        print(f"✅ Loaded {len(self.tools)} tools:")
        for tool in self.tools:
            print(f"  - {tool.name}")
        
        # Initialize LLM via vLLM OpenAI API
        print(f"🤖 Connecting to vLLM server at {self.vllm_base_url}...")
        self.llm = Qwen3VLLMOpenAI(
            model_name=self.model_name,
            base_url=self.vllm_base_url,
            enable_thinking=self.enable_thinking,
            temperature=0.6,
            max_tokens=int(os.environ.get("AGENT_MAX_TOKENS", "4000"))
        )
        
        self.is_initialized = True
        print("✅ Agent initialized successfully!\n")
    
    async def analyze(
        self,
        cve_id: str,
        c1_hash: str,
        c2_hash: str,
        cve_json_path: str,
        commits_jsonl_path: str,
        slicing_jsonl_path: Optional[str] = None,
        auto_confirm: bool = False,
        max_retrieval_rounds: int = 2,
        max_steps_per_retrieval: int = 5,
        extra_feedback: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Run complete CVE analysis workflow.
        
        Args:
            cve_id: CVE identifier (e.g., "CVE-2024-11168")
            c1_hash: First commit hash
            c2_hash: Second commit hash
            cve_json_path: Path to CVE description JSON
            commits_jsonl_path: Path to commits JSONL
            slicing_jsonl_path: Optional path to interprocedural slicing JSONL
            auto_confirm: Skip user confirmation (default: False)
            max_retrieval_rounds: Max iterative-retrieval gap-fill rounds after Phase 2 (default: 2). Set to 0 to disable.
            max_steps_per_retrieval: Cap on additional steps per retrieval round (default: 5)
            extra_feedback: Phase-3 feedback on an unresolved Phase-1 prediction (this run is its Reanalyze)
        
        Returns:
            Dictionary with analysis results
        """
        if not self.is_initialized:
            raise RuntimeError("Agent not initialized. Call await agent.initialize() first.")
        
        print("="*70)
        print(f"🎯 STARTING CVE ANALYSIS: {cve_id}")
        print("="*70 + "\n")
        
        # Create agent instance for this analysis
        self.agent = ConcurrentAutonomousAgent(self.llm, self.tools)
        
        # Phase 1: Generate plan
        print("📋 Phase 1: Generating execution plan...")
        plan_json = await self.agent.generate_plan(
            cve_id=cve_id,
            c1_hash=c1_hash,
            c2_hash=c2_hash,
            cve_json_path=cve_json_path,
            commits_jsonl_path=commits_jsonl_path,
            slicing_jsonl_path=slicing_jsonl_path
        )
        
        if not plan_json:
            return {
                "status": "error",
                "message": "Failed to generate plan",
                "cve_id": cve_id
            }
        
        # User confirmation (unless auto_confirm)
        if not auto_confirm:
            print("\n" + "=" * 70)
            user_input = input("🤔 Execute this plan concurrently? (yes/no): ").strip().lower()
            
            if user_input != "yes":
                print("❌ Execution cancelled by user")
                self.agent.collector.display_summary()
                return {
                    "status": "cancelled",
                    "message": "User cancelled execution",
                    "cve_id": cve_id
                }
        
        # Phase 2: Execute plan concurrently
        print("\n⚡ Phase 2: Executing plan concurrently...")
        await self.agent.execute_plan_concurrently(plan_json)

        # Phase 2.5: Iterative retrieval — fill gaps if LLM reports insufficient context
        if max_retrieval_rounds > 0:
            print(f"\n🔁 Phase 2.5: Iterative retrieval (max {max_retrieval_rounds} rounds)...")
            await self.agent.iterative_retrieve(
                max_rounds=max_retrieval_rounds,
                max_steps_per_round=max_steps_per_retrieval,
            )

        # Phase 3: Generate analysis
        print("\n🔍 Phase 3: Generating analysis...")
        analysis = await self.agent.generate_summary(extra_feedback=extra_feedback)
        
        # Display collection summary
        self.agent.collector.display_summary()
        
        # Save results
        safe_cve = cve_id.replace(":", "_").replace("/", "_")
        safe_c1 = c1_hash[:7]
        safe_c2 = c2_hash[:7]
        
        output_filename = os.path.join(self.results_dir, f"{safe_cve}_{safe_c1}_{safe_c2}.json")
        self.agent.collector.save_to_json(output_filename)
        
        # Display memory statistics
        self.agent.display_memory_statistics()

        print("\n" + "=" * 70)
        print("✅ CVE ANALYSIS COMPLETE")
        print("=" * 70)
        
        return {
            "status": "success",
            "cve_id": cve_id,
            "c1_hash": c1_hash,
            "c2_hash": c2_hash,
            "analysis": analysis,
            "output_file": output_filename,
        }
    
    async def cleanup(self):
        """Clean up MCP clients if the client exposes a cleanup/aclose method."""
        if self.client:
            close = getattr(self.client, "cleanup", None) or getattr(self.client, "aclose", None)
            if close:
                try:
                    await close()
                    print("\n🧹 Cleaned up MCP clients")
                except Exception as e:
                    print(f"⚠️  Cleanup warning: {e}")
        self.is_initialized = False