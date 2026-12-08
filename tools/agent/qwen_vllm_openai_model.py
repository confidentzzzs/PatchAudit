from typing import Any, List, Optional, Dict
from langchain_openai import ChatOpenAI
from langchain_core.messages import BaseMessage
from langchain_core.outputs import ChatResult


class Qwen3VLLMOpenAI(ChatOpenAI):
    """ChatOpenAI wrapper for a vLLM OpenAI-compatible server with Qwen3 thinking support."""
    
    # Declare fields for Pydantic
    enable_thinking: bool = True
    last_thinking: str = ""
    
    class Config:
        arbitrary_types_allowed = True
    
    def __init__(
        self,
        model_name: str = "Qwen/Qwen3-8B",
        base_url: str = "http://localhost:8000/v1",
        enable_thinking: bool = True,
        temperature: float = 0.6,
        max_tokens: int = 8000,
        **kwargs
    ):
        """
        Initialize vLLM chat model via OpenAI API.
        
        Args:
            model_name: Model name (must match vLLM server)
            base_url: vLLM server URL
            enable_thinking: Enable thinking mode
            temperature: Sampling temperature
            max_tokens: Max tokens to generate
        """
        
        # Initialize parent with OpenAI config
        super().__init__(
            model=model_name,
            openai_api_key="EMPTY",  # vLLM needs no key
            openai_api_base=base_url,
            temperature=temperature,
            max_tokens=max_tokens,
            enable_thinking=enable_thinking,
            **kwargs
        )
        
        print(f"✅ Connected to vLLM server at {base_url}")
        print(f"   Model: {model_name}")
        print(f"   Thinking mode: {enable_thinking}")
    
    def get_last_thinking(self) -> str:
        """Get thinking content from last generation"""
        return self.last_thinking
    
    def _create_chat_result(self, response, generation_info=None) -> ChatResult:
        """Keep vLLM's `reasoning_content` in `additional_kwargs`; fall back to it when `.content` is empty."""
        result = super()._create_chat_result(response, generation_info)
        try:
            choices = response["choices"] if isinstance(response, dict) else response.model_dump(warnings=False)["choices"]
            for gen, ch in zip(result.generations, choices or []):
                rc = (ch.get("message") or {}).get("reasoning_content")
                if rc and "reasoning_content" not in gen.message.additional_kwargs:
                    gen.message.additional_kwargs["reasoning_content"] = rc
                # empty content (e.g. max_tokens reached inside <think>): use the reasoning text
                if rc and self.enable_thinking and not (gen.message.content or "").strip():
                    gen.message.content = rc
        except Exception:
            pass
        return result

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[Any] = None,
        **kwargs: Any,
    ) -> ChatResult:
        """Override to extract thinking content"""
        result = super()._generate(messages, stop, run_manager, **kwargs)

        if self.enable_thinking and result.generations:
            msg = result.generations[0].message
            content = msg.content
            # empty content: use reasoning_content
            if not (content or "").strip():
                rc = (msg.additional_kwargs or {}).get("reasoning_content") or \
                     (msg.response_metadata or {}).get("reasoning_content")
                if rc:
                    content = rc
                    msg.content = content

            # Try to extract thinking content
            # Format: <think>...</think>actual content
            if "<think>" in content and "</think>" in content:
                start = content.find("<think>") + 7
                end = content.find("</think>")
                self.last_thinking = content[start:end].strip()
                
                # Remove thinking from displayed content
                result.generations[0].message.content = content[end+8:].strip()
            else:
                self.last_thinking = ""
        
        return result
    
    def bind_tools(self, tools: List[Any], **kwargs: Any):
        """Bind tools to the model (required for ReAct agents)"""
        return self


# Test connection
if __name__ == "__main__":
    from langchain_core.messages import HumanMessage
    
    print("Testing vLLM OpenAI API connection...")
    
    try:
        llm = Qwen3VLLMOpenAI(
            model_name="Qwen/Qwen3-8B",
            base_url="http://localhost:8000/v1",
            enable_thinking=True,
            temperature=0.6
        )
        
        # Simple test
        response = llm.invoke([HumanMessage(content="What is 2+2? Explain briefly.")])
        
        print("\n" + "="*70)
        print("RESPONSE:")
        print("="*70)
        print(response.content)
        
        if llm.last_thinking:
            print("\n" + "="*70)
            print("THINKING:")
            print("="*70)
            print(llm.last_thinking)
        
        print("\n✅ Test successful!")
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        print("\nMake sure vLLM server is running:")
        print("python -m vllm.entrypoints.openai.api_server \\")
        print("    --model Qwen/Qwen3-8B \\")
        print("    --tensor-parallel-size 2 \\")
        print("    --port 8000 \\")
        print("    --trust-remote-code")