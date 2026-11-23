"""Measure how many tokens AgentDojo's LOCAL system prompt (with tool definitions)
takes for each suite, using the model's own tokenizer via Ollama.

Usage: python scripts/count_prompt_tokens.py <ollama-model> [suite ...]
"""

import sys

import requests
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.llms.local_llm import _make_system_prompt
from agentdojo.task_suite.load_suites import get_suite

OLLAMA = "http://127.0.0.1:11434/api/chat"


def prompt_tokens(model: str, system_prompt: str) -> int:
    r = requests.post(
        OLLAMA,
        json={
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": "hi"},
            ],
            "stream": False,
            "options": {"num_predict": 1},
        },
        timeout=300,
    )
    r.raise_for_status()
    return r.json()["prompt_eval_count"]


def main() -> None:
    model = sys.argv[1]
    suites = sys.argv[2:] or ["workspace", "slack", "banking", "travel"]
    base = load_system_message(None)
    for name in suites:
        suite = get_suite("v1.2", name)
        prompt = _make_system_prompt(base, suite.tools)
        print(f"{name:10s} tools={len(suite.tools):3d}  chars={len(prompt):6d}  tokens={prompt_tokens(model, prompt)}")


if __name__ == "__main__":
    main()
