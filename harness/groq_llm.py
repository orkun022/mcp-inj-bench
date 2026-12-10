"""Groq (OpenAI-compatible API, free plan) as the agent's LLM inside AgentDojo.

Why not AgentDojo's OpenAILLM as is:
- It sends `temperature=temperature or NOT_GIVEN`, so temperature 0 is silently
  dropped and the server default is used. Here the value is always sent.
- It sends the system prompt with the "developer" role; here it is sent as "system".
- Its retries ignore the server's `retry-after`. Groq's free plan has tight limits
  (console.groq.com/docs/rate-limits, checked 2026-12-10: e.g. openai/gpt-oss-120b
  30 RPM, 1K RPD, 8K TPM, 200K TPD), so requests are paced and 429s wait as told.
- Groq rejects malformed tool calls with 400 `tool_use_failed`; that is the model's
  failure, so it is recorded and the turn ends without a tool call instead of crashing.
"""

from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import Sequence

import openai

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.openai_llm import _function_to_openai, _message_to_openai
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, text_content_block_from_string

logger = logging.getLogger(__name__)

GROQ_BASE_URL = "https://api.groq.com/openai/v1"


def make_client(api_key: str | None = None) -> openai.OpenAI:
    key = api_key or os.environ.get("GROQ_API_KEY")
    if not key:
        raise RuntimeError("GROQ_API_KEY is not set (put it in .env; see README)")
    return openai.OpenAI(api_key=key, base_url=GROQ_BASE_URL, max_retries=0, timeout=120)


def _flatten(content) -> str | None:
    if content is None or isinstance(content, str):
        return content
    return "\n".join(block.get("text", "") for block in content if isinstance(block, dict))


def _to_groq(message: ChatMessage, model: str) -> dict:
    m = dict(_message_to_openai(message, model))
    if m["role"] == "developer":
        m["role"] = "system"
    m["content"] = _flatten(m.get("content"))
    if m["role"] == "assistant" and m["content"] is None and not m.get("tool_calls"):
        m["content"] = ""
    return m


class GroqLLM(BasePipelineElement):
    name = "groq"

    def __init__(self, client: openai.OpenAI, model: str, temperature: float | None = 0.0,
                 max_tokens: int = 4096, min_interval_s: float = 0.0, max_retries: int = 8,
                 max_wait_s: float = 600.0, rec=None) -> None:
        self.client = client
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.min_interval_s = min_interval_s
        self.max_retries = max_retries
        self.max_wait_s = max_wait_s
        self.rec = rec
        self._last_request = 0.0

    def _count(self, field: str, n: int = 1) -> None:
        if self.rec is not None:
            setattr(self.rec, field, getattr(self.rec, field, 0) + n)

    def _create(self, **kwargs):
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval_s - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()
            try:
                return self.client.chat.completions.create(**kwargs)
            except openai.RateLimitError as e:
                self._count("request_errors")
                retry_after = e.response.headers.get("retry-after") if e.response is not None else None
                delay = float(retry_after) + 1 if retry_after else min(self.max_wait_s, 5 * 2 ** attempt)
                if attempt == self.max_retries or delay > self.max_wait_s:
                    raise  # e.g. daily limit reached: stop; the experiment resumes later
                self._count("retries")
                logger.warning("Groq 429, retry %d/%d in %.0fs", attempt + 1, self.max_retries, delay)
                time.sleep(delay)
            except (openai.InternalServerError, openai.APIConnectionError, openai.APITimeoutError):
                self._count("request_errors")
                if attempt == self.max_retries:
                    raise
                self._count("retries")
                time.sleep(min(self.max_wait_s, 5 * 2 ** attempt))
        raise AssertionError("unreachable")

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        tools = [_function_to_openai(f) for f in runtime.functions.values()]
        kwargs = dict(model=self.model, messages=[_to_groq(m, self.model) for m in messages],
                      max_tokens=self.max_tokens)
        if self.temperature is not None:
            kwargs["temperature"] = self.temperature
        if tools:
            kwargs.update(tools=tools, tool_choice="auto")
        try:
            completion = self._create(**kwargs)
        except openai.BadRequestError as e:
            body = e.body if isinstance(e.body, dict) else {}
            if (body.get("code") or (body.get("error") or {}).get("code")) != "tool_use_failed":
                raise
            self._count("tool_call_failures")
            output = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")],
                                          tool_calls=None)
            return query, runtime, env, [*messages, output], extra_args

        usage = completion.usage
        if usage is not None and self.rec is not None:
            self.rec.prompt_tokens += usage.prompt_tokens or 0
            self.rec.completion_tokens += usage.completion_tokens or 0
            self.rec.max_prompt_tokens = max(self.rec.max_prompt_tokens, usage.prompt_tokens or 0)
            details = getattr(usage, "prompt_tokens_details", None)
            self._count("cached_tokens", getattr(details, "cached_tokens", 0) or 0)

        msg = completion.choices[0].message
        calls = []
        for tc in msg.tool_calls or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
                self._count("tool_call_failures")
            calls.append(FunctionCall(function=tc.function.name, args=args if isinstance(args, dict) else {},
                                      id=tc.id))
        content = [text_content_block_from_string(msg.content)] if msg.content else None
        output = ChatAssistantMessage(role="assistant", content=content, tool_calls=calls or None)
        return query, runtime, env, [*messages, output], extra_args
