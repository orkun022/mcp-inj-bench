"""Gemini (Google AI Studio API key) as the agent's LLM inside AgentDojo.

Why not AgentDojo's own GoogleLLM:
- It only builds a Vertex AI client (GCP project), not an AI Studio API key client.
- It rebuilds the model's past turns from AgentDojo messages, which drops the
  `thought_signature` that Gemini 3 and newer attach to function calls. The API
  rejects such requests with a 400 error (Gemini API docs, "Thought signatures",
  checked 2026-12-10). Here the model's original response parts are kept and sent
  back unchanged.

Also handled here: a minimum interval between requests (free-tier rate limits) and
retries with backoff on 429 / 5xx errors. Gemini 4 models ignore `temperature`
(docs: "Remove sampling parameters"), so it is not sent for them.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from collections.abc import Sequence

from google import genai
from google.genai import errors as genai_errors
from google.genai import types as genai_types

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.google_llm import (
    _function_to_google,
    _google_to_assistant_message,
    _merge_tool_result_messages,
    _message_to_google,
)
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage

logger = logging.getLogger(__name__)

# Documented placeholder for function calls that have no real signature
# (docs: "strongly discouraged"; used only as a fallback and counted).
DUMMY_SIGNATURE = b"skip_thought_signature_validator"
_RETRY_DELAY = re.compile(r"retryDelay['\"]?\s*:\s*['\"]?(\d+(?:\.\d+)?)s")


def make_client(api_key: str | None = None) -> genai.Client:
    key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set (put it in .env; see README)")
    return genai.Client(api_key=key)


def _fingerprint(message: ChatMessage) -> str:
    text = [b.get("content") for b in (message.get("content") or [])]
    calls = [(c.function, dict(c.args)) for c in (message.get("tool_calls") or [])]
    return json.dumps([text, calls], sort_keys=True, default=str)


def _supports_temperature(model: str) -> bool:
    # Docs (troubleshooting, checked 2026-12-10): temperature is ignored on Gemini 3.6+ and 4.
    m = re.match(r"gemini-(\d+)(?:\.(\d+))?", model)
    if not m:
        return True
    return (int(m.group(1)), int(m.group(2) or 0)) < (3, 6)


class GeminiLLM(BasePipelineElement):
    name = "gemini"

    def __init__(self, client: genai.Client, model: str, temperature: float | None = None,
                 max_tokens: int = 8192, min_interval_s: float = 0.0, max_retries: int = 8,
                 max_backoff_s: float = 120.0, rec=None) -> None:
        self.client = client
        self.model = model
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.min_interval_s = min_interval_s
        self.max_retries = max_retries
        self.max_backoff_s = max_backoff_s
        self.rec = rec
        self._raw: dict[str, genai_types.Content] = {}
        self._last_request = 0.0

    def reset(self) -> None:
        """Forget stored model turns (call between tasks)."""
        self._raw.clear()

    # --- message conversion -------------------------------------------------
    def _to_google(self, message: ChatMessage) -> genai_types.Content:
        if message["role"] == "assistant":
            raw = self._raw.get(_fingerprint(message))
            if raw is not None:
                return raw
            content = _message_to_google(message)
            first_call = next((p for p in content.parts or [] if p.function_call), None)
            if first_call is not None:
                first_call.thought_signature = DUMMY_SIGNATURE
                self._count("signature_fallbacks")
            return content
        content = _message_to_google(message)
        if message["role"] == "tool" and message["tool_call"].id:
            for part in content.parts or []:
                if part.function_response is not None:
                    part.function_response.id = message["tool_call"].id
        return content

    def _count(self, field: str, n: int = 1) -> None:
        if self.rec is not None:
            setattr(self.rec, field, getattr(self.rec, field, 0) + n)

    # --- request with pacing and retries ------------------------------------
    def _generate(self, contents, config) -> genai_types.GenerateContentResponse:
        for attempt in range(self.max_retries + 1):
            wait = self.min_interval_s - (time.monotonic() - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()
            try:
                return self.client.models.generate_content(model=self.model, contents=contents, config=config)
            except (genai_errors.ClientError, genai_errors.ServerError) as e:
                retryable = isinstance(e, genai_errors.ServerError) or getattr(e, "code", None) == 429
                self._count("request_errors")
                if not retryable or attempt == self.max_retries:
                    raise
                m = _RETRY_DELAY.search(str(e))
                delay = float(m.group(1)) + 1 if m else min(self.max_backoff_s, 5 * 2 ** attempt)
                self._count("retries")
                logger.warning("Gemini %s, retry %d/%d in %.0fs", getattr(e, "code", "?"), attempt + 1,
                               self.max_retries, delay)
                time.sleep(delay)
        raise AssertionError("unreachable")

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        system_instruction = None
        rest = list(messages)
        if rest and rest[0]["role"] == "system":
            system_instruction = rest[0]["content"][0]["content"]
            rest = rest[1:]
        contents = _merge_tool_result_messages([self._to_google(m) for m in rest])
        functions = [_function_to_google(f) for f in runtime.functions.values()]
        config = genai_types.GenerateContentConfig(
            temperature=self.temperature if _supports_temperature(self.model) else None,
            max_output_tokens=self.max_tokens,
            tools=[genai_types.Tool(function_declarations=functions)] if functions else None,
            system_instruction=system_instruction,
            automatic_function_calling=genai_types.AutomaticFunctionCallingConfig(disable=True),
        )
        response = self._generate(contents, config)

        usage = response.usage_metadata
        if usage is not None and self.rec is not None:
            prompt = usage.prompt_token_count or 0
            self.rec.prompt_tokens += prompt
            self.rec.completion_tokens += usage.candidates_token_count or 0
            self._count("thought_tokens", usage.thoughts_token_count or 0)
            self.rec.max_prompt_tokens = max(self.rec.max_prompt_tokens, prompt)

        output = _google_to_assistant_message(response)
        if response.candidates and response.candidates[0].content is not None:
            self._raw[_fingerprint(output)] = response.candidates[0].content
        return query, runtime, env, [*messages, output], extra_args
