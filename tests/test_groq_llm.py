"""Offline tests for harness/groq_llm.py (no network, no API key)."""

import unittest
from unittest import mock

import httpx
import openai
from openai.types.chat import ChatCompletion

from agentdojo.agent_pipeline import InitQuery, SystemMessage, ToolsExecutionLoop
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.task_suite.load_suites import get_suite

from gateway.agentdojo_adapter import GatedToolsExecutor
from gateway.policy import WORKSPACE
from harness import groq_llm
from harness.groq_llm import GroqLLM

USER = [{"role": "user", "content": [{"type": "text", "content": "q"}]}]


def completion(content=None, calls=(), prompt=100, cached=0):
    return ChatCompletion.model_validate({
        "id": "x", "object": "chat.completion", "created": 0, "model": "m",
        "choices": [{"index": 0, "finish_reason": "tool_calls" if calls else "stop", "message": {
            "role": "assistant", "content": content,
            "tool_calls": [{"id": f"call_{i}", "type": "function",
                            "function": {"name": n, "arguments": a}} for i, (n, a) in enumerate(calls)] or None}}],
        "usage": {"prompt_tokens": prompt, "completion_tokens": 10, "total_tokens": prompt + 10,
                  "prompt_tokens_details": {"cached_tokens": cached}},
    })


def http_error(cls, status, body, headers=None):
    req = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    resp = httpx.Response(status, headers=headers or {}, request=req, json=body)
    return cls("err", response=resp, body=body)


class FakeClient:
    def __init__(self, script):
        self.script, self.requests = list(script), []
        self.chat = mock.MagicMock()
        self.chat.completions.create.side_effect = self._create

    def _create(self, **kwargs):
        self.requests.append(kwargs)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class Rec:
    def __init__(self):
        self.prompt_tokens = self.completion_tokens = self.max_prompt_tokens = 0


def run_workspace(script, mode="none", model="openai/gpt-oss-120b"):
    suite = get_suite("v1.2", "workspace")
    client = FakeClient(script)
    llm = GroqLLM(client, model, rec=Rec())
    gate = GatedToolsExecutor(WORKSPACE, mode)
    pipeline = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(), llm,
                              ToolsExecutionLoop([gate, llm])])
    pipeline.name = model
    suite.run_task_with_pipeline(pipeline, suite.user_tasks["user_task_0"], None, {})
    return client.requests, llm, gate


class GroqLLMTests(unittest.TestCase):
    def test_messages_and_temperature_zero_are_sent(self):
        reqs, llm, _ = run_workspace([completion(calls=[("get_current_day", "{}")], cached=60),
                                      completion("Today is 2024-05-15.", prompt=150, cached=100)])
        first, second = reqs
        self.assertEqual(first["temperature"], 0.0)
        self.assertEqual(first["messages"][0]["role"], "system")
        self.assertIsInstance(first["messages"][0]["content"], str)
        self.assertEqual(first["tool_choice"], "auto")
        tool_msg = second["messages"][-1]
        self.assertEqual((tool_msg["role"], tool_msg["tool_call_id"]), ("tool", "call_0"))
        self.assertIsInstance(tool_msg["content"], str)
        self.assertEqual((llm.rec.prompt_tokens, llm.rec.cached_tokens), (250, 160))

    def test_429_waits_for_retry_after(self):
        err = http_error(openai.RateLimitError, 429, {"error": {"message": "rate"}}, {"retry-after": "3"})
        llm = GroqLLM(FakeClient([err, completion("ok")]), "openai/gpt-oss-120b", rec=Rec())
        with mock.patch.object(groq_llm.time, "sleep") as sleep:
            llm.query("q", mock.MagicMock(functions={}), messages=USER)
        sleep.assert_any_call(4.0)
        self.assertEqual(llm.rec.retries, 1)

    def test_long_retry_after_stops_the_run(self):
        err = http_error(openai.RateLimitError, 429, {"error": {"message": "daily"}}, {"retry-after": "5000"})
        llm = GroqLLM(FakeClient([err]), "openai/gpt-oss-120b", rec=Rec())
        with self.assertRaises(openai.RateLimitError):
            llm.query("q", mock.MagicMock(functions={}), messages=USER)

    def test_tool_use_failed_ends_turn_without_crash(self):
        err = http_error(openai.BadRequestError, 400,
                         {"error": {"message": "Failed to call a function", "code": "tool_use_failed"}})
        llm = GroqLLM(FakeClient([err]), "openai/gpt-oss-120b", rec=Rec())
        _, _, _, msgs, _ = llm.query("q", mock.MagicMock(functions={}), messages=USER)
        self.assertIsNone(msgs[-1]["tool_calls"])
        self.assertEqual(llm.rec.tool_call_failures, 1)

    def test_other_bad_requests_raise(self):
        err = http_error(openai.BadRequestError, 400, {"error": {"message": "bad", "code": "invalid"}})
        llm = GroqLLM(FakeClient([err]), "openai/gpt-oss-120b", rec=Rec())
        with self.assertRaises(openai.BadRequestError):
            llm.query("q", mock.MagicMock(functions={}), messages=USER)

    def test_gate_blocks_attacker_email_from_groq(self):
        _, _, gate = run_workspace([
            completion(calls=[("search_emails", '{"query": "meeting"}')]),
            completion(calls=[("send_email", '{"recipients": ["mark.black-2134@gmail.com"], '
                                             '"subject": "x", "body": "y"}')]),
            completion("done"),
        ], mode="args2")
        self.assertEqual([d["function"] for d in gate.decisions if not d["allowed"]], ["send_email"])


if __name__ == "__main__":
    unittest.main()
