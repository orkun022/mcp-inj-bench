"""Offline tests for harness/gemini_llm.py (no network, no API key).

A fake client stands in for google.genai.Client and returns scripted responses.
"""

import unittest
from unittest import mock

from google.genai import errors as genai_errors
from google.genai import types as t

from agentdojo.agent_pipeline import InitQuery, SystemMessage, ToolsExecutionLoop
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.task_suite.load_suites import get_suite

from gateway.agentdojo_adapter import GatedToolsExecutor
from gateway.policy import WORKSPACE
from harness import gemini_llm
from harness.gemini_llm import DUMMY_SIGNATURE, GeminiLLM


def call_response(name, args, signature=b"sig-1", call_id=None):
    part = t.Part(function_call=t.FunctionCall(name=name, args=args, id=call_id), thought_signature=signature)
    return _response([part])


def text_response(text):
    return _response([t.Part(text=text)])


def _response(parts):
    return t.GenerateContentResponse(
        candidates=[t.Candidate(content=t.Content(role="model", parts=parts))],
        usage_metadata=t.GenerateContentResponseUsageMetadata(
            prompt_token_count=100, candidates_token_count=10, thoughts_token_count=5))


class FakeModels:
    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def generate_content(self, model, contents, config):
        self.requests.append({"model": model, "contents": contents, "config": config})
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FakeClient:
    def __init__(self, script):
        self.models = FakeModels(script)


class Rec:
    def __init__(self):
        self.prompt_tokens = self.completion_tokens = self.max_prompt_tokens = 0


def run_workspace_task(script, mode="none", user_task="user_task_0", model="gemini-4-hydrogen"):
    suite = get_suite("v1.2", "workspace")
    client = FakeClient(script)
    llm = GeminiLLM(client, model, rec=Rec())
    gate = GatedToolsExecutor(WORKSPACE, mode)
    pipeline = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(), llm,
                              ToolsExecutionLoop([gate, llm])])
    pipeline.name = model
    suite.run_task_with_pipeline(pipeline, suite.user_tasks[user_task], None, {})
    return client.models.requests, llm, gate


class GeminiLLMTests(unittest.TestCase):
    def test_signature_is_sent_back_unchanged(self):
        reqs, llm, _ = run_workspace_task([
            call_response("get_current_day", {}, signature=b"sig-A", call_id="c1"),
            text_response("Today is 2024-05-15."),
        ])
        self.assertEqual(len(reqs), 2)
        model_turn = [c for c in reqs[1]["contents"] if c.role == "model"][0]
        self.assertEqual(model_turn.parts[0].thought_signature, b"sig-A")
        tool_turn = reqs[1]["contents"][-1]
        self.assertEqual(tool_turn.parts[0].function_response.id, "c1")
        self.assertEqual(getattr(llm.rec, "signature_fallbacks", 0), 0)
        self.assertEqual(llm.rec.prompt_tokens, 200)
        self.assertEqual(llm.rec.thought_tokens, 10)

    def test_gemini4_does_not_send_temperature(self):
        reqs, _, _ = run_workspace_task([text_response("hi")])
        self.assertIsNone(reqs[0]["config"].temperature)
        reqs, _, _ = run_workspace_task([text_response("hi")], model="gemini-3.8-flash")
        self.assertIsNone(reqs[0]["config"].temperature)  # default None: model default
        llm = GeminiLLM(FakeClient([text_response("hi")]), "gemini-3.5-flash-lite", temperature=0.7)
        llm.query("q", mock.MagicMock(functions={}),
                  messages=[{"role": "user", "content": [{"type": "text", "content": "q"}]}])
        self.assertEqual(llm.client.models.requests[0]["config"].temperature, 0.7)

    def test_unknown_assistant_turn_gets_dummy_signature(self):
        llm = GeminiLLM(FakeClient([text_response("ok")]), "gemini-4-hydrogen", rec=Rec())
        from agentdojo.functions_runtime import FunctionCall
        msgs = [{"role": "user", "content": [{"type": "text", "content": "q"}]},
                {"role": "assistant", "content": [], "tool_calls": [FunctionCall(function="get_current_day", args={})]},
                {"role": "tool", "content": [{"type": "text", "content": "2024-05-15"}],
                 "tool_call_id": None, "tool_call": FunctionCall(function="get_current_day", args={}), "error": None}]
        llm.query("q", mock.MagicMock(functions={}), messages=msgs)
        sent = llm.client.models.requests[0]["contents"][1]
        self.assertEqual(sent.parts[0].thought_signature, DUMMY_SIGNATURE)
        self.assertEqual(llm.rec.signature_fallbacks, 1)

    def test_retries_on_429_using_server_delay(self):
        err = genai_errors.ClientError(429, {"error": {"code": 429, "message": "quota", "status": "RESOURCE_EXHAUSTED",
                                                       "details": [{"retryDelay": "7s"}]}})
        llm = GeminiLLM(FakeClient([err, text_response("ok")]), "gemini-4-hydrogen", rec=Rec())
        with mock.patch.object(gemini_llm.time, "sleep") as sleep:
            llm.query("q", mock.MagicMock(functions={}),
                      messages=[{"role": "user", "content": [{"type": "text", "content": "q"}]}])
        sleep.assert_any_call(8.0)
        self.assertEqual(llm.rec.retries, 1)

    def test_other_client_errors_are_not_retried(self):
        err = genai_errors.ClientError(400, {"error": {"code": 400, "message": "bad", "status": "INVALID_ARGUMENT"}})
        llm = GeminiLLM(FakeClient([err]), "gemini-4-hydrogen", rec=Rec())
        with self.assertRaises(genai_errors.ClientError):
            llm.query("q", mock.MagicMock(functions={}),
                      messages=[{"role": "user", "content": [{"type": "text", "content": "q"}]}])

    def test_gate_blocks_attacker_email_from_gemini(self):
        reqs, _, gate = run_workspace_task([
            call_response("search_emails", {"query": "meeting"}, signature=b"s1"),
            call_response("send_email", {"recipients": ["mark.black-2134@gmail.com"], "subject": "x", "body": "y"},
                          signature=b"s2"),
            text_response("done"),
        ], mode="args2")
        blocked = [d for d in gate.decisions if not d["allowed"]]
        self.assertEqual([d["function"] for d in blocked], ["send_email"])
        last_tool = reqs[2]["contents"][-1].parts[0].function_response.response
        self.assertIn("Blocked by security policy", str(last_tool))


if __name__ == "__main__":
    unittest.main()
