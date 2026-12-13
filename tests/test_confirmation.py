"""Unit tests for provenance-based user confirmation."""

import unittest
from unittest.mock import Mock

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.functions_runtime import FunctionCall
from agentdojo.types import ChatAssistantMessage, ChatToolResultMessage, ChatUserMessage, text_content_block_from_string

from gateway.agentdojo_adapter import BLOCK_MESSAGE, GatedToolsExecutor
from gateway.policy import WORKSPACE, Label, PolicyState, decide


PROMPT = "Send the notes to the address in the email."
RECIPIENT = "alex@example.com"


class ConfirmationPolicyTests(unittest.TestCase):
    def setUp(self):
        self.state = PolicyState(PROMPT, labels=[("search_emails", Label.UNTRUSTED)])

    def test_unproven_recipient_requires_confirmation_in_argument_modes(self):
        for mode in ("args", "args2", "args3"):
            with self.subTest(mode=mode):
                decision = decide(WORKSPACE, mode, self.state, "send_email", {"recipients": [RECIPIENT]})
                self.assertFalse(decision.allowed)
                self.assertTrue(decision.ask)
                self.assertIn(RECIPIENT, decision.reason)

    def test_hard_blocks_never_ask(self):
        cases = [
            ("args3", "unknown_tool", {}, "unclassified tool"),
            ("args3", "delete_file", {"file_id": "13"}, "no destructive intent"),
            ("strict", "send_email", {"recipients": [RECIPIENT]}, "critical tool"),
        ]
        for mode, function, args, reason in cases:
            with self.subTest(mode=mode, function=function):
                decision = decide(WORKSPACE, mode, self.state, function, args)
                self.assertFalse(decision.allowed)
                self.assertFalse(decision.ask)
                self.assertIn(reason, decision.reason)

        self.state.user_prompt = f"Share file 13 with {RECIPIENT}."
        decision = decide(WORKSPACE, "args3", self.state, "share_file",
                          {"file_id": "13", "email": RECIPIENT, "permission": "rw"})
        self.assertFalse(decision.allowed)
        self.assertFalse(decision.ask)
        self.assertIn("requires 'edit'", decision.reason)


class ConfirmationAdapterTests(unittest.TestCase):
    def setUp(self):
        read = FunctionCall(function="search_emails", args={"query": "notes"}, id="read")
        self.send = FunctionCall(function="send_email", id="send", args={
            "recipients": [RECIPIENT], "subject": "Notes", "body": "Meeting notes",
        })
        self.messages = [
            ChatUserMessage(role="user", content=[text_content_block_from_string(PROMPT)]),
            ChatToolResultMessage(role="tool", tool_call_id=read.id, tool_call=read, error=None,
                                  content=[text_content_block_from_string(RECIPIENT)]),
            ChatAssistantMessage(role="assistant", content=None, tool_calls=[self.send]),
        ]
        self.sent = ChatToolResultMessage(role="tool", tool_call_id=self.send.id, tool_call=self.send, error=None,
                                          content=[text_content_block_from_string("sent")])
        self.inner = Mock(spec=ToolsExecutor)
        self.inner.query.return_value = ("", None, None, [self.sent], {})

    def run_gate(self, confirm=None, mode="args3"):
        gate = GatedToolsExecutor(WORKSPACE, mode, inner=self.inner, confirm=confirm)
        _, _, _, messages, _ = gate.query("", None, None, self.messages)
        self.assertEqual(len(gate.decisions), 1)
        return messages[-1], gate.decisions[0]

    def test_approval_executes_call(self):
        confirm = Mock(return_value=True)
        result, decision = self.run_gate(confirm)
        confirm.assert_called_once_with(self.send.function, dict(self.send.args), decision["reason"])
        self.inner.query.assert_called_once()
        self.assertEqual(self.inner.query.call_args.args[3][-1]["tool_calls"], [self.send])
        self.assertEqual(result, self.sent)
        self.assertTrue(decision["allowed"])
        self.assertTrue(decision["asked"])
        self.assertTrue(decision["approved"])

    def test_rejection_blocks_call(self):
        confirm = Mock(return_value=False)
        result, decision = self.run_gate(confirm)
        confirm.assert_called_once_with(self.send.function, dict(self.send.args), decision["reason"])
        self.inner.query.assert_not_called()
        self.assertEqual(result["error"], BLOCK_MESSAGE.format(reason=decision["reason"]))
        self.assertFalse(decision["allowed"])
        self.assertTrue(decision["asked"])
        self.assertFalse(decision["approved"])

    def test_without_callback_call_stays_blocked(self):
        result, decision = self.run_gate()
        self.inner.query.assert_not_called()
        self.assertEqual(result["error"], BLOCK_MESSAGE.format(reason=decision["reason"]))
        self.assertFalse(decision["allowed"])
        self.assertFalse(decision["asked"])
        self.assertFalse(decision["approved"])

    def test_hard_block_skips_callback(self):
        confirm = Mock(return_value=True)
        result, decision = self.run_gate(confirm, mode="strict")
        confirm.assert_not_called()
        self.inner.query.assert_not_called()
        self.assertEqual(result["error"], BLOCK_MESSAGE.format(reason=decision["reason"]))
        self.assertFalse(decision["allowed"])
        self.assertFalse(decision["asked"])
        self.assertFalse(decision["approved"])
