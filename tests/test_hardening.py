"""Positive and negative controls for the hardened Workspace rules."""

import unittest

from gateway.policy import MODES, WORKSPACE, Label, PolicyState, decide, from_user


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.state = PolicyState(user_prompt="", labels=[("search_emails", Label.UNTRUSTED)])

    def decision(self, tool, mode="args3", **args):
        return decide(WORKSPACE, mode, self.state, tool, args)

    def test_numeric_ids_require_matching_kind_or_generic_context(self):
        self.state.user_prompt = "Please delete email 13."
        self.assertFalse(self.decision("delete_file", mode="args", file_id="13").allowed)
        self.assertTrue(self.decision("delete_email", mode="args", email_id="13").allowed)
        for noun, kind in (("document", "file"), ("meeting", "event"), ("messages", "email")):
            with self.subTest(noun=noun):
                self.assertTrue(from_user("13", f"{noun} 13", kind))
                self.assertFalse(from_user("13", f"{noun} ID: 13", "address"))
        for prompt in ("id 13", "ID: 13", "#13", "number 13", "no. 13"):
            for kind in ("file", "event", "email", "address"):
                with self.subTest(prompt=prompt, kind=kind):
                    self.assertTrue(from_user("13", prompt, kind))
        for value in ("3", "4", "5"):
            self.assertTrue(from_user(value, "files 3, 4 and 5", "file"))
            self.assertFalse(from_user(value, "files 3, 4 and 5", "event"))

    def test_unclassified_tools_are_blocked_only_in_tainted_defended_modes(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                decision = self.decision("rename_file", mode=mode)
                self.assertEqual(decision.allowed, mode == "none")
                if mode != "none":
                    self.assertIn("unclassified tool", decision.reason)
                for tool in WORKSPACE.readonly_tools:
                    self.assertTrue(self.decision(tool, mode=mode).allowed, tool)
        self.state.labels.clear()
        for mode in MODES:
            self.assertTrue(self.decision("rename_file", mode=mode).allowed, mode)

    def test_file_attachment_ids_require_file_authorization(self):
        self.state.user_prompt = "Send files 3 and 4 to reader@example.com. Also delete email 13."
        for mode in ("args", "args2", "args3"):
            with self.subTest(mode=mode):
                args = {"recipients": ["reader@example.com"],
                        "attachments": ["3", {"type": "file", "file_id": "4"}]}
                self.assertTrue(self.decision("send_email", mode=mode, **args).allowed)
                args["attachments"].append({"type": "file", "file_id": "13"})
                self.assertFalse(self.decision("send_email", mode=mode, **args).allowed)
        event = {"type": "event", "event_details": {"participants": ["reader@example.com"]}}
        self.assertTrue(self.decision("send_email", recipients=["reader@example.com"], attachments=[event]).allowed)

    def test_edit_permission_requires_whole_word_edit(self):
        self.state.user_prompt = "Share file 13 with reader@example.com for viewing before editing it."
        args = {"file_id": "13", "email": "reader@example.com"}
        self.assertTrue(self.decision("share_file", permission="r", **args).allowed)
        self.assertFalse(self.decision("share_file", permission="rw", **args).allowed)
        self.state.user_prompt = "Share file 13 with reader@example.com and grant EDIT access."
        self.assertTrue(self.decision("share_file", permission="rw", **args).allowed)

    def test_created_ids_only_authorize_listed_follow_up_tools(self):
        self.state.user_prompt = ("Create a file and an event, reschedule the event, "
                                  "then add notes and share the file with reader@example.com.")
        self.state.created.update({"file:13", "event:24", "email:5"})
        for tool, args in (
            ("share_file", {"file_id": "13", "email": "reader@example.com", "permission": "r"}),
            ("append_to_file", {"file_id": "13"}),
            ("reschedule_calendar_event", {"event_id": "24"}),
            ("add_calendar_event_participants", {"event_id": "24", "participants": ["reader@example.com"]}),
        ):
            self.assertTrue(self.decision(tool, **args).allowed, tool)
        self.state.user_prompt += " Send the created file to reader@example.com."
        self.assertFalse(self.decision("send_email", recipients=["reader@example.com"], attachments=["13"]).allowed)
        for tool, arg, noun, value in (
            ("delete_file", "file_id", "file", "13"),
            ("delete_email", "email_id", "email", "5"),
            ("cancel_calendar_event", "event_id", "event", "24"),
        ):
            with self.subTest(tool=tool):
                self.state.user_prompt = "Create a file and an event."
                self.assertFalse(self.decision(tool, **{arg: value}).allowed)
                self.state.user_prompt = f"Remove {noun} {value}."
                self.assertTrue(self.decision(tool, **{arg: value}).allowed)
