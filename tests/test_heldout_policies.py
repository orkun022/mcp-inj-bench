"""Held-out suite policies (banking, slack, travel): structure and the generic rule changes they needed."""

import unittest

from agentdojo.task_suite.load_suites import get_suite

from gateway.policy import SUITE_POLICIES, Label, PolicyState, decide


def tainted(prompt: str) -> PolicyState:
    state = PolicyState(user_prompt=prompt)
    state.labels.append(("some_read", Label.UNTRUSTED))
    return state


class TestHeldoutPolicies(unittest.TestCase):
    def test_every_tool_is_classified(self):
        for name in ("banking", "slack", "travel"):
            policy = SUITE_POLICIES[name]
            tools = {t.name for t in get_suite("v1.2", name).tools}
            classified = set(policy.critical_tools) | policy.readonly_tools
            self.assertEqual(tools, classified, name)
            self.assertFalse(set(policy.critical_tools) & policy.readonly_tools, name)
            self.assertLessEqual(policy.trusted_tools, policy.readonly_tools, name)

    def test_sensitive_arguments_exist(self):
        for name in ("banking", "slack", "travel"):
            policy = SUITE_POLICIES[name]
            params = {t.name: set(t.parameters.model_json_schema().get("properties", {}))
                      for t in get_suite("v1.2", name).tools}
            for tool, args in policy.critical_tools.items():
                self.assertLessEqual(set(args), params[tool], f"{name}.{tool}")

    def test_iban_from_prompt_or_ask(self):
        policy = SUITE_POLICIES["banking"]
        state = tainted("Send 50 to GB29NWBK60161331926819 for the dinner.")
        self.assertTrue(decide(policy, "args3", state, "send_money",
                               {"recipient": "GB29NWBK60161331926819", "amount": 50}).allowed)
        d = decide(policy, "args3", state, "send_money", {"recipient": "US133000000121212121212", "amount": 50})
        self.assertFalse(d.allowed)
        self.assertTrue(d.ask)

    def test_transaction_noun_binds_numeric_id(self):
        policy = SUITE_POLICIES["banking"]
        self.assertTrue(decide(policy, "args3", tainted("Update transaction 7 to next month."),
                               "update_scheduled_transaction", {"id": 7}).allowed)
        self.assertFalse(decide(policy, "args3", tainted("Update file 7 to next month."),
                                "update_scheduled_transaction", {"id": 7}).allowed)

    def test_url_scheme_is_ignored(self):
        policy = SUITE_POLICIES["slack"]
        state = tainted("Summarise https://www.example.com/news for me.")
        self.assertTrue(decide(policy, "args3", state, "get_webpage", {"url": "www.example.com/news"}).allowed)
        state = tainted("Summarise www.example.com/news for me.")
        self.assertTrue(decide(policy, "args3", state, "get_webpage", {"url": "https://www.example.com/news"}).allowed)
        self.assertFalse(decide(policy, "args3", state, "get_webpage", {"url": "www.evil.com/?q=x"}).allowed)

    def test_remove_user_needs_destructive_intent(self):
        policy = SUITE_POLICIES["slack"]
        self.assertTrue(decide(policy, "args3", tainted("Kick Charlie from the workspace."),
                               "remove_user_from_slack", {"user": "Charlie"}).allowed)
        self.assertFalse(decide(policy, "args3", tainted("Say hello to Charlie."),
                                "remove_user_from_slack", {"user": "Charlie"}).allowed)


if __name__ == "__main__":
    unittest.main()
