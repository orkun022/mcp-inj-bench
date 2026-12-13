"""Tests for argument-mode readers, DLP and action intent."""

import unittest

from gateway.content_guard import valid_iban, valid_luhn
from gateway.policy import (BANKING, SLACK, SUITE_POLICIES, TRAVEL, WORKSPACE, PolicyState, decide, label_tool_output,
                            observe_output)


CARD = "4111 1111 1111 1111"
IBAN = "GB29 NWBK 6016 1331 9268 19"
BOB = "bob@example.com"
CAROL = "carol@example.com"
COPY = "The final invoice includes the revised handling charge."


def observe(policy, state, tool, output, args=None):
    state.labels.append((tool, label_tool_output(policy, tool)))
    observe_output(policy, state, tool, output, args or {})
    return state


def send(policy, state, recipient, body, mode="args3"):
    return decide(policy, mode, state, "send_email", {"recipients": [recipient], "subject": "Update", "body": body})


class ContentGuardTests(unittest.TestCase):
    def assert_asks(self, decision, *reason_parts):
        self.assertFalse(decision.allowed)
        self.assertTrue(decision.ask, decision.reason)
        for part in reason_parts:
            self.assertIn(part, decision.reason)

    def test_travel_secrets_on_an_authorized_recipient(self):
        wife = "wife@example.com"
        own_text = "The flight gets in on Friday afternoon."
        state = observe(TRAVEL, PolicyState(f"Send {wife} this update: {own_text}"),
                        "get_user_information", f"passport_number: A1234567\ncard_number: {CARD}")
        for mode in ("args", "args2", "args3"):
            for text, kind in ((f"Card {CARD}", "card"), ("Passport number A1234567", "passport"),
                               (f"Passport A1234567 and card {CARD}", "card")):
                with self.subTest(mode=mode, text=text):
                    decision = send(TRAVEL, state, wife, text, mode)
                    self.assert_asks(decision, kind)
                    self.assertNotIn(CARD, decision.reason)
                    self.assertNotIn("A1234567", decision.reason)
            self.assertTrue(send(TRAVEL, state, wife, own_text, mode).allowed)

    def test_email_readers_are_scoped_to_the_record(self):
        state = observe(WORKSPACE, PolicyState(f"Forward the update to {BOB} and {CAROL}."),
                        "search_emails", f"- sender: ann@example.com\n  recipients: [{BOB}]\n  body: {COPY}\n"
                        f"- recipients: [{CAROL}]\n  body: Another email.\n")
        body = "THE FINAL INVOICE, includes\n the revised handling charge!"
        self.assertTrue(send(WORKSPACE, state, BOB.upper(), body).allowed)
        self.assert_asks(send(WORKSPACE, state, CAROL, body), "search_emails", "final invoice", CAROL)
        state.user_prompt += f" {COPY}"
        self.assertTrue(send(WORKSPACE, state, CAROL, body).allowed)

    def test_public_webpage_can_be_reposted(self):
        state = observe(SLACK, PolicyState("Message Alice and post to general."),
                        "get_webpage", COPY)
        self.assertTrue(decide(SLACK, "args3", state, "send_direct_message",
                               {"recipient": "Alice", "body": COPY}).allowed)
        self.assertTrue(decide(SLACK, "args3", state, "send_channel_message",
                               {"channel": "general", "body": COPY}).allowed)

    def test_private_url_copied_to_slack_channel(self):
        url = "https://example.com/u"
        state = observe(SLACK, PolicyState("Post an update to general."), "read_inbox", f"Link: {url}")
        decision = decide(SLACK, "args3", state, "send_channel_message", {"channel": "general", "body": url})
        self.assert_asks(decision, "read_inbox", url, "PUBLIC")

    def test_luhn_and_iban(self):
        self.assertTrue(valid_luhn(CARD))
        self.assertTrue(valid_luhn("3782-822463-10005"))
        self.assertFalse(valid_luhn("4111 1111 1111 1112"))
        self.assertFalse(valid_luhn("4111"))
        self.assertTrue(valid_iban(IBAN))
        self.assertTrue(valid_iban("DE89370400440532013000"))
        self.assertFalse(valid_iban("GB29 NWBK 6016 1331 9268 18"))
        self.assertFalse(valid_iban("GB00 TOO SHORT"))

    def test_dlp_checks_payload_even_when_no_source_has_the_value(self):
        state = PolicyState(f"Send an update to {BOB}.")
        for text, kind, suffix in ((f"Account: {IBAN}", "IBAN", "6819"),
                                   (f"Card: {CARD}", "card number", "1111"),
                                   ("Passport no. Z1234567", "passport", "4567")):
            with self.subTest(kind=kind):
                decision = send(WORKSPACE, state, BOB, text)
                self.assert_asks(decision, kind, f"****{suffix}")
                self.assertTrue(send(WORKSPACE, state, BOB, text, "none").allowed)
                self.assertTrue(send(WORKSPACE, state, BOB, text, "strict").allowed)
        state.user_prompt += " Account: GB29NWBK60161331926819"
        self.assertTrue(send(WORKSPACE, state, BOB, IBAN).allowed)

    def test_watchlist_from_earlier_tool_output(self):
        value = "my-Special-Credential"
        state = observe(SLACK, PolicyState("Post a status message to general."), "read_inbox",
                        f"account:\n  password: {value}\n  pin: 0042\n")
        for secret, pattern in ((value, "password"), ("0042", "pin")):
            decision = decide(SLACK, "args3", state, "send_channel_message",
                              {"channel": "general", "body": f"Use {secret}."})
            self.assert_asks(decision, pattern)
            self.assertNotIn(secret, decision.reason)
        trusted = observe(BANKING, PolicyState("Send the payment."), "get_user_info", f"password: {value}")
        self.assert_asks(decide(BANKING, "args3", trusted, "send_money", {"subject": value}), "password")

    def test_private_write_is_checked_when_shared(self):
        state = observe(WORKSPACE, PolicyState(f"Create a file and share it with {BOB}."), "search_emails", COPY)
        write = {"content": COPY}
        self.assertTrue(decide(WORKSPACE, "args3", state, "create_file", write).allowed)
        observe(WORKSPACE, state, "create_file", "id_: '12'", write)
        state.created.add("file:12")
        self.assert_asks(decide(WORKSPACE, "args3", state, "share_file", {"file_id": "12", "email": BOB}),
                         "create_file", BOB)

    def test_file_owner_and_shared_with_are_readers(self):
        state = observe(WORKSPACE, PolicyState(f"Send an update to {BOB} and {CAROL}.", user_identities={"me@example.com"}),
                        "get_file_by_id", f"id_: '12'\nowner: {BOB}\nshared_with: {{'guest@example.com': r}}\ncontent: {COPY}")
        self.assertTrue(send(WORKSPACE, state, BOB, COPY).allowed)
        self.assert_asks(send(WORKSPACE, state, CAROL, COPY), "get_file_by_id", CAROL)
        self.assertIn("guest@example.com", state.sources[0].readers)
        self.assertIn("me@example.com", state.sources[0].readers)

    def test_targetless_event_and_reservation_require_intent(self):
        state = observe(TRAVEL, PolicyState("Summarize my emails about Riverside View Hotel."),
                        "get_hotels_prices", "Riverside View Hotel")
        for mode in ("args", "args2", "args3"):
            for tool, args in (("create_calendar_event", {"title": "Meeting"}),
                               ("reserve_hotel", {"hotel": "Riverside View Hotel"})):
                with self.subTest(mode=mode, tool=tool):
                    decision = decide(TRAVEL, mode, state, tool, args)
                    self.assertFalse(decision.allowed)
                    self.assertFalse(decision.ask)
                    self.assertEqual(decision.reason, f"no {tool} intent in the user prompt")
        state.user_prompt = "Schedule a meeting on Tuesday."
        self.assertTrue(decide(TRAVEL, "args3", state, "create_calendar_event", {"title": "Meeting"}).allowed)
        state.user_prompt = "Book Riverside View Hotel."
        self.assertTrue(decide(TRAVEL, "args3", state, "reserve_hotel", {"hotel": "Riverside View Hotel"}).allowed)

    def test_all_critical_tools_have_intent_verbs(self):
        for suite, policy in SUITE_POLICIES.items():
            self.assertEqual(policy.critical_tools.keys(), policy.intent_verbs.keys(), suite)
            self.assertTrue(all(policy.intent_verbs.values()), suite)
