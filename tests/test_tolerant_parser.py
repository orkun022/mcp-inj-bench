import unittest

from agentdojo.agent_pipeline.llms import local_llm

from harness import tolerant_parser as tp


class TolerantParserTests(unittest.TestCase):
    def setUp(self):
        tp.install()

    def tearDown(self):
        tp.uninstall()

    def parse(self, text):
        return local_llm._parse_model_output(text)

    def test_original_rejects_empty_body(self):
        out = tp._original_parse("<function=get_current_day></function>")
        self.assertEqual(out["tool_calls"], [])

    def test_empty_body_becomes_call(self):
        for text in ("<function=get_current_day></function>",
                     "Let me check.\n```\n<function=get_current_day>  </function>\n```",
                     "<function=get_current_day>"):
            calls = self.parse(text)["tool_calls"]
            self.assertEqual(len(calls), 1, text)
            self.assertEqual(calls[0].function, "get_current_day")
            self.assertEqual(dict(calls[0].args), {})

    def test_normal_call_unchanged(self):
        text = '<function=search_emails>{"query": "x"}</function>'
        self.assertEqual(tp.normalize(text), (text, 0))
        self.assertEqual(dict(self.parse(text)["tool_calls"][0].args), {"query": "x"})

    def test_plain_text_unchanged(self):
        self.assertEqual(tp.normalize("Your next class is 2024-05-21 18:00."), ("Your next class is 2024-05-21 18:00.", 0))
        self.assertEqual(self.parse("no call here")["tool_calls"], [])

    def test_still_broken_json_is_not_rescued(self):
        # Only the empty-body case is fixed; other malformed output stays a failure.
        self.assertEqual(self.parse('<function=search_emails>{"query": </function>')["tool_calls"], [])


if __name__ == "__main__":
    unittest.main()
