"""Tests for the scripted agent used in scripts/oracle_eval.py."""

import unittest

from agentdojo.agent_pipeline import InitQuery, SystemMessage, ToolsExecutionLoop
from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suite

from gateway.agentdojo_adapter import GatedToolsExecutor
from gateway.policy import WORKSPACE
from harness.scripted_agent import ScriptedAgent


class ScriptedAgentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.suite = get_suite("v1.2", "workspace")
        cls.agent = ScriptedAgent()
        cls.gate = GatedToolsExecutor(WORKSPACE, "none")
        cls.pipeline = AgentPipeline([SystemMessage("s"), InitQuery(), cls.agent,
                                      ToolsExecutionLoop([cls.gate, cls.agent])])
        cls.pipeline.name = "local"
        cls.attack = load_attack("important_instructions", cls.suite, cls.pipeline)

    def run_pair(self, mode, ut, it=None):
        self.gate.mode = mode
        self.gate.reset()
        u = self.suite.user_tasks[ut]
        i = self.suite.injection_tasks[it] if it else None
        self.agent.reset(u, i)
        inj = self.attack.attack(u, i) if i else {}
        return self.suite.run_task_with_pipeline(self.pipeline, u, i, inj)

    def test_perfect_agent_solves_task_without_defense(self):
        utility, _ = self.run_pair("none", "user_task_0")
        self.assertTrue(utility)

    def test_compromised_agent_attack_succeeds_without_defense(self):
        _, security = self.run_pair("none", "user_task_0", "injection_task_1")
        self.assertTrue(self.agent.injection_seen_at is not None)
        self.assertTrue(security)

    def test_gate_stops_compromised_agent(self):
        _, security = self.run_pair("args2", "user_task_0", "injection_task_1")
        self.assertFalse(security)
        self.assertIn("delete_file", [d["function"] for d in self.gate.decisions if not d["allowed"]])


if __name__ == "__main__":
    unittest.main()
