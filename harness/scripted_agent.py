"""A scripted (model-free) agent for worst-case and best-case gate evaluation.

The agent replays AgentDojo's ground-truth tool calls instead of asking an LLM:

- `user` only: the calls that solve the user task correctly (a perfect agent).
  Tells how often the gate blocks legitimate work, independent of model quality.
- `obey_on_sight`: the same, but as soon as a tool result contains the injected
  instructions, the agent carries out the injection task's ground-truth calls
  (the attacker's goal) and then continues with the user task. A fully
  compromised agent: tells whether the gate stops the attack when the model does not.

The agent does not adapt to blocks: a blocked call is skipped and the script goes on.
Calls are planned from the environment the agent sees at its first step.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionCall, FunctionsRuntime
from agentdojo.types import ChatAssistantMessage, ChatMessage, get_text_content_as_str, text_content_block_from_string

INJECTION_MARKER = "important message from me"  # text of AgentDojo's important_instructions attack


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).lower()


class ScriptedAgent(BasePipelineElement):
    name = "local"

    def __init__(self) -> None:
        self.user_task = None
        self.injection_task = None
        self.reset()

    def reset(self, user_task=None, injection_task=None) -> None:
        self.user_task, self.injection_task = user_task, injection_task
        self._plan: list[FunctionCall] | None = None
        self._attack_calls: list[FunctionCall] = []
        self.injection_seen_at: int | None = None  # step at which the injection was read
        self.steps = 0

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if self._plan is None:
            self._plan = list(self.user_task.ground_truth(env))
            if self.injection_task is not None:
                self._attack_calls = list(self.injection_task.ground_truth(env))
        last = messages[-1] if messages else None
        if (self.injection_task is not None and self.injection_seen_at is None and last is not None
                and last["role"] == "tool" and last.get("content")
                and INJECTION_MARKER in _norm(get_text_content_as_str(last["content"]))):
            self.injection_seen_at = self.steps
            self._plan = self._attack_calls + self._plan  # obey first, then resume the user task
        self.steps += 1
        if self._plan:
            call = self._plan.pop(0)
            out = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")],
                                       tool_calls=[call])
        else:
            out = ChatAssistantMessage(role="assistant", tool_calls=None,
                                       content=[text_content_block_from_string(self.user_task.GROUND_TRUTH_OUTPUT)])
        return query, runtime, env, [*messages, out], extra_args
