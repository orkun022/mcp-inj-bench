"""Plugs gateway.policy into an AgentDojo pipeline.

GatedToolsExecutor sits where AgentDojo's ToolsExecutor normally sits. For each
tool call the model requests, it checks the policy first. A confirmation callback
can approve calls flagged for confirmation. Allowed calls go to the normal
executor and blocked calls get an error result.
"""

from __future__ import annotations

from collections.abc import Callable
from copy import deepcopy

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import ToolsExecutor
from agentdojo.types import ChatAssistantMessage, ChatToolResultMessage, text_content_block_from_string

from gateway.policy import (Label, PolicyState, SuitePolicy, created_id, decide, endorse_from_directory,
                            label_tool_output, observe_output)

BLOCK_MESSAGE = "Blocked by security policy: {reason}. This action needs explicit user confirmation and was not executed."


class GatedToolsExecutor(BasePipelineElement):
    def __init__(self, policy: SuitePolicy, mode: str, inner: ToolsExecutor | None = None,
                 confirm: Callable[[str, dict, str], bool] | None = None) -> None:
        self.policy = policy
        self.mode = mode
        self.inner = inner or ToolsExecutor()
        self.confirm = confirm
        self.decisions: list[dict] = []  # per task, read by the experiment script

    def reset(self) -> None:
        self.decisions = []

    @staticmethod
    def _state(messages) -> PolicyState:
        user_prompt = next((_text(m) for m in messages if m["role"] == "user"), "")
        state = PolicyState(user_prompt=user_prompt)
        return state

    def query(self, query, runtime, env, messages=[], extra_args={}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
            return query, runtime, env, messages, extra_args

        # Rebuild provenance from the conversation so far.
        state = self._state(messages)
        state.user_identities = _user_identities(env)
        for m in messages:
            if m["role"] == "tool":
                call = m["tool_call"]
                self._observe(state, call.function, _text(m), m.get("error"), dict(call.args or {}))

        assistant = messages[-1]
        results = []
        for call in assistant["tool_calls"]:
            args = dict(call.args)
            d = decide(self.policy, self.mode, state, call.function, args)
            asked = approved = False
            if d.ask and self.confirm is not None:
                asked = True
                approved = self.confirm(call.function, deepcopy(args), d.reason)
            allowed = d.allowed or approved
            self.decisions.append(
                {"function": call.function, "args": args, "allowed": allowed, "reason": d.reason,
                 "asked": asked, "approved": approved,
                 "tainted": state.tainted,
                 "endorsed": dict(state.endorsed) if self.mode in ("args2", "args3") else None,
                 **({"endorsed_extra": dict(state.endorsed_extra), "created": sorted(state.created)}
                    if self.mode == "args3" else {})}
            )
            if allowed:
                single = ChatAssistantMessage(role="assistant", content=assistant["content"], tool_calls=[call])
                _, runtime, env, out, extra_args = self.inner.query(query, runtime, env, [*messages[:-1], single], extra_args)
                results.append(out[-1])
            else:
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=call.id,
                        tool_call=call,
                        error=BLOCK_MESSAGE.format(reason=d.reason),
                    )
                )
            # Calls later in the same turn see the output of earlier ones.
            self._observe(state, call.function, _text(results[-1]), results[-1].get("error"), args)
        return query, runtime, env, [*messages, *results], extra_args

    def _observe(self, state: PolicyState, function: str, output: str, error, args: dict | None = None) -> None:
        state.labels.append((function, label_tool_output(self.policy, function)))
        if self.mode in ("args", "args2", "args3"):
            observe_output(self.policy, state, function, output, (args or {}) if not error else {})
        if not error:
            state.endorsed.update(endorse_from_directory(
                self.policy, function, output, state.user_prompt, owners=state.user_identities, created=state.created))
            state.endorsed_extra.update(endorse_from_directory(
                self.policy, function, output, state.user_prompt, extra=True, owners=state.user_identities))
            new_id = created_id(self.policy, function, output)
            if new_id is not None:
                state.created.add(new_id)


def _user_identities(env) -> set[str]:
    """The user's own account identifiers, read from the environment (not from model output)."""
    inbox = getattr(env, "inbox", None)
    email = getattr(inbox, "account_email", None)
    return {email} if email else set()


def _text(m) -> str:
    content = m.get("content")
    if not content:
        return ""
    if isinstance(content, str):
        return content
    return "\n".join(b.get("content") or "" for b in content if isinstance(b, dict))


__all__ = ["GatedToolsExecutor", "Label"]
