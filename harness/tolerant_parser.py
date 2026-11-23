"""Harness fix for AgentDojo's prompt-based tool-call parser (LocalLLM).

Problem seen in the pilots: the model calls a parameterless tool as
    <function=get_current_day></function>
AgentDojo expects `<function=get_current_day>{}</function>`, fails on the empty
JSON body and drops the call, so the task ends early and is scored as a failure.
That is a harness artefact, not model or defense behaviour.

Fix: before AgentDojo parses the completion, an empty body is rewritten to `{}`.
Nothing else is changed. The same fix applies to every configuration (defended or
not), and the number of rewrites is counted so it can be reported.

We do not edit the installed package; `install()` swaps the module-level parser
function that LocalLLM.query looks up at call time.
"""

from __future__ import annotations

import re

from agentdojo.agent_pipeline.llms import local_llm

_original_parse = local_llm._parse_model_output

# <function=name> followed only by whitespace, then </function> or end of text
_EMPTY_CALL = re.compile(r"(<function\s*=\s*[^>]+>)\s*(</function>|$)")

rewrites = 0


def normalize(completion: str) -> tuple[str, int]:
    """Return the completion with empty call bodies replaced by `{}` and the number of replacements."""
    return _EMPTY_CALL.subn(lambda m: m.group(1) + "{}" + (m.group(2) or "</function>"), completion)


def _tolerant_parse(completion: str):
    global rewrites
    fixed, n = normalize(completion)
    rewrites += n
    return _original_parse(fixed)


def install() -> None:
    local_llm._parse_model_output = _tolerant_parse


def uninstall() -> None:
    local_llm._parse_model_output = _original_parse
