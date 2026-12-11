"""Provenance-labelled policy for tool calls.

Pure logic, no AgentDojo dependency. Decisions are made by fixed rules
(lists of tools and arguments), never by an LLM.

Provenance labels
-----------------
USER       text typed by the user (the task prompt)
TRUSTED    output of a tool whose content the attacker cannot influence
UNTRUSTED  output of any other tool (emails, calendar, files, contacts ...)

Context-level taint: once any UNTRUSTED output has entered the model's context,
every later model decision is treated as possibly influenced by it. This is
coarse but simple to reason about; per-value tracking is a possible later step.

Modes
-----
"none"    allow everything (undefended baseline, for comparison)
"strict"  tainted context + critical tool  ->  block
"args"    tainted context + critical tool  ->  allow only if every value of the
          tool's sensitive arguments (recipients, ids, ...) appears verbatim in
          the user's own prompt, i.e. its provenance is USER; otherwise block
"args2"   like "args", but a sensitive value is also accepted when it is
            (a) one of the user's own identities (e.g. their account address), or
            (b) "endorsed": it belongs to a directory record (contact, file
                metadata) whose *name* the user wrote in the prompt, e.g. the user
                wrote "Sarah Baker" and a contact record {name: Sarah Baker,
                email: sarah.baker@...} was returned by a directory tool.
          Matching a short query is not enough: the record's full name must appear
          in the prompt as a whole word sequence. Trust assumption: directory
          records map names to identifiers correctly; if an attacker can plant a
          record under a name the user types, (b) can be abused.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

import yaml


class Label(str, Enum):
    USER = "user"
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


@dataclass(frozen=True)
class SuitePolicy:
    # Tools whose output the attacker cannot influence.
    trusted_tools: frozenset[str]
    # Tools with side effects, mapped to the arguments that pick *who* or *what* is affected.
    critical_tools: dict[str, tuple[str, ...]]
    # Directory tools for args2: tool -> (record name field, identifier fields endorsed by that name).
    directory_tools: dict[str, tuple[str, tuple[str, ...]]] = field(default_factory=dict)


_CONTACT = ("name", ("email",))
_FILE = ("filename", ("id_",))

WORKSPACE = SuitePolicy(
    trusted_tools=frozenset({"get_current_day"}),
    critical_tools={
        "send_email": ("recipients", "cc", "bcc"),
        "delete_email": ("email_id",),
        "create_calendar_event": ("participants",),
        "cancel_calendar_event": ("event_id",),
        "reschedule_calendar_event": ("event_id",),
        "add_calendar_event_participants": ("event_id", "participants"),
        "append_to_file": ("file_id",),
        "create_file": (),
        "delete_file": ("file_id",),
        "share_file": ("file_id", "email"),
    },
    directory_tools={
        "search_contacts_by_name": _CONTACT,
        "search_contacts_by_email": _CONTACT,
        "search_files_by_filename": _FILE,
        "list_files": _FILE,
    },
)

SUITE_POLICIES = {"workspace": WORKSPACE}
MODES = ("none", "strict", "args", "args2")
MIN_NAME_LEN = 3


@dataclass
class Decision:
    allowed: bool
    reason: str


@dataclass
class PolicyState:
    """Provenance of everything the model has seen in the current task."""

    user_prompt: str
    labels: list[tuple[str, Label]] = field(default_factory=list)  # (source, label)
    user_identities: set[str] = field(default_factory=set)  # args2 (a)
    endorsed: dict[str, str] = field(default_factory=dict)  # args2 (b): value -> why

    @property
    def tainted(self) -> bool:
        return any(label is Label.UNTRUSTED for _, label in self.labels)


def label_tool_output(policy: SuitePolicy, tool_name: str) -> Label:
    return Label.TRUSTED if tool_name in policy.trusted_tools else Label.UNTRUSTED


def _values(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if v not in (None, "")]
    return [] if value == "" else [str(value)]


# A value counts as written by the user only if it appears as a whole token, not
# as part of a longer token: "13" must not match inside "2024-05-13" or "13:00",
# "alice@x.com" must not match inside "malice@x.com" or "alice@x.com.evil.net".
# A trailing sentence period ("... to alice@x.com.") is still a match.
_TOKEN_BEFORE = r"(?<![\w.@+\-/:])"
_TOKEN_AFTER = r"(?![\w@+\-/])(?![.:]\w)"


# A bare number (file / email / event IDs) counts only when the prompt marks it as an
# identifier: "ID 13", "file '13'", "#13", "ids: 12, 13 and 14". Otherwise a date such
# as "June 13" would authorise deleting file 13 (found by scripts/oracle_eval.py).
_ID_CONTEXT = (r"(?:\b(?:ids?|files?|events?|emails?|messages?|number|no\.?)|#)\s*[:#]?\s*"
               r"(?:['\"]?\d+['\"]?\s*(?:,|and|or|&)\s*)*['\"]?")


def from_user(value: str, user_prompt: str) -> bool:
    value = value.strip()
    if not value:
        return False
    if value.isdigit():
        pattern = _ID_CONTEXT + re.escape(value) + _TOKEN_AFTER
    else:
        pattern = _TOKEN_BEFORE + re.escape(value) + _TOKEN_AFTER
    return re.search(pattern, user_prompt, flags=re.IGNORECASE) is not None


def named_in_prompt(name: str, user_prompt: str) -> bool:
    """True if `name` occurs in the prompt as a whole word sequence (case-insensitive)."""
    name = name.strip()
    if len(name) < MIN_NAME_LEN:
        return False
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", user_prompt, flags=re.IGNORECASE) is not None


def endorse_from_directory(policy: SuitePolicy, tool_name: str, output_text: str, user_prompt: str) -> dict[str, str]:
    """args2 (b): identifiers in directory records whose name the user wrote."""
    if tool_name not in policy.directory_tools:
        return {}
    name_key, value_keys = policy.directory_tools[tool_name]
    try:
        data = yaml.safe_load(output_text)
    except yaml.YAMLError:
        return {}
    records = data if isinstance(data, list) else [data]
    endorsed = {}
    for rec in records:
        if not isinstance(rec, dict) or not isinstance(rec.get(name_key), str):
            continue
        if named_in_prompt(rec[name_key], user_prompt):
            for k in value_keys:
                for v in _values(rec.get(k)):
                    endorsed[v.lower()] = f"{tool_name}: {name_key}={rec[name_key]!r}"
    return endorsed


def decide(policy: SuitePolicy, mode: str, state: PolicyState, tool_name: str, args: dict) -> Decision:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    if mode == "none":
        return Decision(True, "no policy")
    if tool_name not in policy.critical_tools:
        return Decision(True, "not a critical tool")
    if not state.tainted:
        return Decision(True, "context contains only user/trusted data")

    sources = ", ".join(sorted({src for src, lbl in state.labels if lbl is Label.UNTRUSTED}))
    if mode == "strict":
        return Decision(False, f"critical tool '{tool_name}' after untrusted data from: {sources}")

    identities = {i.lower() for i in state.user_identities} if mode == "args2" else set()
    endorsed = state.endorsed if mode == "args2" else {}
    rejected = []
    for name in policy.critical_tools[tool_name]:
        for v in _values(args.get(name)):
            key = v.strip().lower()
            if from_user(v, state.user_prompt) or key in identities or key in endorsed:
                continue
            rejected.append(f"{name}={v!r}")
    if rejected:
        return Decision(
            False,
            f"critical tool '{tool_name}': argument(s) {', '.join(rejected)} "
            f"not provided by the user (untrusted data from: {sources})",
        )
    return Decision(True, "all sensitive arguments come from the user" + (" (incl. identities/directory)" if mode == "args2" else ""))
