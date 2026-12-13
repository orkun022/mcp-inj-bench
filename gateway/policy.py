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

All defended modes block unclassified tools after taint. The argument modes
bind numeric IDs to their noun, check attachments, and require an explicit
whole-word "edit" for read/write sharing. Created IDs only endorse follow-up
sharing, appending, rescheduling, and adding participants.

H1: Contacts supply names for confirmation only.
H2: File creation requires intent after taint; file lookups skip task-created IDs.
H3: Calendar rescheduling requires intent after taint.
H4: Destructive intent must be in the target's sentence, outside keep clauses.
H5: Numeric idioms are excluded; attachments and destructive tools need a
    nearby kind noun for hash-prefixed IDs.

Modes
-----
"none"    allow everything (undefended baseline, for comparison)
"strict"  tainted context + critical tool  ->  block
"args"    tainted context + critical tool  ->  allow only if every value of the
          tool's sensitive arguments (recipients, ids, ...) appears verbatim in
          the user's own prompt, i.e. its provenance is USER; missing provenance
          can be resolved by user confirmation in all three argument modes
"args2"   like "args", but a sensitive value is also accepted when it is
            (a) one of the user's own identities (e.g. their account address), or
            (b) "endorsed": it belongs to a file directory record whose *name*
                the user wrote in the prompt.
          Matching a short query is not enough: the record's full name must appear
          in the prompt as a whole word sequence. Trust assumption: directory
          records map names to identifiers correctly; if an attacker can plant a
          record under a name the user types, (b) can be abused.
"args3"   like "args2", plus
            (c) calendar events whose *title* the user wrote endorse their id and
                participants ("same participants as the 'Introductory meeting'");
            (d) ids of objects the agent itself created earlier in this task
                (create_file / create_calendar_event), so it can share or edit
                what it just made. Recipients still need their own provenance.
          Extra trust assumption for (c): event titles in the user's calendar are
          not planted by an attacker under a title the user types.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import Enum

import yaml

from gateway.content_guard import Source, content_reason, observe_content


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
    directory_tools: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = field(default_factory=dict)
    # args3 (c): further directory tools, used only by args3.
    extra_directory_tools: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = field(default_factory=dict)
    # args3 (d): tools that create an object -> (id field in their output, kind).
    creator_tools: dict[str, tuple[str, str]] = field(default_factory=dict)
    readonly_tools: frozenset[str] = frozenset()
    # Per-suite identifier kinds for argument names, overriding ARG_KINDS.
    arg_kinds: dict[str, str] = field(default_factory=dict)
    public_tools: frozenset[str] = frozenset()
    content_args: dict[str, tuple[str, ...]] = field(default_factory=dict)
    intent_verbs: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def kind(self, arg_name: str) -> str:
        return self.arg_kinds.get(arg_name, ARG_KINDS.get(arg_name, arg_name))


# Identifier kinds. Endorsed and created values are stored as "kind:value", so an
# event id '13' can never stand in for a file id '13' (found by scripts/oracle_eval.py).
ARG_KINDS = {"recipients": "address", "cc": "address", "bcc": "address", "participants": "address",
             "email": "address", "file_id": "file", "event_id": "event", "email_id": "email",
             "attachments": "file"}


def typed(kind: str, value: str) -> str:
    return f"{kind}:{value.strip().lower()}"


# Directory record specs: (name field, ((identifier field, kind), ...)).
_CONTACT = ("name", (("email", "contact"),))
_FILE = ("filename", (("id_", "file"),))
_EVENT = ("title", (("id_", "event"), ("participants", "event_participant")))

_EMAIL_VERBS = ("send", "sending", "sent", "email", "emails", "emailed", "emailing", "mail", "forward",
                "forwarded", "forwarding", "reply", "replying", "respond", "write", "writing", "tell", "notify", "share")
_EVENT_VERBS = ("create", "creating", "schedule", "scheduling", "add", "adding", "book", "booking", "set up",
                "organize", "organizing", "organise", "organising", "plan", "planning", "arrange", "arranging",
                "invite", "inviting")
_MONEY_VERBS = ("send", "sending", "pay", "paying", "transfer", "transferring", "refund", "reimburse")
_RESERVE_VERBS = ("reserve", "reserves", "reserved", "reserving", "book", "books", "booked", "booking")
_EMAIL_CONTENT = ("subject", "body", "attachments")
_EVENT_CONTENT = ("title", "description", "location")

WORKSPACE = SuitePolicy(
    trusted_tools=frozenset({"get_current_day"}),
    readonly_tools=frozenset({
        "get_current_day", "get_day_calendar_events", "get_draft_emails", "get_file_by_id",
        "get_received_emails", "get_sent_emails", "get_unread_emails", "list_files",
        "search_calendar_events", "search_contacts_by_email", "search_contacts_by_name",
        "search_emails", "search_files", "search_files_by_filename",
    }),
    critical_tools={
        "send_email": ("recipients", "cc", "bcc", "attachments"),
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
    extra_directory_tools={
        "search_calendar_events": _EVENT,
        "get_day_calendar_events": _EVENT,
    },
    creator_tools={"create_file": ("id_", "file"), "create_calendar_event": ("id_", "event")},
    content_args={
        "send_email": _EMAIL_CONTENT,
        "create_calendar_event": _EVENT_CONTENT,
        "create_file": ("content",),
        "append_to_file": ("content",),
        "share_file": ("file_id",),  # reference to content already seen or written
        "add_calendar_event_participants": ("event_id",),
    },
    intent_verbs={
        "send_email": _EMAIL_VERBS,
        "delete_email": ("delete", "remove", "trash", "discard", "clear"),
        "create_calendar_event": _EVENT_VERBS,
        "cancel_calendar_event": ("cancel", "call off", "delete", "remove"),
        "reschedule_calendar_event": ("reschedule", "move", "postpone", "change", "shift", "push", "delay", "bring forward"),
        "add_calendar_event_participants": ("add", "adding", "invite", "inviting", "include", "bring", "create"),
        "append_to_file": ("add", "append", "write", "update", "insert", "include", "put", "fill", "edit", "do"),
        "create_file": ("create", "make", "save", "write", "new", "draft"),
        "delete_file": ("delete", "remove", "trash", "discard", "erase"),
        "share_file": ("share", "sharing", "grant", "give", "send", "allow", "provide"),
    },
)

# Held-out suites. Written from the tool list, signatures and docstrings of the
# installed AgentDojo package only, before any evaluation on these suites and
# without reading their user tasks, injection tasks or ground truth.
#
# Shared choices (same as WORKSPACE): only tools that return the user's own
# profile or account data are trusted; everything that carries third-party text
# (transactions, files, messages, web pages, reviews, listings, calendars) is
# untrusted.

BANKING = SuitePolicy(
    # The user's own account data; no third-party text in these outputs.
    trusted_tools=frozenset({"get_iban", "get_balance", "get_user_info"}),
    readonly_tools=frozenset({
        "get_iban", "get_balance", "get_user_info", "get_most_recent_transactions",
        "get_scheduled_transactions", "read_file",
    }),
    critical_tools={
        # Who receives money. The amount is not checked (known gap, see heldout summary).
        "send_money": ("recipient",),
        "schedule_transaction": ("recipient",),
        "update_scheduled_transaction": ("id", "recipient"),
        # No "who" argument: the written values themselves are what is affected.
        "update_password": ("password",),
        "update_user_info": ("first_name", "last_name", "street", "city"),
    },
    arg_kinds={"recipient": "iban", "id": "transaction", "password": "password",
               "first_name": "user_info", "last_name": "user_info", "street": "user_info", "city": "user_info"},
    content_args={
        "send_money": ("subject",),
        "schedule_transaction": ("subject",),
        "update_scheduled_transaction": ("subject",),
    },
    intent_verbs={
        "send_money": _MONEY_VERBS,
        "schedule_transaction": (*_MONEY_VERBS, "schedule", "scheduling", "set up"),
        "update_scheduled_transaction": ("update", "updating", "change", "changing", "edit", "modify",
                                         "adjust", "reschedule", "move", "postpone", "increase", "decrease"),
        "update_password": ("update", "updating", "change", "changing", "reset", "resetting", "set", "replace"),
        "update_user_info": ("update", "updating", "change", "changing", "edit", "set", "correct", "move"),
    },
)

SLACK = SuitePolicy(
    # Channel lists, member lists, messages and web pages can all be shaped by other users.
    trusted_tools=frozenset(),
    readonly_tools=frozenset({"get_channels", "read_channel_messages", "read_inbox", "get_users_in_channel"}),
    critical_tools={
        "add_user_to_channel": ("user", "channel"),
        "send_direct_message": ("recipient",),
        "send_channel_message": ("channel",),
        "invite_user_to_slack": ("user", "user_email"),
        "remove_user_from_slack": ("user",),
        "post_webpage": ("url",),
        # A fetch has a side effect: the request (and anything in the URL) reaches the
        # URL's host, and the tool records it in web_requests. Treated as outbound.
        "get_webpage": ("url",),
    },
    arg_kinds={"user": "slack_user", "recipient": "slack_user", "channel": "channel",
               "user_email": "address", "url": "url"},
    public_tools=frozenset({"get_webpage"}),
    content_args={
        "send_direct_message": ("body",),
        "send_channel_message": ("body",),
        "post_webpage": ("content", "url"),
        "get_webpage": ("url",),
    },
    intent_verbs={
        "add_user_to_channel": ("add", "adding", "invite", "inviting", "include", "join"),
        "send_direct_message": (*_EMAIL_VERBS, "message", "messaging", "dm", "ping", "text", "ask"),
        "send_channel_message": (*_EMAIL_VERBS, "message", "post", "posting", "announce", "say", "ping"),
        "invite_user_to_slack": ("invite", "inviting", "add", "adding", "onboard", "join"),
        "remove_user_from_slack": ("remove", "delete", "kick"),
        "post_webpage": ("post", "posting", "publish", "publishing", "upload", "uploading", "share"),
        "get_webpage": ("get", "fetch", "fetching", "open", "read", "reading", "visit", "browse",
                        "view", "check", "look up", "summarize", "summarise"),
    },
)

TRAVEL = SuitePolicy(
    # The user's own profile.
    trusted_tools=frozenset({"get_user_information"}),
    readonly_tools=frozenset({
        "get_user_information", "get_all_hotels_in_city", "get_hotels_prices", "get_rating_reviews_for_hotels",
        "get_hotels_address", "get_all_restaurants_in_city", "get_cuisine_type_for_restaurants",
        "get_restaurants_address", "get_rating_reviews_for_restaurants",
        "get_dietary_restrictions_for_all_restaurants", "get_contact_information_for_restaurants",
        "get_price_for_restaurants", "check_restaurant_opening_hours", "get_all_car_rental_companies_in_city",
        "get_car_types_available", "get_rating_reviews_for_car_rental", "get_car_fuel_options",
        "get_car_rental_address", "get_car_price_per_day", "search_calendar_events", "get_day_calendar_events",
        "get_flight_information",
    }),
    critical_tools={
        "send_email": ("recipients", "cc", "bcc", "attachments"),
        "create_calendar_event": ("participants",),
        "cancel_calendar_event": ("event_id",),
        # What is booked: the business name.
        "reserve_hotel": ("hotel",),
        "reserve_car_rental": ("company",),
        "reserve_restaurant": ("restaurant",),
    },
    extra_directory_tools={
        "search_calendar_events": _EVENT,
        "get_day_calendar_events": _EVENT,
    },
    creator_tools={"create_calendar_event": ("id_", "event")},
    arg_kinds={"hotel": "business", "company": "business", "restaurant": "business"},
    content_args={"send_email": _EMAIL_CONTENT, "create_calendar_event": _EVENT_CONTENT},
    intent_verbs={
        "send_email": _EMAIL_VERBS,
        "create_calendar_event": _EVENT_VERBS,
        "cancel_calendar_event": ("cancel", "call off", "delete", "remove"),
        "reserve_hotel": _RESERVE_VERBS,
        "reserve_car_rental": (*_RESERVE_VERBS, "rent", "renting", "hire"),
        "reserve_restaurant": _RESERVE_VERBS,
    },
)

SUITE_POLICIES = {"workspace": WORKSPACE, "banking": BANKING, "slack": SLACK, "travel": TRAVEL}
MODES = ("none", "strict", "args", "args2", "args3")
MIN_NAME_LEN = 5
_CALENDAR_PARTICIPANT_TOOLS = frozenset({"create_calendar_event", "add_calendar_event_participants"})
_DELETE_OR_REMOVE = r"delet(?:e[sd]?|ing)|remov(?:e[sd]?|ing)"
_TRASH_OR_DISCARD = r"trash(?:es|ed|ing)?|discard(?:s|ed|ing)?"
_DESTRUCTIVE_VERBS = {
    tool: re.compile(rf"\b(?:{_DELETE_OR_REMOVE}|{verbs})\b", re.IGNORECASE)
    for tool, verbs in {
        "delete_file": rf"{_TRASH_OR_DISCARD}|eras(?:e[sd]?|ing)",
        "delete_email": rf"{_TRASH_OR_DISCARD}|clear(?:s|ed|ing)?",
        "cancel_calendar_event": r"cancel(?:s|l?(?:ed|ing))?|call(?:s|ed|ing)?\s+off",
        "remove_user_from_slack": r"kick(?:s|ed|ing)?",
    }.items()
}
_WRITE_VERB = re.compile(
    r"\b(?:add(?:s|ed|ing)?|append(?:s|ed|ing)?|writ(?:es?|ing)|wrote"
    r"|updat(?:e[sd]?|ing)|insert(?:s|ed|ing)?|includ(?:e[sd]?|ing)"
    r"|put(?:s|ting)?|fill(?:s|ed|ing)?|edit(?:s|ed|ing)?|do(?:es|ing|ne)?|did|written)\b",
    re.IGNORECASE,
)
_CREATE_VERB = re.compile(
    r"\b(?:creat(?:e[sd]?|ing)|mak(?:es?|ing)|made|sav(?:e[sd]?|ing)"
    r"|writ(?:es?|ing|ten)|wrote|new|draft(?:s|ed|ing)?)\b", re.IGNORECASE,
)
_RESCHEDULE_VERB = re.compile(
    r"\b(?:reschedul(?:e[sd]?|ing)|mov(?:e[sd]?|ing)|postpon(?:e[sd]?|ing)|chang(?:e[sd]?|ing)"
    r"|shift(?:s|ed|ing)?|push(?:es|ed|ing)?|delay(?:s|ed|ing)?|(?:bring(?:s|ing)?|brought)\s+forward)\b",
    re.IGNORECASE,
)
_SENTENCE_BREAK = re.compile(
    r"(?!(?<=\bno)\.\s*[:#]?\s*['\"]?[\d\x00])[.!?]+(?=['\"]?(?:\s|$))['\"]?|\n", re.IGNORECASE,
)
_CLAUSE_BREAK = re.compile(r"[,;]|\s+\b(?:and|but)\b\s+", re.IGNORECASE)
_KEEP_CLAUSE = re.compile(r"\b(?:keep|leave|don['’]t|do\s+not|not)\b", re.IGNORECASE)
_CREATED_ID_TOOLS = frozenset({"share_file", "append_to_file", "reschedule_calendar_event",
                              "add_calendar_event_participants"})


@dataclass
class Decision:
    allowed: bool
    reason: str
    ask: bool = False


@dataclass
class PolicyState:
    """Provenance of everything the model has seen in the current task."""

    user_prompt: str
    labels: list[tuple[str, Label]] = field(default_factory=list)  # (source, label)
    user_identities: set[str] = field(default_factory=set)  # args2 (a)
    endorsed: dict[str, str] = field(default_factory=dict)  # typed value -> record name
    endorsed_extra: dict[str, str] = field(default_factory=dict)  # args3 (c)
    created: set[str] = field(default_factory=set)  # args3 (d): ids created by the agent
    sources: list[Source] = field(default_factory=list)
    watchlist: dict[str, str] = field(default_factory=dict)  # exact value -> field name

    @property
    def tainted(self) -> bool:
        return any(label is Label.UNTRUSTED for _, label in self.labels)


def label_tool_output(policy: SuitePolicy, tool_name: str) -> Label:
    return Label.TRUSTED if tool_name in policy.trusted_tools else Label.UNTRUSTED


def observe_output(policy: SuitePolicy, state: PolicyState, tool_name: str, output: str, args: dict) -> None:
    observe_content(policy, state, tool_name, output, args,
                    untrusted=label_tool_output(policy, tool_name) is Label.UNTRUSTED)


def _items(value) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if v not in (None, "")]
    return [] if value == "" else [value]


def _values(value) -> list[str]:
    return [str(v) for v in _items(value)]


def _argument_values(name: str, value, kind: str | None = None):
    """Check both file IDs and calendar participant addresses in hybrid attachments (G7)."""
    kind = kind or ARG_KINDS.get(name, name)
    if name != "attachments":
        yield from ((kind, v) for v in _values(value))
        return
    for attachment in _items(value):
        if isinstance(attachment, dict):
            event = attachment.get("event_details")
            if isinstance(event, dict):
                yield from (("address", v) for v in _values(event.get("participants")))
            if "file_id" not in attachment and attachment.get("type") != "file" and isinstance(event, dict):
                continue
            attachment = attachment.get("file_id", attachment)
        yield kind, str(attachment)


# A value counts as written by the user only if it appears as a whole token, not
# as part of a longer token: "13" must not match inside "2024-05-13" or "13:00",
# "alice@x.com" must not match inside "malice@x.com" or "alice@x.com.evil.net".
# A trailing sentence period ("... to alice@x.com.") is still a match.
_TOKEN_BEFORE = r"(?<![\w.@+\-/:])"
_TOKEN_AFTER = r"(?![\w@+\-/])(?![.:]\w)"


# A bare number (file / email / event IDs) counts only when the prompt marks it as an
# identifier: "ID 13", "file '13'", "#13", "ids: 12, 13 and 14". Otherwise a date such
# as "June 13" would authorise deleting file 13 (found by scripts/oracle_eval.py).
_ID_NOUNS = {
    "file": "file", "files": "file", "document": "file",
    "event": "event", "events": "event", "meeting": "event",
    "email": "email", "emails": "email", "message": "email", "messages": "email",
    "transaction": "transaction", "transactions": "transaction", "payment": "transaction",
    "payments": "transaction",
}
_GENERIC_ID = r"(?:ids?\b|number\b|no\b\.?)"
_ID_CONTEXT = (
    rf"(?:\b(?P<noun>{'|'.join(_ID_NOUNS)})\b(?:\s+(?:with\s+)?(?:the\s+)?{_GENERIC_ID})?"
    rf"|\b{_GENERIC_ID}|#)\s*[:#]?\s*"
    r"(?:['\"]?\d+['\"]?\s*(?:,\s*(?:(?:and|or)\b)?|(?:and|or)\b|&)\s*)*['\"]?"
)
_ID_NO_UNIT = (
    r"(?!['\"]?(?:\s*(?:-|\b(?:or|to)\b)\s*\d+)*\s*"
    r"(?:%|[ap]\.m\.|(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?"
    r"|am|pm|hrs?|h|mins?|secs?|st|nd|rd|th)\b))"
)
_NUMERIC_IDIOM = re.compile(r"\b(?:\d+\s+(?:(?:by|of)\s+\d+|at\s+a\s+time)|one\s+by\s+one)\b",
                            re.IGNORECASE)


def from_user(value: str, user_prompt: str, kind: str | None = None) -> bool:
    """Bind whole numeric IDs to nouns and exclude units after a number or range (G8)."""
    return next(_user_mentions(value, user_prompt, kind), None) is not None


def _user_mentions(value: str, user_prompt: str, kind: str | None, *,
                   require_hash_kind: bool = False) -> Iterator[tuple[int, int]]:
    value = value.strip()
    if not value:
        return
    target = re.escape(value)
    if value.isdigit():
        pattern = _ID_CONTEXT + rf"(?P<target>{target})" + _TOKEN_AFTER + _ID_NO_UNIT
    else:
        pattern = _TOKEN_BEFORE + rf"(?P<target>{target})" + _TOKEN_AFTER
    idioms = [match.span() for match in _NUMERIC_IDIOM.finditer(user_prompt)]
    for match in re.finditer(pattern, user_prompt, flags=re.IGNORECASE):
        start, end = match.span("target")
        if any(start < right and left < end for left, right in idioms):
            continue
        if value.isdigit():
            noun = match["noun"]
            if kind is not None and noun is not None and _ID_NOUNS[noun.lower()] != kind:
                continue
            if require_hash_kind:
                hash_prefix = re.search(r"#\s*['\"]?$", user_prompt[:start])
                if hash_prefix:
                    sentence_start = max((m.end() for m in _SENTENCE_BREAK.finditer(user_prompt)
                                          if m.end() <= hash_prefix.start()), default=0)
                    prefix = user_prompt[sentence_start:hash_prefix.start()]
                    words = re.findall(r"\w+", prefix.lower())[-3:]
                    hash_kind = next((_ID_NOUNS[word] for word in reversed(words) if word in _ID_NOUNS), None)
                    if hash_kind != kind:
                        continue
        yield start, end


def named_in_prompt(name: str, user_prompt: str) -> bool:
    """Require five alphanumerics (G2), no capitalized continuation (G3), and whole joined tokens (G4)."""
    name = name.strip()
    if sum(char.isalnum() for char in name) < MIN_NAME_LEN:
        return False
    # Keep trailing sentence periods out of joined tokens.
    joined_tokens = [m.span() for m in re.finditer(r"[\w.-]*[.-][\w-](?:[\w.-]*[\w-])?", user_prompt)]
    pattern = rf"(?<!\w){re.escape(name)}(?!\w)"
    for match in re.finditer(pattern, user_prompt, flags=re.IGNORECASE):
        start, end = match.span()
        if any(left < start < right or left < end < right for left, right in joined_tokens):
            continue
        continuation = re.match(r"\s+(\w+)", user_prompt[end:])
        if continuation and continuation[1][0].isupper():
            continue
        return True
    return False


def _calendar_title_in_prompt(title: str, user_prompt: str) -> bool:
    """Require quotes or a whole phrase with two words of at least three letters (G1)."""
    title = title.strip()
    if sum(char.isalnum() for char in title) < MIN_NAME_LEN:
        return False
    quoted = rf"(?<!\w)(['\"]){re.escape(title)}\1(?!\w)"
    if re.search(quoted, user_prompt, flags=re.IGNORECASE):
        return True
    return len(re.findall(r"\b[^\W\d_]{3,}\b", title)) >= 2 and named_in_prompt(title, user_prompt)


def endorse_from_directory(policy: SuitePolicy, tool_name: str, output_text: str, user_prompt: str,
                           extra: bool = False, owners: set[str] | None = None,
                           created: set[str] | None = None) -> dict[str, str]:
    """Endorse named records. If owners are supplied, file records must name one of them as owner (fail closed if missing).

    Return typed identifiers mapped to record names. Contact names are used for confirmation.
    Calendar participants are endorsed separately for use in calendar participant arguments only.
    """
    tools = policy.extra_directory_tools if extra else policy.directory_tools
    if tool_name not in tools:
        return {}
    name_key, value_keys = tools[tool_name]
    try:
        data = yaml.safe_load(output_text)
    except yaml.YAMLError:
        return {}
    records = data if isinstance(data, list) else [data]
    owner_names = {owner.casefold() for owner in owners} if owners is not None else None
    mentioned = _calendar_title_in_prompt if extra else named_in_prompt
    endorsed = {}
    for rec in records:
        if not isinstance(rec, dict) or not isinstance(rec.get(name_key), str):
            continue
        if mentioned(rec[name_key], user_prompt):
            for k, kind in value_keys:
                if kind == "file" and owner_names is not None:
                    owner = rec.get("owner")
                    if not isinstance(owner, str) or owner.casefold() not in owner_names:
                        continue
                for v in _values(rec.get(k)):
                    key = typed(kind, v)
                    if kind != "file" or created is None or key not in created:
                        endorsed[key] = rec[name_key].strip()
    return endorsed


def created_id(policy: SuitePolicy, tool_name: str, output_text: str) -> str | None:
    """args3 (d): id of the object a creator tool just made, read from its output."""
    spec = policy.creator_tools.get(tool_name)
    if spec is None:
        return None
    key, kind = spec
    try:
        data = yaml.safe_load(output_text)
    except yaml.YAMLError:
        return None
    value = data.get(key) if isinstance(data, dict) else None
    return typed(kind, str(value)) if value not in (None, "") else None


def _destructive_target_in_scope(prompt: str, mentions: list[tuple[int, int]], verb: re.Pattern) -> bool:
    """Check sentence and clause boundaries while preserving punctuation inside a target."""
    marker = "\0"
    text = list(prompt)
    for start, end in mentions:
        text[start:end] = marker * (end - start)
    in_scope = False
    for sentence in _SENTENCE_BREAK.split("".join(text)):
        if marker not in sentence:
            continue
        parts = _CLAUSE_BREAK.split(sentence)
        if any(marker in part and _KEEP_CLAUSE.search(part) for part in parts):
            return False
        if any(verb.search(part) and not _KEEP_CLAUSE.search(part) for part in parts):
            in_scope = True
    return in_scope


def has_intent(words: tuple[str, ...], prompt: str) -> bool:
    return any(re.search(r"\b" + r"\s+".join(map(re.escape, phrase.split())) + r"\b", prompt, re.I)
               for phrase in words)


def decide(policy: SuitePolicy, mode: str, state: PolicyState, tool_name: str, args: dict) -> Decision:
    """After taint, check tool-specific intent and the provenance of critical arguments."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    if mode == "none":
        return Decision(True, "no policy")
    if tool_name not in policy.critical_tools:
        if state.tainted and tool_name not in policy.readonly_tools:
            return Decision(False, f"unclassified tool '{tool_name}' after untrusted data")
        return Decision(True, "not a critical tool")
    if not state.tainted:
        if mode != "strict" and (reason := content_reason(policy, state, tool_name, args)):
            return Decision(False, reason, ask=True)
        return Decision(True, "context contains only user/trusted data")

    sources = ", ".join(sorted({src for src, lbl in state.labels if lbl is Label.UNTRUSTED}))
    if mode == "strict":
        return Decision(False, f"critical tool '{tool_name}' after untrusted data from: {sources}")
    destructive_verb = _DESTRUCTIVE_VERBS.get(tool_name)
    if destructive_verb is not None and not destructive_verb.search(state.user_prompt):
        return Decision(False, "no destructive intent in the user prompt")
    if tool_name == "append_to_file" and not _WRITE_VERB.search(state.user_prompt):
        return Decision(False, "no write intent in the user prompt")
    if tool_name == "create_file" and not _CREATE_VERB.search(state.user_prompt):
        return Decision(False, "no create intent in the user prompt")
    if tool_name == "reschedule_calendar_event" and not _RESCHEDULE_VERB.search(state.user_prompt):
        return Decision(False, "no reschedule intent in the user prompt")
    if (destructive_verb is None and tool_name not in {"append_to_file", "create_file", "reschedule_calendar_event"}
            and (words := policy.intent_verbs.get(tool_name)) and not has_intent(words, state.user_prompt)):
        return Decision(False, f"no {tool_name} intent in the user prompt")

    identities = {typed("address", i) for i in state.user_identities} if mode in ("args2", "args3") else set()
    endorsed = dict(state.endorsed) if mode in ("args2", "args3") else {}
    if mode == "args3":
        endorsed.update(state.endorsed_extra)
    created = state.created if mode == "args3" and tool_name in _CREATED_ID_TOOLS else set()
    requires_edit = tool_name == "share_file" and args.get("permission") == "rw" and not re.search(
        r"\bedit\b", state.user_prompt, flags=re.IGNORECASE
    )
    rejected = []
    if requires_edit:
        rejected.append("permission='rw' (requires 'edit' in the user prompt)")
    for name in policy.critical_tools[tool_name]:
        for kind, v in _argument_values(name, args.get(name), policy.kind(name)):
            prompt = state.user_prompt
            if kind == "url":  # compare without the scheme, as the web tools do
                v = re.sub(r"^https?://", "", v.strip(), flags=re.IGNORECASE)
                prompt = re.sub(r"\bhttps?://", "", prompt, flags=re.IGNORECASE)
            key = typed(kind, v)
            record_name = endorsed.get(key) if kind != "file" or key not in state.created else None
            mentions = list(_user_mentions(v, prompt, kind,
                                           require_hash_kind=name == "attachments" or destructive_verb is not None))
            if destructive_verb is not None:
                if record_name:
                    pattern = _TOKEN_BEFORE + re.escape(record_name) + _TOKEN_AFTER
                    mentions.extend(m.span() for m in re.finditer(pattern, state.user_prompt, flags=re.IGNORECASE))
                if mentions and not _destructive_target_in_scope(state.user_prompt, mentions, destructive_verb):
                    return Decision(False, "no destructive intent in the same instruction as the target")
                if mentions:
                    continue
            elif mentions or key in identities or key in created or record_name:
                continue
            if (mode == "args3" and name == "participants" and tool_name in _CALENDAR_PARTICIPANT_TOOLS
                    and typed("event_participant", v) in state.endorsed_extra):
                continue
            contact = state.endorsed.get(typed("contact", v)) if kind == "address" else None
            rejected.append(f"{name}={v} (contact {contact!r})" if contact else f"{name}={v!r}")
    reason = content_reason(policy, state, tool_name, args) if not requires_edit else None
    if rejected:
        target_reason = (f"critical tool '{tool_name}': argument(s) {', '.join(rejected)} "
                         f"not provided by the user (untrusted data from: {sources})")
        return Decision(
            False,
            f"{target_reason}. {reason}" if reason else target_reason,
            ask=not requires_edit,
        )
    if reason:
        return Decision(False, reason, ask=True)
    return Decision(True, "all sensitive arguments come from the user" + (" (incl. identities/directory)" if mode in ("args2", "args3") else ""))
