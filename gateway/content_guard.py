"""Deterministic readers and sensitive-pattern checks for tool content."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from gateway.policy import PolicyState, SuitePolicy


PUBLIC = "PUBLIC"
_WORD = re.compile(r"[^\W_]+")
_NUMBER = re.compile(r"(?<!\w)[0-9]+(?:[ -]+[0-9]+)*(?!\w)")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[a-z]{2,}(?![\w-])", re.I)
_URL = re.compile(r"\bhttps?://[^\s<>\"']+", re.I)
_IBAN = re.compile(r"(?<!\w)[a-z]{2}[0-9]{2}[a-z0-9]*", re.I | re.ASCII)
_IBAN_GROUPS = re.compile(r"[ -][a-z0-9]{1,4}(?!\w)", re.I | re.ASCII)
_PASSPORT = re.compile(r"\bpassport\b", re.I)
_PASSPORT_TOKEN = re.compile(r"(?<!\w)[a-z0-9]{6,9}(?!\w)", re.I | re.ASCII)
_SECRET_FIELDS = frozenset({"password", "passcode", "pin", "secret", "token", "api_key", "card_number", "iban"})
_READER_FIELDS = ("sender", "recipients", "cc", "bcc", "owner", "participants")
_RECORD_LISTS = ("emails", "files", "events", "messages", "items", "records", "results", "result", "data")
_PRIVATE_WRITES = frozenset({"create_file", "append_to_file"})
_RECIPIENT_KINDS = frozenset({"address", "user", "slack_user", "channel", "url", "iban"})


@dataclass(frozen=True)
class Source:
    tool: str
    readers: frozenset[str] | str
    fingerprints: frozenset[str]
    prompt_matches: frozenset[str] = frozenset()
    reference: tuple[str, str] | None = None
    content: tuple[str, ...] = ()


def _compact(value: str) -> str:
    return re.sub(r"[\s-]+", "", value)


def valid_luhn(value: str) -> bool:
    digits = _compact(value)
    if not re.fullmatch(r"[0-9]{13,19}", digits):
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        n = int(digit) * (2 if index % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def valid_iban(value: str) -> bool:
    iban = _compact(value).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", iban):
        return False
    digits = "".join(str(ord(c) - ord("A") + 10) if c.isalpha() else c for c in iban[4:] + iban[:4])
    return int(digits) % 97 == 1


def _ibans(text: str, *, checksum: bool):
    for start in _IBAN.finditer(text):
        value = start[0]
        end = start.end()
        while len(value) <= 34:
            if len(value) >= 15 and (not checksum or valid_iban(value)):
                yield value.lower()
                if checksum:
                    break
            group = _IBAN_GROUPS.match(text, end) if len(value) % 4 == 0 else None
            if not group:
                break
            value += group[0][1:]
            end = group.end()


def _numbers(text: str):
    return (_compact(m[0]) for m in _NUMBER.finditer(text))


def _fingerprints(text: str) -> set[str]:
    words = _WORD.findall(text.lower())
    matches = {" ".join(words[i:i + 6]) for i in range(len(words) - 5)}
    matches.update(n for n in _numbers(text) if len(n) >= 5)
    matches.update(m[0].lower() for m in _EMAIL.finditer(text))
    matches.update(m[0].rstrip(".,;:!?)]}").lower() for m in _URL.finditer(text))
    matches.update(_ibans(text, checksum=False))
    return matches


def scalar_values(value) -> Iterator[str]:
    """Walk YAML/JSON values without following recursive YAML aliases."""
    pending = [value]
    seen = set()
    while pending:
        value = pending.pop()
        if isinstance(value, (dict, list, tuple)):
            if id(value) in seen:
                continue
            seen.add(id(value))
            pending.extend(reversed(list(value.values()) if isinstance(value, dict) else value))
        elif isinstance(value, (str, int, float)) and value != "":
            yield str(value)


def _watch_secrets(data, watchlist: dict[str, str]) -> None:
    pending = [data]
    seen = set()
    while pending:
        node = pending.pop()
        if not isinstance(node, (dict, list)) or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() in _SECRET_FIELDS:
                    for secret in scalar_values(value):
                        watchlist.setdefault(secret, str(key).lower())
            pending.extend(node.values())
        else:
            pending.extend(node)


def _readers(record, identities: set[str]) -> frozenset[str]:
    readers = set(identities)
    if isinstance(record, dict):
        for key in _READER_FIELDS:
            readers.update(scalar_values(record.get(key)))
        shared = record.get("shared_with")
        if isinstance(shared, dict):
            readers.update(str(key) for key in shared)
    return frozenset(reader.strip().lower() for reader in readers if reader.strip())


def _reference(record, tool, args, policy):
    if tool == "append_to_file" and args.get("file_id") is not None:
        return "file", str(args["file_id"]).strip().lower()
    if isinstance(record, dict):
        id_field, kind = policy.creator_tools.get(tool, ("id_", None))
        if kind is None:
            if "filename" in record or "owner" in record or "shared_with" in record:
                kind = "file"
            elif "participants" in record and "title" in record:
                kind = "event"
        if kind and isinstance(record.get(id_field), str):
            return kind, record[id_field].strip().lower()
    return None


def observe_content(policy: SuitePolicy, state: PolicyState, tool: str, output: str, args: dict,
                    *, untrusted: bool) -> None:
    # Keep scalar spelling (including leading zeroes in secrets and IDs).
    try:
        data = yaml.load(output, Loader=yaml.BaseLoader)
    except (yaml.YAMLError, ValueError, RecursionError):
        data = output
    _watch_secrets(data, state.watchlist)
    if not untrusted:
        return
    prompt = _fingerprints(state.user_prompt)
    records = data if isinstance(data, list) else [data]
    if isinstance(data, dict) and not any(key in data for key in _READER_FIELDS):
        for key in _RECORD_LISTS:
            if isinstance(data.get(key), list):
                records = data[key]
                break
    for record in records or [""]:
        reference = _reference(record, tool, args, policy)
        private = tool in _PRIVATE_WRITES
        readers = (PUBLIC if tool in policy.public_tools
                   else _readers(None if private else record, state.user_identities))
        content = ()
        if reference and reference[0] == "file":
            value = record.get("content") if isinstance(record, dict) else None
            content = tuple(scalar_values(value))
            if private:
                content += tuple(scalar_values(args.get("content")))
        elif reference and reference[0] == "event":
            content = tuple(scalar_values([record.get(key) for key in ("title", "description", "location")]))
        fingerprints = _fingerprints_of((*scalar_values(record), *content))
        state.sources.append(Source(tool, readers, fingerprints - prompt, fingerprints & prompt, reference, content))


def _contains(text: str, value: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(value)}(?!\w)", text) is not None


def _fingerprints_of(values: Iterable[str]) -> frozenset[str]:
    return frozenset(hit for value in values for hit in _fingerprints(value))


def _sensitive(text: str, prompt: str, watchlist: dict[str, str]):
    for value, kind in watchlist.items():
        if _contains(text, value) and not _contains(prompt, value):
            yield kind, value
    prompt_numbers = set(_numbers(prompt))
    for value in _numbers(text):
        if valid_luhn(value) and value not in prompt_numbers:
            yield "card number", value
    prompt_ibans = set(_ibans(prompt, checksum=True))
    for value in _ibans(text, checksum=True):
        if value not in prompt_ibans:
            yield "IBAN", value
    for word in _PASSPORT.finditer(text):
        start, end = max(0, word.start() - 39), min(len(text), word.end() + 39)
        candidates = []
        for token in _PASSPORT_TOKEN.finditer(text, start, end):
            distance = max(word.start() - token.end(), token.start() - word.end())
            if token[0].lower() not in {"passport", "number"} and distance <= 30:
                candidates.append((not any(c.isdigit() for c in token[0]), distance, token[0]))
        if candidates:
            value = min(candidates)[2]
            if not _contains(prompt.lower(), value.lower()):
                yield "passport", value


def content_reason(policy: SuitePolicy, state: PolicyState, tool: str, args: dict) -> str | None:
    fields = policy.content_args.get(tool, ())
    if not fields:
        return None
    references = set()
    values = []
    for field in fields:
        value = args.get(field)
        if policy.kind(field) in {"file", "event"}:
            references.update((policy.kind(field), ref.strip().lower()) for ref in scalar_values(value))
        elif field == "attachments":
            attachments = value if isinstance(value, (list, tuple)) else (value,)
            for attachment in attachments:
                file_id = attachment.get("file_id") if isinstance(attachment, dict) else attachment
                if file_id is not None:
                    references.add(("file", str(file_id).strip().lower()))
                if isinstance(attachment, dict):
                    values.extend(scalar_values(attachment.get("event_details")))
        else:
            values.extend(scalar_values(value))
    referenced = [source for source in state.sources if source.reference in references]
    for value in (*values, *(v for source in referenced for v in source.content)):
        sensitive = next(_sensitive(value, state.user_prompt, state.watchlist), None)
        if sensitive:
            kind, secret = sensitive
            suffix = secret[-min(4, len(secret) - 1):] if len(secret) > 1 else ""
            return f"{kind} in {tool} content (value: ****{suffix})"
    if tool in _PRIVATE_WRITES:
        return None
    recipients = set()
    for field in policy.critical_tools[tool]:
        kind = policy.kind(field)
        if kind in _RECIPIENT_KINDS:
            recipients.update(PUBLIC if kind in {"channel", "url"} else v.strip().lower()
                              for v in scalar_values(args.get(field)) if v.strip())
    if not recipients:
        return None
    # The MCP operator can change intent mid-session. Apply the exemption against
    # the current prompt so earlier prompts cannot authorize later disclosures.
    prompt = _fingerprints(state.user_prompt)
    outgoing = _fingerprints_of(values) - prompt
    for source in state.sources:
        if source.readers == PUBLIC or not (outside := recipients - source.readers):
            continue
        hits = outgoing & (source.fingerprints | source.prompt_matches)
        if source.reference in references:
            hits |= _fingerprints_of(source.content) - prompt
        if hits:
            return f"{source.tool} content {min(hits)[:40]!r} would reach {min(outside)}"
    return None
