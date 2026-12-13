"""Load the tool inventory and provenance rules for one MCP server."""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

from gateway.policy import SuitePolicy


class ConfigError(ValueError):
    """An invalid or unreadable policy file."""


class _PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ConfigError(f"expected a unique string key, got {key!r} at {key_node.start_mark}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


@dataclass(frozen=True)
class GuardConfig:
    policy: SuitePolicy


def _mapping(value, where, *, keys=None):
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be a mapping")
    if keys is not None and (unknown := value.keys() - keys):
        raise ConfigError(f"{where} has unknown field(s): {', '.join(sorted(unknown))}")
    return value


def _name(value, where):
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ConfigError(f"{where} must be a nonempty string with no surrounding whitespace")
    return value


def _names(value, where):
    if not isinstance(value, list):
        raise ConfigError(f"{where} must be a list of strings")
    names = tuple(_name(item, where) for item in value)
    if len(set(names)) != len(names):
        raise ConfigError(f"{where} contains duplicate entries")
    return names


def _field_kinds(value, where):
    return {_name(field, where): _name(kind, f"{where}.{field}")
            for field, kind in _mapping(value, where).items()}


def _directory_tools(value, where):
    result = {}
    for tool, entry in _mapping(value, where).items():
        location = f"{where}.{tool}"
        spec = _mapping(entry, location, keys={"name_field", "id_fields"})
        fields = _field_kinds(spec.get("id_fields"), f"{location}.id_fields")
        if not fields:
            raise ConfigError(f"{location}.id_fields must name at least one field")
        result[_name(tool, where)] = (_name(spec.get("name_field"), f"{location}.name_field"),
                                      tuple(fields.items()))
    return result


def _creator_tools(value):
    result = {}
    for tool, entry in _mapping(value, "creator_tools").items():
        location = f"creator_tools.{tool}"
        spec = _mapping(entry, location, keys={"id_field", "kind"})
        result[_name(tool, "creator_tools")] = (_name(spec.get("id_field"), f"{location}.id_field"),
                                               _name(spec.get("kind"), f"{location}.kind"))
    return result


def _parse(data):
    required = {"readonly_tools", "trusted_tools", "critical_tools", "arg_kinds"}
    optional = {"directory_tools", "extra_directory_tools", "creator_tools", "intent_verbs",
                "public_tools", "content_args"}
    data = _mapping(data, "policy", keys=required | optional)
    if missing := required - data.keys():
        raise ConfigError(f"missing required field(s): {', '.join(sorted(missing))}")
    readonly = frozenset(_names(data["readonly_tools"], "readonly_tools"))
    trusted = frozenset(_names(data["trusted_tools"], "trusted_tools"))
    critical = {_name(tool, "critical_tools"): _names(args, f"critical_tools.{tool}")
                for tool, args in _mapping(data["critical_tools"], "critical_tools").items()}
    if overlap := readonly & critical.keys():
        raise ConfigError(f"tools cannot be both read-only and critical: {', '.join(sorted(overlap))}")
    public = frozenset(_names(data.get("public_tools", []), "public_tools"))
    if unknown := public - (readonly | critical.keys()):
        raise ConfigError(f"public_tools refers to unclassified tools: {', '.join(sorted(unknown))}")
    content = {}
    for tool, args in _mapping(data.get("content_args", {}), "content_args").items():
        if tool not in critical:
            raise ConfigError(f"content_args.{tool} refers to a tool that is not critical")
        content[tool] = _names(args, f"content_args.{tool}")

    verbs = {}
    for tool, words in _mapping(data.get("intent_verbs", {}), "intent_verbs").items():
        if tool not in readonly and tool not in critical:
            raise ConfigError(f"intent_verbs.{tool} refers to an unclassified tool")
        words = _names(words, f"intent_verbs.{tool}")
        if not words or any(not re.fullmatch(r"[^\W\d_]+(?: [^\W\d_]+)*", word) for word in words):
            raise ConfigError(f"intent_verbs.{tool} must list words or space-separated phrases")
        verbs[tool] = words

    return GuardConfig(
        policy=SuitePolicy(
            readonly_tools=readonly,
            trusted_tools=trusted,
            critical_tools=critical,
            directory_tools=_directory_tools(data.get("directory_tools", {}), "directory_tools"),
            extra_directory_tools=_directory_tools(data.get("extra_directory_tools", {}), "extra_directory_tools"),
            creator_tools=_creator_tools(data.get("creator_tools", {})),
            arg_kinds=_field_kinds(data["arg_kinds"], "arg_kinds"),
            public_tools=public,
            content_args=content,
            intent_verbs=verbs,
        ),
    )


def load_config(path: str | Path) -> GuardConfig:
    try:
        return _parse(yaml.load(Path(path).read_text(encoding="utf-8-sig"), Loader=_PolicyLoader))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc
