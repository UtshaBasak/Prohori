# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Convert Sigma rules to Prohori rules, for the subset Prohori's engine can express.

Prohori's rule language started from Sigma, so most of a Sigma rule carries over: selections
(all keys of a mapping must match, any mapping of a list, any value of a list), wildcards and
their escapes, case-insensitive comparison, ``1 of`` / ``all of``, ``null``. What differs, and is
translated here:

* **Field names and logsources** come from :file:`sigma_logsources.yml`. A field that is not in
  the logsource's table makes the rule skipped: a field is never guessed.
* ``|contains``, ``|startswith`` and ``|endswith`` take literal text in Prohori, but wildcards
  and escapes in Sigma; a value with a wildcard becomes a plain glob (``*value*``).
* ``|re`` is case-sensitive in Sigma and not in Prohori, so it becomes ``|re|cased`` (``|re|i``
  becomes ``|re``; ``|re|m`` and ``|re|s`` become inline flags).
* Quantifiers (``1 of selection_*``, ``all of them``) are expanded into ``or``/``and`` over the
  Sigma rule's own selections before a logsource filter is added, so ``them`` never includes it.
* ``| count() by field > N`` with a ``timeframe`` becomes an ``aggregate`` block.
* Keyword lists search the original line (``raw|contains``) where the logsource allows it.

Everything else is reported, never mistranslated: the rule is skipped with the reason. Sigma
rules are licensed under the Detection Rule License 1.1; a converted rule keeps the author (in
its title too, so alerts name it), the Sigma rule's id and references, and a link to the
licence.
"""

import base64
import codecs
import fnmatch
import hashlib
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from prohori.parsers.sysmon import SYSMON_EVENT_IDS
from prohori.parsers.windows import SUPPORTED_EVENT_IDS
from prohori.rules.attack import is_verified
from prohori.rules.compiler import compile_rule
from prohori.rules.loader import MAX_RULE_BYTES, RuleLoadError, format_path, load_yaml
from prohori.rules.matching import has_wildcards
from prohori.schema import ATTACK_TAG_PATTERN

DRL_URL = "https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md"
#: Name of the selection that holds a logsource's filter.
FILTER_NAME = "logsource_filter"
#: Most Sigma files read from one directory.
MAX_FILES = 20_000
MAX_CONDITION_LENGTH = 1_000

_STATUS = {"stable": "stable", "test": "test", "experimental": "experimental"}
_LEVEL = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
_TEXT_OPERATORS = {"contains", "startswith", "endswith"}
_PASSED_OPERATORS = {"cidr", "exists", "gt", "gte", "lt", "lte"}
_REGEX_FLAGS = {"i", "m", "s"}
_FLAGS = {"all", "cased"}
#: Encodings applied to a value before it is compared, in the order written (from 1.3).
_ENCODERS = {"wide", "utf16le", "utf16be", "utf16", "base64", "base64offset"}
#: ``|windash``: a dash or slash that starts a command-line option, and what it may be written as.
_DASH_RE = re.compile(r"(?<![\w])[-/](?=\w)")
_DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")  # hyphen, slash, en dash, em dash, bar
#: Event fields Prohori normalises (lower case, upper case or a canonical form): ``|cased``
#: comparisons on them would not mean what the Sigma rule means.
_NORMALISED = frozenset(
    {
        "host",
        "http.method",
        "process.integrity_level",
        "destination.domain",
        "source.host",
        "extra.transport",
        "event.outcome",
    }
)
_URL_RE = re.compile(r"^https?://\S+$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONDITION_KEYWORDS = frozenset({"and", "or", "not", "of", "them", "1", "any", "all"})
_TOKEN_RE = re.compile(r"\s*(\(|\)|[^\s()]+)")
_AGGREGATE_RE = re.compile(
    r"^count\(\s*(?P<field>[^()\s]*)\s*\)\s*(?:by\s+(?P<by>[^<>=]+?))?\s*"
    r"(?P<op>>=|<=|==|>|<|=)\s*(?P<n>\d{1,6})$",
    re.IGNORECASE,
)
_DURATION_RE = re.compile(r"^(\d{1,6})([smhd])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class Skip(Exception):  # noqa: N818 - a control-flow signal, not an error condition
    """The rule cannot be converted faithfully; the message says why."""


# ---------------------------------------------------------------------- mappings


@dataclass(frozen=True)
class LogsourceMapping:
    """One entry of :file:`sigma_logsources.yml`."""

    name: str
    match: Mapping[str, str]
    logsource: Mapping[str, str]
    fields: Mapping[str, str]
    filter: Mapping[str, Any] = field(default_factory=dict)
    keywords: str | None = None
    event_ids: frozenset[int] | None = None
    unmapped_for_events: Mapping[str, frozenset[int]] = field(default_factory=dict)
    values: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    #: (Sigma fields the note is about, or empty for every rule; the note).
    notes: tuple[tuple[frozenset[str], str], ...] = ()

    def applies_to(self, logsource: Mapping[str, Any]) -> bool:
        wanted = {key: str(value).lower() for key, value in self.match.items()}
        given = {
            key: str(logsource[key]).lower()
            for key in ("product", "category", "service")
            if logsource.get(key) is not None
        }
        return wanted == given

    def target(self, sigma_field: str) -> str | None:
        if sigma_field in self.fields:
            return self.fields[sigma_field]
        lowered = {key.lower(): value for key, value in self.fields.items()}
        return lowered.get(sigma_field.lower())


_EVENT_ID_SETS = {
    "windows_security": frozenset(SUPPORTED_EVENT_IDS),
    "sysmon": frozenset(SYSMON_EVENT_IDS),
    "windows_system": frozenset({7045, 104}),
}


@cache
def load_mappings() -> tuple[LogsourceMapping, ...]:
    """The packaged logsource mappings."""
    text = resources.files("prohori.rules").joinpath("sigma_logsources.yml").read_text("utf-8")
    data = yaml.safe_load(text)
    mappings = []
    for entry in data["logsources"]:
        event_ids = entry.get("event_ids")
        mappings.append(
            LogsourceMapping(
                name=entry["name"],
                match=entry["match"],
                logsource=entry.get("logsource") or {},
                fields=entry.get("fields") or {},
                filter=entry.get("filter") or {},
                keywords=entry.get("keywords"),
                event_ids=_EVENT_ID_SETS[event_ids] if event_ids else None,
                unmapped_for_events={
                    key: frozenset(ids)
                    for key, ids in (entry.get("unmapped_for_events") or {}).items()
                },
                values=entry.get("values") or {},
                notes=tuple(_note(note) for note in entry.get("notes") or ()),
            )
        )
    return tuple(mappings)


def _note(note: object) -> tuple[frozenset[str], str]:
    if isinstance(note, Mapping):
        return frozenset(note.get("fields") or ()), " ".join(str(note["text"]).split())
    return frozenset(), " ".join(str(note).split())


# ---------------------------------------------------------------------- results


@dataclass
class Conversion:
    """The outcome for one Sigma rule: a Prohori rule document, or the reason it was skipped."""

    source: str
    sigma_id: str | None = None
    title: str | None = None
    rule_id: str | None = None
    document: dict[str, Any] | None = None
    reason: str | None = None
    notes: list[str] = field(default_factory=list)
    output: Path | None = None
    #: The converted rule before any ``generate: false`` (kept for correlation rules) and the
    #: logsource mapping it used.
    base: dict[str, Any] | None = field(default=None, repr=False)
    mapping: "LogsourceMapping | None" = field(default=None, repr=False)
    names: tuple[str, ...] = ()

    @property
    def converted(self) -> bool:
        return self.document is not None and self.reason is None

    @property
    def rule(self) -> dict[str, Any]:
        """The converted rule document (raises for a skipped rule)."""
        if self.document is None:
            msg = f"{self.source} was not converted: {self.reason}"
            raise ValueError(msg)
        return self.document

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "sigma_id": self.sigma_id,
            "title": self.title,
            "converted": self.converted,
            "rule_id": self.rule_id,
            "output": str(self.output) if self.output else None,
            "reason": self.reason,
            "notes": self.notes,
        }


# ---------------------------------------------------------------------- values


def _sigma_tokens(value: str) -> list[str | None]:
    """A Sigma string as literal characters and wildcards (``None`` for ``*``, ``""`` for ``?``).

    ``\\`` escapes ``*``, ``?`` and ``\\``; any other backslash is literal.
    """
    tokens: list[str | None] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value) and value[index + 1] in "*?\\":
            tokens.append(value[index + 1])
            index += 2
            continue
        tokens.append(None if char == "*" else "" if char == "?" else char)
        index += 1
    return tokens


def _literal(value: str) -> str:
    """The text a Sigma value without wildcards stands for."""
    return "".join(token for token in _sigma_tokens(value) if token)


def _glob(value: str, *, before: bool, after: bool) -> str:
    """A Prohori glob for a Sigma value, with ``*`` added before and/or after it."""
    tokens = _sigma_tokens(value)
    parts = ["*"] if before and (not tokens or tokens[0] is not None) else []
    for piece in tokens:
        if piece is None:
            parts.append("*")
        elif piece == "":
            parts.append("?")
        else:
            parts.append("\\" + piece if piece in "*?\\" else piece)
    if after and (not tokens or tokens[-1] is not None):
        parts.append("*")
    return "".join(parts)


# ---------------------------------------------------------------------- selections


@dataclass
class _Context:
    mapping: LogsourceMapping
    notes: list[str]
    event_ids: set[int] = field(default_factory=set)
    used_fields: set[str] = field(default_factory=set)


def _convert_key(key: str, raw: object, context: _Context) -> tuple[str, object]:
    """One ``Field|modifiers: values`` entry."""
    sigma_field, *modifiers = key.split("|")
    modifiers = [m.lower() for m in modifiers]
    unknown = [
        m
        for m in modifiers
        if m
        not in _TEXT_OPERATORS
        | _PASSED_OPERATORS
        | _FLAGS
        | _REGEX_FLAGS
        | _ENCODERS
        | {"re", "windash", "fieldref"}
    ]
    if unknown:
        raise Skip(f"modifier {'|'.join(unknown)} is not supported")
    values = raw if isinstance(raw, list) else [raw]
    if not values:
        raise Skip(f"{sigma_field}: empty list of values")
    if sigma_field == "":
        if context.mapping.keywords != "raw":
            raise Skip(f"keyword searches are not supported for {context.mapping.name}")
        target = "raw"
    else:
        found = context.mapping.target(sigma_field)
        if found is None:
            raise Skip(f"field {sigma_field} is not mapped for {context.mapping.name}")
        target = found
        context.used_fields.add(sigma_field)
    if "windash" in modifiers:
        values = _windash(values, key)
    if "fieldref" in modifiers:
        return _fieldref_key(target, modifiers, values, key, context)
    if _ENCODERS & set(modifiers):
        values = _encode(values, [m for m in modifiers if m in _ENCODERS], key)
        modifiers = [m for m in modifiers if m not in _ENCODERS]
    operators = [m for m in modifiers if m in _TEXT_OPERATORS | _PASSED_OPERATORS | {"re"}]
    if len(operators) > 1:
        raise Skip(f"{key}: more than one operator modifier")
    operator = operators[0] if operators else None
    flags = [m for m in modifiers if m in _FLAGS]
    regex_flags = [m for m in modifiers if m in _REGEX_FLAGS]
    if regex_flags and operator != "re":
        raise Skip(f"{key}: regular-expression flags without |re")
    if "cased" in flags and target in _NORMALISED:
        raise Skip(f"{key}: Prohori normalises {target}, so a case-sensitive match differs")
    if sigma_field.lower() == "eventid":
        for value in values:
            if isinstance(value, int) and not isinstance(value, bool):
                context.event_ids.add(value)
            elif isinstance(value, str) and value.strip().isdigit():
                context.event_ids.add(int(value.strip()))
    translation = {k.lower(): v for k, v in context.mapping.values.get(sigma_field, {}).items()}
    if translation:
        values = [
            translation.get(v.lower(), v) if isinstance(v, str) and operator is None else v
            for v in values
        ]

    suffix = list(flags)
    if operator == "re":
        return _regex_key(target, values, regex_flags, suffix)
    if operator in _TEXT_OPERATORS:
        return _text_key(target, operator, values, suffix)
    if operator in _PASSED_OPERATORS:
        if any(isinstance(v, str) and len(v) > 1024 for v in values):
            raise Skip(f"{key}: value longer than 1024 characters")
        return "|".join([target, operator, *suffix]), _one_or_many(values)
    # Plain values: Sigma and Prohori read wildcards and escapes the same way. An empty string
    # matches an empty field in Sigma; Prohori stores most empty fields as missing (null).
    converted: list[object] = []
    for value in values:
        if value == "":
            if "all" in flags:
                raise Skip(f"{key}: an empty value with |all")
            converted.extend([None, ""])
            context.notes.append(f"{sigma_field}: an empty value also matches a missing field")
        elif isinstance(value, list | dict):
            raise Skip(f"{key}: nested values are not supported")
        else:
            converted.append(value)
    return "|".join([target, *suffix]), _one_or_many(converted)


def _fieldref_key(
    target: str, modifiers: list[str], values: Sequence[object], key: str, context: _Context
) -> tuple[str, object]:
    """``Field|fieldref: OtherField``: the two fields of the event are equal."""
    others = [m for m in modifiers if m not in {"fieldref", "cased"}]
    if others:
        raise Skip(f"{key}: fieldref with {'|'.join(others)} is not supported (only equality)")
    references = []
    for value in values:
        if not isinstance(value, str):
            raise Skip(f"{key}: fieldref needs field names")
        found = context.mapping.target(value)
        if found is None:
            raise Skip(f"field {value} is not mapped for {context.mapping.name}")
        context.used_fields.add(value)
        references.append(found)
    suffix = ["cased"] if "cased" in modifiers else []
    return "|".join([target, "fieldref", *suffix]), _one_or_many(references)


def _encode(values: Sequence[object], encoders: list[str], key: str) -> list[object]:
    """Apply Sigma's text encodings in order: UTF-16 (``wide``), then base64 or base64offset.

    A UTF-16 encoding alone would compare bytes Prohori never stores (fields are decoded
    text), so it must be followed by a base64 encoding.
    """
    base = [e for e in encoders if e in {"base64", "base64offset"}]
    wide = [e for e in encoders if e not in {"base64", "base64offset"}]
    if len(base) != 1 or len(wide) > 1:
        raise Skip(f"{key}: these encodings are not supported together")
    if wide and encoders.index(wide[0]) > encoders.index(base[0]):
        raise Skip(f"{key}: a UTF-16 encoding after base64 is not supported")
    encoded: list[object] = []
    for value in values:
        if not isinstance(value, str) or has_wildcards(value):
            raise Skip(f"{key}: base64 needs plain text values without wildcards")
        data = _unicode(_literal(value), wide[0] if wide else None)
        if base[0] == "base64":
            encoded.append(base64.b64encode(data).decode("ascii"))
        else:
            encoded.extend(_base64_offsets(data))
    return list(dict.fromkeys(encoded))


def _unicode(text: str, encoding: str | None) -> bytes:
    if encoding in {"wide", "utf16le"}:
        return text.encode("utf-16-le")
    if encoding == "utf16be":
        return text.encode("utf-16-be")
    if encoding == "utf16":
        return codecs.BOM_UTF16_LE + text.encode("utf-16-le")
    return text.encode("utf-8")


def _base64_offsets(data: bytes) -> list[str]:
    """The three base64 forms of ``data`` at each byte offset, without the bytes that depend on
    its neighbours (Sigma's ``base64offset``)."""
    starts = (0, 2, 3)
    ends = (None, -3, -2)
    return [
        base64.b64encode(b" " * i + data)[starts[i] : ends[(len(data) + i) % 3]].decode("ascii")
        for i in range(3)
    ]


def _windash(values: Sequence[object], key: str) -> list[object]:
    """Every value written with each of the dashes Windows programs accept for an option."""
    if "|re" in key.lower():
        raise Skip(f"{key}: windash with a regular expression")
    variants: list[object] = []
    for value in values:
        if not isinstance(value, str):
            raise Skip(f"{key}: windash needs text values")
        for dash in _DASHES:
            variant = _DASH_RE.sub(dash, value)
            if variant not in variants:
                variants.append(variant)
    return variants


def _regex_key(
    target: str, values: Sequence[object], regex_flags: list[str], suffix: list[str]
) -> tuple[str, object]:
    patterns = []
    inline = "".join(f for f in ("m", "s") if f in regex_flags)
    for value in values:
        if not isinstance(value, str):
            raise Skip(f"{target}: a regular expression must be a string")
        patterns.append(f"(?{inline}){value}" if inline else value)
    cased = [] if "i" in regex_flags or "cased" in suffix else ["cased"]
    return "|".join([target, "re", *suffix, *cased]), _one_or_many(patterns)


def _text_key(
    target: str, operator: str, values: Sequence[object], suffix: list[str]
) -> tuple[str, object]:
    texts = []
    for value in values:
        if isinstance(value, bool) or value is None or isinstance(value, list | dict):
            raise Skip(f"{target}|{operator}: needs text values")
        texts.append(str(value))
    if any(has_wildcards(text) for text in texts):
        # Prohori's contains/startswith/endswith take literal text: use plain globs instead.
        before = operator in {"contains", "endswith"}
        after = operator in {"contains", "startswith"}
        globs = [_glob(text, before=before, after=after) for text in texts]
        return "|".join([target, *suffix]), _one_or_many(globs)
    literals = [_literal(text) for text in texts]
    if any(text == "" for text in literals):
        raise Skip(f"{target}|{operator}: an empty value matches everything")
    return "|".join([target, operator, *suffix]), _one_or_many(literals)


def _one_or_many(values: Sequence[object]) -> object:
    return values[0] if len(values) == 1 else list(values)


def _convert_selection(name: str, raw: object, context: _Context) -> object:
    if isinstance(raw, Mapping):
        return _convert_mapping(name, raw, context)
    if isinstance(raw, list) and raw and all(isinstance(item, Mapping) for item in raw):
        return [_convert_mapping(name, item, context) for item in raw]
    if isinstance(raw, str | int) or (
        isinstance(raw, list) and raw and all(isinstance(item, str | int) for item in raw)
    ):
        key, value = _convert_key("|contains", raw, context)
        return {key: value}
    raise Skip(f"selection {name}: unsupported form")


def _convert_mapping(name: str, raw: Mapping[Any, Any], context: _Context) -> dict[str, object]:
    if not raw:
        raise Skip(f"selection {name} is empty")
    converted: dict[str, object] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            raise Skip(f"selection {name}: field names must be text")
        if key.startswith("|"):  # a keyword with modifiers ("|all": [...])
            key = key if "contains" in key else "|contains" + key
        new_key, new_value = _convert_key(key, value, context)
        if new_key in converted:
            raise Skip(f"selection {name}: two Sigma fields map to {new_key}")
        converted[new_key] = new_value
    return converted


# ---------------------------------------------------------------------- condition


def _tokens(text: str) -> list[str]:
    tokens = []
    position = 0
    while position < len(text):
        match = _TOKEN_RE.match(text, position)
        if match is None:
            break
        tokens.append(match.group(1))
        position = match.end()
        if not text[position:].strip():
            break
    return tokens


def _expand(text: str, names: Sequence[str]) -> str:
    """The condition with every quantifier written out over ``names``."""
    tokens = _tokens(text)
    out: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        lowered = token.lower()
        if (
            lowered in {"1", "any", "all"}
            and index + 2 < len(tokens)
            and tokens[index + 1].lower() == "of"
        ):
            target = tokens[index + 2]
            chosen = list(names) if target.lower() == "them" else fnmatch.filter(names, target)
            if not chosen:
                raise Skip(f"no selection matches {target!r} in the condition")
            joiner = " and " if lowered == "all" else " or "
            out.append("(" + joiner.join(chosen) + ")")
            index += 3
            continue
        if lowered.isdigit() and index + 1 < len(tokens) and tokens[index + 1].lower() == "of":
            raise Skip(f"'{token} of' is not supported (only '1 of' and 'all of')")
        if lowered in {"and", "or", "not", "(", ")"}:
            out.append(lowered)
        elif token in names:
            out.append(token)
        else:
            raise Skip(f"the condition names {token!r}, which is not a selection")
        index += 1
    return " ".join(out).replace("( ", "(").replace(" )", ")")


def _duration(value: object) -> str:
    match = _DURATION_RE.match(str(value).strip()) if value is not None else None
    if match is None:
        raise Skip(f"timeframe {value!r} is not supported (use s, m, h or d)")
    seconds = int(match[1]) * _UNIT_SECONDS[match[2]]
    if not 1 <= seconds <= 7 * 86400:
        raise Skip("timeframe must be between 1s and 7d")
    return f"{match[1]}{match[2]}"


def _aggregate(text: str, timeframe: object, context: _Context) -> dict[str, Any]:
    match = _AGGREGATE_RE.match(text.strip())
    if match is None:
        raise Skip(f"aggregation {text.strip()!r} is not supported (only count() by)")
    if not match["by"]:
        raise Skip("count() without 'by' is not supported")
    if timeframe is None:
        raise Skip("count() needs a timeframe")
    group_by = []
    for name in (part.strip() for part in match["by"].split(",")):
        target = context.mapping.target(name)
        if target is None or target == "raw":
            raise Skip(f"field {name} is not mapped for {context.mapping.name}")
        group_by.append(target)
    number = int(match["n"])
    operator = match["op"]
    if operator == ">":
        threshold = number + 1
    elif operator == ">=":
        threshold = number
    else:
        raise Skip(f"count() {operator} N is not supported (only > and >=)")
    spec: dict[str, Any] = {"group_by": group_by, "window": _duration(timeframe)}
    if match["field"]:
        counted = context.mapping.target(match["field"])
        if counted is None:
            raise Skip(f"field {match['field']} is not mapped for {context.mapping.name}")
        if threshold < 2:
            raise Skip("count(field) needs a threshold of at least 2 distinct values")
        spec["distinct"] = {"field": counted, "gte": threshold}
    else:
        if threshold < 1:
            raise Skip("count() needs a threshold of at least 1")
        spec["count_gte"] = threshold
    return spec


# ---------------------------------------------------------------------- whole rules


def _rule_id(sigma_id: str | None, title: str) -> str:
    if sigma_id:
        digest = re.sub(r"[^0-9a-fA-F]", "", sigma_id)[:32].upper()
        if len(digest) == 32:  # a UUID, as Sigma rules use
            return f"SIGMA-{digest}"
    return "SIGMA-" + hashlib.sha256((sigma_id or title).encode()).hexdigest()[:12].upper()


def _text_list(value: object, limit: int, length: int) -> list[str]:
    items = value if isinstance(value, list) else [value] if value else []
    return [str(item)[:length] for item in items if isinstance(item, str | int)][:limit]


def _tags(value: object, notes: list[str]) -> list[str]:
    kept: list[str] = []
    dropped: list[str] = []
    unverified: list[str] = []
    for tag in _text_list(value, 64, 200):
        tag = tag.lower()
        if (
            not _TAG_RE.match(tag)
            or len(tag) > 64
            or (tag.startswith("attack.") and not re.match(ATTACK_TAG_PATTERN, tag))
        ):
            dropped.append(tag)
            continue
        if tag.startswith("attack.") and not is_verified(tag):
            unverified.append(tag)
        if tag not in kept:
            kept.append(tag)
    if dropped:
        notes.append(f"tags left out: {', '.join(dropped)}")
    if unverified:
        notes.append(
            "ATT&CK tags kept but not verified against ATT&CK v20 (they may be renamed or "
            f"revoked): {', '.join(unverified)}"
        )
    return kept[:32]


def convert_rule(document: object, source: str = "") -> Conversion:
    """Convert one parsed Sigma rule. Never raises: problems become a skip reason."""
    result = Conversion(source=source)
    try:
        _convert(document, result)
    except Skip as exc:
        result.document = None
        result.reason = str(exc)
    except (ValueError, TypeError, KeyError, RecursionError) as exc:  # malformed input
        result.document = None
        result.reason = f"malformed Sigma rule: {type(exc).__name__}"
    return result


def _convert(document: object, result: Conversion) -> None:
    if not isinstance(document, Mapping):
        raise Skip("not a Sigma rule (a YAML mapping)")
    if "correlation" in document:
        raise Skip("a correlation rule needs the rules it names in the same file")
    if "action" in document:
        raise Skip("rule collections are not supported")
    sigma_id = document.get("id")
    result.sigma_id = str(sigma_id)[:64] if isinstance(sigma_id, str) else None
    title = document.get("title")
    if not isinstance(title, str) or not title.strip():
        raise Skip("the rule has no title")
    result.title = " ".join(title.split())[:200]
    status = str(document.get("status", "experimental")).lower()
    if status not in _STATUS:
        raise Skip(f"status {status!r} rules are not imported")
    level = str(document.get("level", "medium")).lower()
    if level not in _LEVEL:
        raise Skip(f"unknown level {level!r}")
    logsource = document.get("logsource")
    if not isinstance(logsource, Mapping):
        raise Skip("the rule has no logsource")
    mapping = next((m for m in load_mappings() if m.applies_to(logsource)), None)
    if mapping is None:
        shown = ", ".join(
            f"{k}: {logsource[k]}" for k in ("product", "category", "service") if k in logsource
        )
        raise Skip(f"no mapping for logsource {{{shown}}}")
    detection = document.get("detection")
    if not isinstance(detection, Mapping) or "condition" not in detection:
        raise Skip("the rule has no detection condition")

    notes = result.notes
    context = _Context(mapping, notes)
    names = [str(k) for k in detection if k not in {"condition", "timeframe"}]
    selections: dict[str, object] = {}
    for name in names:
        if not _NAME_RE.match(name) or name.lower() in _CONDITION_KEYWORDS:
            raise Skip(f"selection name {name!r} is not supported")
        selections[name] = _convert_selection(name, detection[name], context)

    raw_condition = detection["condition"]
    conditions = raw_condition if isinstance(raw_condition, list) else [raw_condition]
    if not conditions or not all(isinstance(c, str) for c in conditions):
        raise Skip("the condition must be text")
    if any("|" in c for c in conditions) and len(conditions) > 1:
        raise Skip("several conditions with an aggregation are not supported")
    expression, _, aggregation = conditions[0].partition("|")
    if len(conditions) > 1:
        expression = " or ".join(f"({c})" for c in conditions)
    if re.search(r"\bnear\b", aggregation, re.IGNORECASE):
        raise Skip("'near' is deprecated in Sigma; write it as a temporal_ordered correlation rule")
    condition = _expand(expression, names)
    used = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition)) & set(names)
    for name in names:
        if name not in used:
            del selections[name]
            notes.append(f"selection {name} is not used by the condition and was left out")

    _check_event_ids(context)
    detection_out: dict[str, Any] = {}
    if mapping.filter:
        filter_name = FILTER_NAME
        while filter_name in selections:
            filter_name += "_"
        detection_out[filter_name] = dict(mapping.filter)
        condition = f"{filter_name} and ({condition})"
    detection_out.update(selections)
    if aggregation.strip():
        detection_out["aggregate"] = _aggregate(aggregation, detection.get("timeframe"), context)
        condition = f"({condition}) and aggregate"
    elif "timeframe" in detection:
        notes.append("timeframe is ignored: the rule has no aggregation")
    if len(condition) > MAX_CONDITION_LENGTH:
        raise Skip(f"the condition is longer than {MAX_CONDITION_LENGTH} characters once expanded")
    detection_out["condition"] = condition

    for about, note in mapping.notes:
        if not about or about & context.used_fields:
            notes.append(note)
    author = " ".join(str(document.get("author", "")).split())[:200] or None
    shown_title = f"{result.title} (Sigma, by {author})" if author else f"{result.title} (Sigma)"
    description = " ".join(str(document.get("description", "")).split())
    origin = f"Converted from the Sigma rule {result.sigma_id or result.title!r}"
    references = [r for r in _text_list(document.get("references"), 31, 500) if _URL_RE.match(r)]
    rule: dict[str, Any] = {
        "id": _rule_id(result.sigma_id, result.title),
        "title": shown_title[:200],
        "status": _STATUS[status],
        "severity": _LEVEL[level],
        "description": (
            f"{description} {origin}, licensed under the Detection Rule License 1.1."
        ).strip()[:4000],
    }
    if author:
        rule["author"] = author
    tags = _tags(document.get("tags"), notes)
    if tags:
        rule["tags"] = tags
    if mapping.logsource:
        rule["logsource"] = dict(mapping.logsource)
    rule["detection"] = detection_out
    falsepositives = _text_list(document.get("falsepositives"), 32, 500)
    if falsepositives:
        rule["falsepositives"] = falsepositives
    rule["references"] = [*references, DRL_URL]
    result.rule_id = rule["id"]
    result.mapping = mapping
    result.names = tuple(
        str(document[k]) for k in ("name", "id") if isinstance(document.get(k), str)
    )

    compiled = compile_rule(rule)
    if compiled.errors:
        first = compiled.errors[0]
        where = format_path(first.path)
        raise Skip(
            f"the converted rule is not valid: {where + ': ' if where else ''}{first.message}"
        )
    result.document = rule
    result.base = rule
    if document.get("generate") is False:
        result.document = None
        result.reason = "generate: false (used only by correlation rules)"


def _check_event_ids(context: _Context) -> None:
    mapping = context.mapping
    ids = context.event_ids
    if mapping.event_ids is not None and ids:
        read = ids & mapping.event_ids
        if not read:
            shown = ", ".join(str(i) for i in sorted(ids))
            raise Skip(f"event ids {shown} are not read by Prohori's Windows parsers")
        if read != ids:
            unread = ", ".join(str(i) for i in sorted(ids - read))
            context.notes.append(f"event ids {unread} are not read, so those parts never match")
    for sigma_field, events in mapping.unmapped_for_events.items():
        if sigma_field in context.used_fields and (not ids or ids & events):
            shown = ", ".join(str(i) for i in sorted(events))
            raise Skip(f"{sigma_field} means something else in events {shown} in Prohori's mapping")


# ---------------------------------------------------------------------- files


def to_yaml(conversion: Conversion) -> str:
    """The converted rule as a YAML file, with a header naming its source and licence."""
    if conversion.document is None:
        msg = "nothing to write: the rule was not converted"
        raise ValueError(msg)
    header = [
        f"# Converted by prohori rules import-sigma from {conversion.source}",
        f"# Sigma rule: {conversion.sigma_id or '-'}, {conversion.title}",
        "# Licensed under the Detection Rule License (DRL) 1.1:",
        f"# {DRL_URL}",
    ]
    header.extend(f"# Note: {note}" for note in conversion.notes)
    body = yaml.safe_dump(
        conversion.document,
        sort_keys=False,
        allow_unicode=True,
        width=100,
        default_flow_style=False,
    )
    text = "\n".join(_safe_comment(line) for line in header) + "\n" + body
    data, _ = load_yaml(text)
    if data != conversion.document:
        msg = "the converted rule does not read back as written"
        raise ValueError(msg)
    return text


def _safe_comment(line: str) -> str:
    return " ".join(line.replace("\r", " ").split("\n"))


def discover(paths: Iterable[Path]) -> Iterator[Path]:
    """Sigma rule files: the given files, and ``*.yml`` / ``*.yaml`` under given directories."""
    count = 0
    for path in paths:
        files = (
            sorted(
                p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
            )
            if path.is_dir()
            else [path]
        )
        for file in files:
            count += 1
            if count > MAX_FILES:
                return
            yield file


def convert_file(file: Path, source: str | None = None) -> Conversion:
    """Read and convert one Sigma rule file (its first rule; see :func:`convert_documents`)."""
    return convert_documents(file, source)[0]


@dataclass
class DeferredCorrelation:
    """A correlation rule naming rules of other files, resolved once every file is read."""

    document: Mapping[Any, Any]
    source: str
    #: The conversions of the correlation's own file, which are searched first.
    same_file: list[Conversion]


def convert_documents(
    file: Path, source: str | None = None, *, deferred: list[DeferredCorrelation] | None = None
) -> list[Conversion]:
    """Read and convert every rule of a Sigma file.

    A file may hold several YAML documents (at most :data:`MAX_DOCUMENTS`), so that a
    correlation rule and the rules it names are kept together; correlation rules are resolved
    against the other rules of the same file. With ``deferred`` (since 1.3), a correlation rule
    that names a rule of another file is appended to it instead, for
    :func:`resolve_correlations` once every file is read.
    """
    name = source or file.name
    try:
        data = file.read_bytes()
        if len(data) > MAX_RULE_BYTES:
            raise RuleLoadError(f"file larger than {MAX_RULE_BYTES} bytes")
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [Conversion(source=name, reason="cannot read the file: file is not valid UTF-8")]
    except (OSError, RuleLoadError) as exc:
        return [Conversion(source=name, reason=f"cannot read the file: {exc}")]
    parts = [part for part in _DOCUMENT_RE.split(text) if part.strip()]
    if len(parts) > MAX_DOCUMENTS:
        return [Conversion(source=name, reason=f"more than {MAX_DOCUMENTS} YAML documents")]
    documents: list[object] = []
    for part in parts or [text]:
        try:
            documents.append(load_yaml(part)[0])
        except RuleLoadError as exc:
            return [Conversion(source=name, reason=f"cannot read the file: {exc}")]
    labels = [name if len(documents) == 1 else f"{name}#{i + 1}" for i in range(len(documents))]
    results = [
        convert_rule(d, label)
        for d, label in zip(documents, labels, strict=True)
        if not (isinstance(d, Mapping) and "correlation" in d)
    ]
    for document, label in zip(documents, labels, strict=True):
        if isinstance(document, Mapping) and "correlation" in document:
            if deferred is not None and not _all_named(document, results):
                deferred.append(DeferredCorrelation(document, label, list(results)))
                continue
            results.append(convert_correlation(document, results, label))
    return results


def _referenced(document: Mapping[Any, Any]) -> list[str]:
    correlation = document.get("correlation")
    refs = correlation.get("rules") if isinstance(correlation, Mapping) else None
    refs = [refs] if isinstance(refs, str) else refs
    return [r for r in refs if isinstance(r, str)] if isinstance(refs, list) else []


def _all_named(document: Mapping[Any, Any], bases: Sequence[Conversion]) -> bool:
    """Whether every rule the correlation names is among ``bases`` (converted or not)."""
    return all(any(ref in b.names for b in bases) for ref in _referenced(document))


def _file_of(conversion: Conversion) -> str:
    return conversion.source.rsplit("#", 1)[0]


def resolve_correlations(
    deferred: Sequence[DeferredCorrelation], everything: Sequence[Conversion]
) -> list[Conversion]:
    """Convert correlation rules against the rules of every file read (since 1.3).

    A named rule is looked for in the correlation's own file first, then in the others; a name
    that rules of two or more other files carry is ambiguous, and the correlation is skipped
    with the reason rather than tied to one of them.
    """
    results: list[Conversion] = []
    for item in deferred:
        bases = list(item.same_file)
        problem = None
        for ref in _referenced(item.document):
            if any(ref in b.names for b in bases):
                continue
            found = [b for b in everything if ref in b.names and b.base is not None]
            files = sorted({_file_of(b) for b in found})
            if len(files) > 1:
                problem = f"rule {ref!r} is named in several files ({', '.join(files[:3])})"
                break
            bases.extend(found)
        if problem is not None:
            results.append(Conversion(source=item.source, reason=problem))
            continue
        results.append(convert_correlation(item.document, bases, item.source))
    return results


#: Most YAML documents one Sigma file may hold.
MAX_DOCUMENTS = 20
_DOCUMENT_RE = re.compile(r"(?m)^---[ \t\r]*$")
#: Sigma correlation conditions Prohori can express: at least (gte) or more than (gt) N.
_CORRELATION_TYPES = {"event_count", "value_count", "temporal_ordered"}


def convert_correlation(
    document: Mapping[Any, Any], bases: Sequence[Conversion], source: str = ""
) -> Conversion:
    """Convert a Sigma correlation rule whose rules are among ``bases``. Never raises."""
    result = Conversion(source=source)
    try:
        _correlate(document, bases, result)
    except Skip as exc:
        result.document = None
        result.reason = str(exc)
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        result.document = None
        result.reason = f"malformed Sigma correlation rule: {type(exc).__name__}"
    return result


def _correlate(
    document: Mapping[Any, Any], bases: Sequence[Conversion], result: Conversion
) -> None:
    correlation = document.get("correlation")
    if not isinstance(correlation, Mapping):
        raise Skip("the correlation is not a mapping")
    sigma_id = document.get("id")
    result.sigma_id = str(sigma_id)[:64] if isinstance(sigma_id, str) else None
    title = document.get("title")
    if not isinstance(title, str) or not title.strip():
        raise Skip("the rule has no title")
    result.title = " ".join(title.split())[:200]
    kind = str(correlation.get("type", ""))
    if kind == "temporal":
        raise Skip(
            "unordered temporal correlation has no Prohori equivalent (use temporal_ordered)"
        )
    if kind not in _CORRELATION_TYPES:
        raise Skip(f"correlation type {kind!r} is not supported")
    refs = correlation.get("rules")
    refs = [refs] if isinstance(refs, str) else refs
    if not isinstance(refs, list) or not refs or not all(isinstance(r, str) for r in refs):
        raise Skip("the correlation names no rules")
    found: list[Conversion] = []
    for ref in refs:
        base = next((b for b in bases if ref in b.names and b.base is not None), None)
        if base is None:
            raise Skip(f"rule {ref!r} is not among the rules read or was not converted")
        found.append(base)
    mappings = {b.mapping.name for b in found if b.mapping is not None}
    if len(mappings) != 1 or found[0].mapping is None:
        raise Skip("the correlated rules read different logsources")
    mapping = found[0].mapping
    group_by: list[str] = []
    names = correlation.get("group-by", [])
    for name in [names] if isinstance(names, str) else names:
        target = mapping.target(str(name))
        if target is None or target == "raw":
            raise Skip(f"field {name} is not mapped for {mapping.name}")
        group_by.append(target)
    window = _duration(correlation.get("timespan"))
    threshold = _threshold(correlation.get("condition"), kind)
    if kind == "temporal_ordered":
        if not group_by:
            raise Skip("a temporal_ordered correlation needs group-by")
        detection = _ordered(found, group_by, window)
    else:
        if len(found) != 1:
            raise Skip(f"{kind} over several rules is not supported (only one)")
        base_detection = dict(found[0].base["detection"])  # type: ignore[index]
        if "aggregate" in base_detection:
            raise Skip("the correlated rule already has an aggregation")
        if not group_by:
            raise Skip(f"{kind} without group-by is not supported")
        spec: dict[str, Any] = {"group_by": group_by, "window": window}
        if kind == "event_count":
            spec["count_gte"] = threshold
        else:
            field_name = _dict_value(correlation.get("condition"), "field")
            counted = mapping.target(str(field_name)) if field_name else None
            if counted is None or counted == "raw":
                raise Skip(f"value_count field {field_name!r} is not mapped for {mapping.name}")
            if threshold < 2:
                raise Skip("value_count needs a threshold of at least 2 distinct values")
            spec["distinct"] = {"field": counted, "gte": threshold}
        condition = base_detection.pop("condition")
        detection = {
            **base_detection,
            "aggregate": spec,
            "condition": f"({condition}) and aggregate",
        }
    level = str(document.get("level", found[0].base.get("severity", "medium"))).lower()  # type: ignore[union-attr]
    status = str(document.get("status", "experimental")).lower()
    if status not in _STATUS:
        raise Skip(f"status {status!r} rules are not imported")
    author = " ".join(str(document.get("author", "")).split())[:200] or None
    shown_title = f"{result.title} (Sigma, by {author})" if author else f"{result.title} (Sigma)"
    description = " ".join(str(document.get("description", "")).split())
    origin = f"Converted from the Sigma correlation rule {result.sigma_id or result.title!r}"
    references = [r for r in _text_list(document.get("references"), 31, 500) if _URL_RE.match(r)]
    rule: dict[str, Any] = {
        "id": _rule_id(result.sigma_id, result.title),
        "title": shown_title[:200],
        "status": _STATUS[status],
        "severity": _LEVEL.get(level, found[0].base.get("severity", "medium")),  # type: ignore[union-attr]
        "description": (
            f"{description} {origin}, licensed under the Detection Rule License 1.1."
        ).strip()[:4000],
    }
    if author:
        rule["author"] = author
    tags = _tags(document.get("tags"), result.notes)
    if tags:
        rule["tags"] = tags
    if mapping.logsource:
        rule["logsource"] = dict(mapping.logsource)
    rule["detection"] = detection
    rule["references"] = [*references, DRL_URL]
    result.rule_id = rule["id"]
    compiled = compile_rule(rule)
    if compiled.errors:
        first = compiled.errors[0]
        where = format_path(first.path)
        raise Skip(
            f"the converted rule is not valid: {where + ': ' if where else ''}{first.message}"
        )
    result.document = rule


def _dict_value(value: object, key: str) -> object:
    return value.get(key) if isinstance(value, Mapping) else None


def _threshold(condition: object, kind: str) -> int:
    """The count a correlation needs: ``gte: N`` or ``gt: N``."""
    if condition is None and kind == "temporal_ordered":
        return 0
    if not isinstance(condition, Mapping):
        raise Skip("the correlation has no condition")
    operators = [k for k in condition if k != "field"]
    if operators == ["gte"] and isinstance(condition["gte"], int):
        return int(condition["gte"])
    if operators == ["gt"] and isinstance(condition["gt"], int):
        return int(condition["gt"]) + 1
    raise Skip(f"correlation condition {dict(condition)!r} is not supported (only gte or gt)")


def _ordered(found: Sequence[Conversion], group_by: list[str], window: str) -> dict[str, Any]:
    """A sequence of the correlated rules' selections, in order."""
    detection: dict[str, Any] = {}
    steps = []
    for index, base in enumerate(found, start=1):
        base_detection = base.base["detection"]  # type: ignore[index]
        condition = str(base_detection["condition"]).strip()
        match = re.fullmatch(
            rf"(?:({FILTER_NAME}_*) and \()?([A-Za-z_][A-Za-z0-9_]*)\)?", condition
        )
        if match is None or (match.group(1) is None) != (not condition.endswith(")")):
            raise Skip("temporal_ordered needs rules whose condition is a single selection")
        selection = base_detection[match.group(2)]
        if match.group(1):
            extra = base_detection[match.group(1)]
            groups = selection if isinstance(selection, list) else [selection]
            selection = [{**extra, **group} for group in groups]
            if len(selection) == 1:
                selection = selection[0]
        name = f"step{index}"
        detection[name] = selection
        steps.append({"selection": name})
    detection["sequence"] = {"by": group_by, "within": window, "steps": steps}
    detection["condition"] = "sequence"
    return detection


def _source(file: Path, paths: Sequence[Path]) -> str:
    """How ``file`` is named in the results: relative to the directory given, if any."""
    base = next((p for p in paths if p.is_dir() and file.is_relative_to(p)), None)
    return file.relative_to(base).as_posix() if base else file.name


def import_rules(paths: Sequence[Path], out: Path, *, force: bool = False) -> list[Conversion]:
    """Convert every Sigma rule under ``paths`` and write the converted ones to ``out``.

    A rule whose output file exists is skipped unless ``force``; two rules with the same id
    are written once (the first).
    """
    out.mkdir(parents=True, exist_ok=True)
    results: list[Conversion] = []
    seen: dict[str, str] = {}
    deferred: list[DeferredCorrelation] = []
    found = (
        conversion
        for file in discover(paths)
        for conversion in convert_documents(file, _source(file, paths), deferred=deferred)
    )
    for conversion in found:
        results.append(conversion)
        _write(conversion, out, seen, force=force)
    # Correlation rules that name rules of other files, now that every file is read.
    for conversion in resolve_correlations(deferred, list(results)):
        results.append(conversion)
        _write(conversion, out, seen, force=force)
    return results


def _write(conversion: Conversion, out: Path, seen: dict[str, str], *, force: bool) -> None:
    """Write a converted rule to ``out``, or say in its reason why it was not written."""
    if not conversion.converted or conversion.rule_id is None:
        return
    if conversion.rule_id in seen:
        conversion.reason = f"same rule id as {seen[conversion.rule_id]}"
        conversion.document = None
        return
    target = out / f"{conversion.rule_id.lower()}.yml"
    if target.exists() and not force:
        conversion.reason = f"{target.name} exists in the output directory (use --force)"
        conversion.document = None
        return
    try:
        text = to_yaml(conversion)
    except (ValueError, RuleLoadError) as exc:
        conversion.reason = str(exc)
        conversion.document = None
        return
    target.write_text(text, encoding="utf-8", newline="\n")
    conversion.output = target
    seen[conversion.rule_id] = conversion.source
