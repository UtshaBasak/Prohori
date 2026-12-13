# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Passwords, keys and tokens written in plain text in an agent's configuration (step 51a).

A value is reported when either:

- the guard's secret scanner (:mod:`prohori.endpoint.guard.dlp`) knows its shape (a GitHub
  token, an OpenAI key ...), wherever it stands; or
- it stands under a name that says it is secret (``GITHUB_TOKEN``, ``apiKey``,
  ``Authorization``, an ``--api-key`` argument), looks random, and is not a reference to
  somewhere else: ``${VAR}``, ``$VAR``, ``%VAR%``, ``${env:VAR}``, ``${input:id}``, an
  environment variable's name, a placeholder.

Only where it is and what kind it is are kept; the value itself never leaves this module.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from prohori.endpoint.guard import dlp

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
#: A name holding one of these words is a secret's name ...
_SECRET_WORDS = frozenset(
    {
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "credential",
        "credentials",
        "bearer",
        "authorization",
        "apikey",
        "auth",
        "passphrase",
    }
)
#: ... and so is one ending in "key" (``API_KEY``, ``stripeKey``) ...
#: ... unless it also holds one of these: ``MAX_TOKENS``, ``apiKeyHelper``, ``TOKEN_URL``.
_NOT_SECRET_WORDS = frozenset(
    {
        "max",
        "count",
        "limit",
        "budget",
        "length",
        "url",
        "uri",
        "endpoint",
        "file",
        "path",
        "helper",
        "type",
        "mode",
        "header",
        "name",
        "id",
        "env",
        "var",
        "enabled",
        "enable",
        "timeout",
        "expiry",
        "expires",
        "tokens",
        "prefix",
        "store",
        "storage",
        "source",
        "command",
        "provider",
        "method",
        "keys",
    }
)
_REFERENCE = re.compile(
    r"\$\{[^}]*\}|^\$[A-Za-z_]\w*$|%[A-Za-z_]\w*%|\{env:[^}]*\}|^env:|^op://|^keychain:|"
    r"^[A-Z][A-Z0-9_]{2,}$"
)
#: A path or a web address, not a secret (a password in a URL is found by its shape).
_PLACE = re.compile(r"(?i)^(?:[a-z]:[\\/]|[/\\~.]|[a-z][a-z0-9+.-]*://)")
_SCHEME = re.compile(r"(?i)^(?:bearer|basic|token|apikey)\s+")
_SECRET_OPTION = re.compile(
    r"^--?[\w-]*(?:key|token|secret|password|passwd|auth|credential)[\w-]*$", re.I
)
_ASSIGNMENT = re.compile(r"^[A-Za-z_][\w.-]*$")
MIN_LENGTH = 12
MIN_PASSWORD_LENGTH = 6
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "passphrase"})
MIN_ENTROPY = 3.0


@dataclass(frozen=True)
class Secret:
    #: Where it is: ``mcpServers.github.env.GITHUB_TOKEN``.
    where: str
    #: What kind, in plain words ("a GitHub token").
    words: str
    #: Its kind's short name (``github-token``), for ``[REDACTED:kind]``.
    kind: str


def secret_name(name: str) -> bool:
    """Whether a setting's name says it holds a secret (``GITHUB_TOKEN``, ``apiKey``)."""
    words = [w.casefold() for w in _WORDS.findall(name)]
    if not words or _NOT_SECRET_WORDS.intersection(words):
        return False
    return bool(_SECRET_WORDS.intersection(words)) or words[-1] == "key"


def _by_name(name: str, value: str) -> bool:
    if not secret_name(name):
        return False
    value = _SCHEME.sub("", value.strip())
    if any(c.isspace() for c in value) or _PLACE.match(value):
        return False
    if _REFERENCE.search(value) or dlp._PLACEHOLDER.search(value):
        return False
    if _PASSWORD_WORDS.intersection(w.casefold() for w in _WORDS.findall(name)):
        return (
            len(value) >= MIN_PASSWORD_LENGTH
        )  # people choose passwords; they need not look random
    return len(value) >= MIN_LENGTH and dlp.entropy(value) >= MIN_ENTROPY


def _check(where: str, name: str, value: str) -> Secret | None:
    known = [h for h in dlp.find_secrets(value) if h.kind != "generic-secret"]
    if known:
        return Secret(where, known[0].words, known[0].kind)
    if _by_name(name, value):
        return Secret(where, "a password or key", "secret")
    return None


def _walk(node: object, where: str, name: str) -> Iterator[Secret]:
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{where}.{key}" if where else str(key)
            yield from _walk(value, path, str(key))
    elif isinstance(node, list):
        hidden_next = False
        for index, item in enumerate(node[:1000]):
            path = f"{where}[{index}]"
            if isinstance(item, str) and hidden_next:
                found = _check(path, "--secret", item)
                if found:
                    yield found
                hidden_next = False
                continue
            if isinstance(item, str):
                option, has_value, value = item.partition("=")
                if has_value and _ASSIGNMENT.match(option):  # set-env: ["NAME=value"]
                    found = _check(path, option, value) or _check(path, name, value)
                    if found:
                        yield found
                    continue
                if _SECRET_OPTION.match(option):
                    if has_value:
                        found = _check(path, option, value)
                        if found:
                            yield found
                    else:
                        hidden_next = True
                    continue
            yield from _walk(item, path, name)
    elif isinstance(node, str):
        found = _check(where, name, node)
        if found:
            yield found


def find(document: Any, where: str = "") -> list[Secret]:  # noqa: ANN401 - parsed config
    """The secrets written in a parsed configuration document, by where they are."""
    return list(_walk(document, where, ""))[:100]
