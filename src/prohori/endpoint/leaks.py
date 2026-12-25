# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Is this password known from a leak (step 88b, ADR-0173)?

Attackers try the passwords of earlier break-ins first. The free service *Pwned Passwords* knows
more than a billion of them and can be asked without telling it anything: it gets the first five
characters of the password's SHA-1 fingerprint, and answers with all endings it knows for them,
several hundred. Whether the right one is among them is seen here. The service asks for SHA-1; it
protects nothing in this place, since the password itself is never stored or sent.
"""

import csv
import hashlib
import io
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

SERVICE = "https://api.pwnedpasswords.com/range/"
#: The service then adds made-up endings, so that the size of its answer says nothing either.
HEADERS = {"Add-Padding": "true"}
MAX_ANSWER = 2 * 1024 * 1024
MAX_LIST = 5000
SHORT = 12
_KEYS = "qwertyuiop asdfghjkl zxcvbnm 1234567890 qwertzuiop azertyuiop abcdefghijklmnopqrstuvwxyz"
#: Among the most used of the world; whoever has one of these needs no service to tell.
_COMMON = frozenset(
    [
        "123456",
        "123456789",
        "12345678",
        "password",
        "qwerty",
        "111111",
        "12345",
        "1234567",
        "123123",
        "abc123",
        "1234567890",
        "password1",
        "iloveyou",
        "000000",
        "1q2w3e4r",
        "qwerty123",
        "admin",
        "letmein",
        "welcome",
        "monkey",
        "dragon",
        "football",
        "sunshine",
        "princess",
        "master",
        "shadow",
        "superman",
        "passw0rd",
        "bangladesh",
    ]
)

#: (the five characters) -> the service's answer; raises ``OSError`` or a download error.
Ask = Callable[[str], str]


@dataclass(frozen=True)
class Entry:
    """One line of a list that a browser or password program wrote out."""

    site: str
    value: str


def fingerprint(value: str) -> tuple[str, str]:
    """The five characters that are sent, and the rest that stays here."""
    digest = hashlib.sha1(value.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def times_in(answer: str, rest: str) -> int:
    """How often the service saw it. Made-up endings carry the number 0."""
    for line in answer.splitlines():
        ending, _, count = line.strip().partition(":")
        if ending.upper() == rest:
            return int(count) if count.strip().isdigit() else 0
    return 0


def times_seen(values: Iterable[str], ask: Ask) -> dict[str, int]:
    """How often each was seen in leaks. Each five characters are asked about once."""
    marks = {value: fingerprint(value) for value in dict.fromkeys(values) if value}
    answers = {start: ask(start) for start in sorted({start for start, _rest in marks.values()})}
    return {value: times_in(answers[start], rest) for value, (start, rest) in marks.items()}


def weaknesses(value: str) -> list[str]:
    """What is weak about it, seen without asking anybody."""
    lower, found = value.lower(), []
    if lower in _COMMON or lower.rstrip("0123456789!@#$.") in _COMMON:
        found.append("it is one of the most used of all")
    if len(value) < SHORT:
        found.append(f"it has {len(value)} characters; {SHORT} are the least today")
    if value and len(set(lower)) <= max(3, len(value) // 4):
        found.append("it repeats a few characters")
    if any(_runs_along(lower, row) for row in _KEYS.split()):
        found.append("it runs along the keyboard or the alphabet")
    return found


def _runs_along(text: str, row: str) -> bool:
    return any(text[i : i + 5] in row or text[i : i + 5] in row[::-1] for i in range(len(text) - 4))


def read_list(text: str) -> list[Entry]:
    """The sites and passwords of a list from Chrome, Edge, Firefox, Bitwarden, KeePass and the
    like. Raises ``ValueError`` when it holds no column for passwords, or cannot be read."""
    try:
        return _read_list(text)
    except csv.Error as error:
        msg = f"it cannot be read as a list ({error})"
        raise ValueError(msg) from None


def _read_list(text: str) -> list[Entry]:
    rows = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    names = {name.strip().lower(): name for name in rows.fieldnames or [] if name}
    column = next((names[n] for n in ("password", "login_password") if n in names), None)
    if column is None:
        msg = "it has no column named password; is it a list your browser wrote out?"
        raise ValueError(msg)
    where = [names[n] for n in ("url", "login_uri", "website", "name", "title") if n in names]
    found = []
    for number, row in enumerate(rows, start=2):
        value = row.get(column) or ""
        site = next((str(row[n]) for n in where if row.get(n)), f"line {number}")
        if value:
            found.append(Entry(_host(site), value))
        if len(found) >= MAX_LIST:
            break
    return found


def _host(site: str) -> str:
    match = re.match(r"[a-z][a-z0-9+.-]*://(?:[^/@]*@)?([^/:?#]+)", site, re.IGNORECASE)
    return (match.group(1) if match else site)[:120]
