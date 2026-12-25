# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What one PC hands over: a sealed file with its security records (step 76, ADR-0146).

- **Names are replaced before anything is written.** Accounts, PCs and email addresses become code
  words made with the team's key, so the same account has the same word on every PC and nobody
  without the key can test a guess. Known passwords and keys are taken out of command lines. The
  original log lines are left out.
- **Signed** with the team's key, with the hash of every part: a changed or foreign bundle is
  refused.
- **Encrypted** (AES-256-GCM) with the team's key, unless the user says otherwise.

The key is a file the team shares by hand, for example on a USB stick.
"""

import base64
import hashlib
import hmac
import io
import json
import os
import re
import zipfile
import zlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from prohori.endpoint.guard import dlp
from prohori.incidents.grouping import SHARED_PRINCIPALS
from prohori.schema import Event
from prohori.version import __version__

FORMAT = "prohori.team-bundle/1"
KEY_PREFIX = "prohori-team-key-1:"
MAGIC = b"PROHORI-TEAM-1\n"
SUFFIX = ".prohori"
MANIFEST, SIGNATURE, EVENTS, FINDINGS = (
    "manifest.json",
    "manifest.sig",
    "events.jsonl",
    "findings.json",
)
PARTS = (EVENTS, FINDINGS)
#: Limits for a bundle somebody else made.
MAX_FILE = 256 * 1024 * 1024
MAX_PART = 512 * 1024 * 1024
#: The list of contents and its signature.
MAX_SIGNED = 1024 * 1024
MAX_EVENTS = 1_000_000
#: Accounts every Windows, Linux or Mac has; they name nobody, and rules look for them.
_EVERYBODY = SHARED_PRINCIPALS | {
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "users",
    "administrators",
    "everyone",
    "-",
    "root",
    "nobody",
    "daemon",
    "www-data",
    "sshd",
    "wheel",
    "sudo",
    "staff",
}
_COMMON_SID = re.compile(r"S-1-(?:[0-4]|5-(?:\d{1,2}|32-\d+))(?:-0)?$", re.IGNORECASE)
_SID = re.compile(r"S-1-5-21(?:-\d{1,10}){3,}")
_EMAIL = re.compile(r"[\w.%+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+")
#: A name with a blank in it is only sure when the path goes on.
_HOME = re.compile(
    r"[\\/](?:Users|home)[\\/]([^\\/\"':*?<>|\r\n]{1,64}(?=[\\/])|[^\\/\"':*?<>|\s]+)",
    re.IGNORECASE,
)
_NOBODYS_HOME = frozenset({"public", "default", "all", "default user", "all users"})
#: Extra fields that name an account or a PC.
_ACCOUNT_KEYS = re.compile(r"(?:^|_)(?:user|account|member|owner|subject)(?:_name)?$")
_PC_KEYS = frozenset({"workstation", "computer", "target_server"})


class BundleError(ValueError):
    """A bundle or key that cannot be used; the message says why."""


class MissingTeamExtraError(ImportError):
    """The ``team`` extra, which brings the encryption, is not installed."""


# ---------------------------------------------------------------- the team's key


@dataclass(frozen=True)
class TeamKey:
    secret: bytes = field(repr=False)

    def _part(self, use: str) -> bytes:
        return hmac.new(self.secret, f"prohori team {use}".encode(), hashlib.sha256).digest()

    def sign(self, data: bytes) -> str:
        return hmac.new(self._part("sign"), data, hashlib.sha256).hexdigest()

    def word(self, kind: str, value: str) -> str:
        text = f"{kind}\x1f{value.casefold()}".encode()
        digest = hmac.new(self._part("names"), text, hashlib.sha256).hexdigest()
        return f"{kind}-{digest[:10]}"  # also valid as the name of a PC and in a path

    def cipher(self) -> Any:  # noqa: ANN401 - from an optional package
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as error:
            msg = "encryption needs the team extra: pip install 'prohori[team]'"
            raise MissingTeamExtraError(msg) from error
        return AESGCM(self._part("encrypt"))


def new_key() -> str:
    return KEY_PREFIX + base64.b64encode(os.urandom(32)).decode("ascii")


def read_key(path: Path) -> TeamKey:
    try:
        with path.open("rb") as file:
            text = file.read(200).decode("ascii", "replace").strip()
    except OSError as error:
        msg = f"the key file cannot be read ({error.strerror})"
        raise BundleError(msg) from None
    try:
        secret = base64.b64decode(text.removeprefix(KEY_PREFIX), validate=True)
    except ValueError:
        secret = b""
    if not text.startswith(KEY_PREFIX) or len(secret) != 32:
        msg = "this is not a team key made by `prohori team new-key`"
        raise BundleError(msg)
    return TeamKey(secret)


# ---------------------------------------------------------------- names


class Names:
    """Replaces accounts, PCs and email addresses by code words, and keeps the numbers."""

    def __init__(self, key: TeamKey) -> None:
        self.key = key
        self.words: dict[str, str] = {}
        #: Names somebody only tried to sign in with.
        self.claimed: set[str] = set()

    def learn(self, kind: str, value: object) -> None:
        name = str(value or "").strip()
        # ``PC01\amina`` names both.
        domain, _, account = name.rpartition("\\")
        if domain and kind == "user":
            self.learn("pc", domain)
            name = account
        folded = name.casefold()
        if len(name) < 2 or folded in _EVERYBODY or _COMMON_SID.match(name) or name.isdigit():
            return
        if folded in {"nt authority", "nt service", "builtin", "workgroup", "window manager"}:
            return
        # A PC's own account ends in ``$``; grouping knows it by that.
        plain, dollar = (name[:-1], "$") if name.endswith("$") else (name, "")
        if dollar:
            self.words.setdefault(folded, self.key.word("pc", plain) + dollar)
            kind, folded = "pc", plain.casefold()
            if not folded:
                return
        self.words.setdefault(folded, self.key.word(kind, folded))

    def learn_event(self, event: Event) -> None:
        self.learn("pc", event.host)
        if claimed(event):
            # Whoever tries to sign in chooses this name. Learned like the others, "powershell"
            # would be replaced in every command line, and the rules would miss them.
            if event.user.name:
                self.claimed.add(event.user.name)
        else:
            self.learn("user", event.user.name)
        for value in (event.user.id, event.user.email_hash):
            self.learn("user", value)
        for key, extra in event.extra.items():
            if _ACCOUNT_KEYS.search(key):
                self.learn("user", extra)
            elif key in _PC_KEYS:
                self.learn("pc", extra)
        self.learn_texts(event.model_dump(mode="json", exclude={"raw"}))

    def learn_texts(self, value: object) -> None:
        """The names in paths, the numbers of accounts and the addresses in any text."""
        for text in _strings(value):
            for match in _SID.finditer(text):
                self.learn("user", match.group())
            for match in _EMAIL.finditer(text):
                self.learn("email", match.group())
            for match in _HOME.finditer(text):
                if match.group(1).casefold() not in _NOBODYS_HOME:
                    self.learn("user", match.group(1))

    def for_claimed(self) -> "Names":
        """Also with the names that were only tried, for the events of those tries."""
        both = Names(self.key)
        both.words = dict(self.words)
        for name in sorted(self.claimed):
            both.learn("user", name)
        return both

    def replacer(self) -> Callable[[str], str]:
        if not self.words:
            return dlp.redact
        longest = sorted(self.words, key=lambda word: (-len(word), word))
        # Also inside ``amina-notes.docx`` and ``amina_pc``; not inside a longer word.
        pattern = re.compile(
            r"(?<![^\W_])(?:" + "|".join(map(re.escape, longest)) + r")(?![^\W_])", re.IGNORECASE
        )

        def replace(text: str) -> str:
            return pattern.sub(lambda m: self.words[m.group().casefold()], dlp.redact(text))

        return replace


def claimed(event: Event) -> bool:
    """Whether nobody has shown that the account of this event is theirs."""
    return event.event.category == "authentication" and event.event.outcome != "success"


def _strings(value: object) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for part in value.values():
            yield from _strings(part)
    elif isinstance(value, list | tuple):
        for part in value:
            yield from _strings(part)


def _walk(value: Any, change: Callable[[str], str]) -> Any:  # noqa: ANN401 - JSON
    if isinstance(value, str):
        return change(value)
    if isinstance(value, Mapping):
        return {key: _walk(part, change) for key, part in value.items()}
    if isinstance(value, list | tuple):
        return [_walk(part, change) for part in value]
    return value


#: What tells the kind of an event: never a name, and rules compare it.
_KEPT = ("timestamp", "log_source", "event")


def _private(event: Event, pc: str, change: Callable[[str], str]) -> dict[str, Any]:
    data = event.model_dump(mode="json")
    kept = {key: data.pop(key) for key in _KEPT}
    data = _walk(data, change)
    identity = hashlib.sha256(f"{pc}\x1f{event.id}".encode()).hexdigest()
    return {**data, **kept, "id": f"evt-{identity[:24]}", "host": pc, "raw": "[left out]"}


# ---------------------------------------------------------------- making one


@dataclass(frozen=True)
class Records:
    """What was read on this PC."""

    host: str
    since: datetime
    until: datetime
    events: list[Event]
    #: What :mod:`prohori.endpoint.lookback` found, as JSON values.
    findings: list[dict[str, Any]]
    #: Each log with its state and oldest record.
    logs: list[dict[str, Any]]


def seal(
    records: Records, key: TeamKey, *, made: datetime, label: str = "", encrypt: bool = True
) -> bytes:
    """The bundle's bytes. ``label`` is a name the user chose for this PC, shown as it is."""
    cipher = key.cipher() if encrypt else None  # said before the work is done
    names = Names(key)
    names.learn("pc", records.host)
    for event in records.events:
        names.learn_event(event)
    names.learn_texts(records.findings)
    names.learn_texts(records.logs)
    change, tried = names.replacer(), names.for_claimed().replacer()
    pc = names.words.get(records.host.casefold(), key.word("pc", records.host))
    # Read back as an event, so that a bundle never holds what cannot be opened.
    lines = (
        Event.model_validate(
            _private(event, pc, tried if claimed(event) else change)
        ).model_dump_json()
        for event in records.events
    )
    parts = {
        EVENTS: "".join(f"{line}\n" for line in lines).encode("utf-8"),
        FINDINGS: json.dumps(_walk(records.findings, tried), indent=1).encode("utf-8"),
    }
    manifest = {
        "format": FORMAT,
        "prohori": __version__,
        "made": made.isoformat(),
        "pc": pc,
        "label": label,
        "since": records.since.isoformat(),
        "until": records.until.isoformat(),
        "events": len(records.events),
        "names_replaced": len(names.words),
        "logs": _walk(records.logs, tried),
        "files": {
            name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
            for name, data in parts.items()
        },
    }
    signed = json.dumps(manifest, indent=1).encode("utf-8")
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr(MANIFEST, signed)
        bundle.writestr(SIGNATURE, key.sign(signed))
        for name, data in parts.items():
            bundle.writestr(name, data)
    if cipher is None:
        return packed.getvalue()
    nonce = os.urandom(12)
    return MAGIC + nonce + bytes(cipher.encrypt(nonce, packed.getvalue(), MAGIC))


# ---------------------------------------------------------------- opening one


@dataclass(frozen=True)
class Bundle:
    name: str
    sha256: str
    size: int
    encrypted: bool
    manifest: dict[str, Any]
    events: list[Event]
    findings: list[dict[str, Any]]

    @property
    def pc(self) -> str:
        return str(self.manifest["pc"])

    @property
    def shown(self) -> str:
        """The label the user gave the PC, or its code word."""
        return str(self.manifest.get("label") or self.pc)[:60]


def open_bundle(path: Path, key: TeamKey) -> Bundle:
    """Read a bundle and check it. Raises :class:`BundleError` for anything not made with this key
    or changed since; nothing of it is used then."""
    try:
        if path.stat().st_size > MAX_FILE:
            msg = "it is too large"
            raise BundleError(msg)
        raw = path.read_bytes()
    except OSError as error:
        msg = f"it cannot be read ({error.strerror})"
        raise BundleError(msg) from None
    encrypted = raw.startswith(MAGIC)
    packed = _decrypt(raw, key) if encrypted else raw
    parts = _unpack(packed, key)
    signed = parts[MANIFEST]
    try:
        manifest = json.loads(signed)
        if manifest["format"] != FORMAT:
            msg = "it was made by another version of Prohori"
            raise BundleError(msg)
        for name in PARTS:
            if manifest["files"][name]["sha256"] != hashlib.sha256(parts[name]).hexdigest():
                msg = f"{name} was changed"
                raise BundleError(msg)
        for when in ("since", "until", "made"):
            datetime.fromisoformat(manifest[when])
        lines = parts[EVENTS].decode("utf-8").splitlines()
        if len(lines) > MAX_EVENTS:
            msg = "it holds too many events"
            raise BundleError(msg)
        events = [Event.model_validate_json(line) for line in lines]
        findings = json.loads(parts[FINDINGS])
    except (KeyError, TypeError, ValidationError, UnicodeDecodeError, json.JSONDecodeError):
        msg = "its content is damaged"
        raise BundleError(msg) from None
    digest = hashlib.sha256(raw).hexdigest()
    return Bundle(path.name, digest, len(raw), encrypted, manifest, events, findings)


def _decrypt(raw: bytes, key: TeamKey) -> bytes:
    cipher = key.cipher()  # says so when the extra is missing
    from cryptography.exceptions import InvalidTag

    start = len(MAGIC)
    try:
        return bytes(cipher.decrypt(raw[start : start + 12], raw[start + 12 :], MAGIC))
    except (InvalidTag, ValueError):
        msg = "it was made with another key, or changed"
        raise BundleError(msg) from None


def _part(bundle: zipfile.ZipFile, name: str, limit: int) -> bytes:
    with bundle.open(name) as part:
        data = part.read(limit + 1)
    if len(data) > limit:
        msg = "it is too large"
        raise BundleError(msg)
    return data


def _unpack(packed: bytes, key: TeamKey) -> dict[str, bytes]:
    """The parts, of which nothing large is unpacked before the signature was compared."""
    wanted = {MANIFEST, SIGNATURE, *PARTS}
    try:
        with zipfile.ZipFile(io.BytesIO(packed)) as bundle:
            listed = {info.filename: info.file_size for info in bundle.infolist()}
            if set(listed) != wanted or len(bundle.infolist()) != len(wanted):
                msg = "this is not a team bundle"
                raise BundleError(msg)
            if any(size > MAX_PART for size in listed.values()):
                msg = "it is too large"
                raise BundleError(msg)
            found = {name: _part(bundle, name, MAX_SIGNED) for name in (MANIFEST, SIGNATURE)}
            if not hmac.compare_digest(key.sign(found[MANIFEST]).encode("ascii"), found[SIGNATURE]):
                msg = "it was made with another key, or changed"
                raise BundleError(msg)
            return found | {name: _part(bundle, name, MAX_PART) for name in PARTS}
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error):
        msg = "this is not a team bundle"
        raise BundleError(msg) from None
