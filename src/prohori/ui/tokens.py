# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who may ask the lookup API, across runs: one token of the user's, and one for each browser
that was connected.

The file lies in the user's own folder and is readable by that user only. The user's token is in
it as it is, since ``prohori ui --show-token`` has to show it; of the browsers' tokens only the
hashes are kept. It is read for every request, so what is taken away counts at once.
"""

import hashlib
import json
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.ownfolder import write_private
from prohori.ui.access import new_key, same

FILE_NAME = "ui.json"
FORMAT = "prohori.ui/1"
MAX_BYTES = 256 * 1024
MAX_BROWSERS = 50
#: Extensions have origins of their own; no website can take one of these.
_CHROMIUM = re.compile(r"chrome-extension://[a-p]{32}")
_FIREFOX = re.compile(r"moz-extension://[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class TokenError(Exception):
    """The file cannot be read or written; the message says what to do."""


def is_extension(origin: str) -> bool:
    return bool(_CHROMIUM.fullmatch(origin) or _FIREFOX.fullmatch(origin))


def kind_of(origin: str) -> str:
    if origin.startswith("chrome"):
        return "Extension in Chrome, Edge or Brave"
    return "Extension in Firefox" if origin else "A program on this PC"


@dataclass(frozen=True)
class Connected:
    """A browser, or a program, that got a token by a code."""

    origin: str  # empty for a program
    since: str
    sha256: str

    @property
    def kind(self) -> str:
        return kind_of(self.origin)

    @property
    def mark(self) -> str:
        """Names it on a page; the token cannot be told from it."""
        return self.sha256[:16]


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()


@dataclass
class TokenFile:
    path: Path
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def _read(self) -> tuple[str, list[Connected]] | None:
        try:
            with self.path.open("rb") as handle:
                data = handle.read(MAX_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise TokenError(f"cannot read {self.path}: {error.strerror or error}") from None
        try:
            document: dict[str, Any] = json.loads(data[:MAX_BYTES])
            if document["format"] != FORMAT or len(str(document["token"])) < 32:
                raise ValueError
            browsers = [
                Connected(str(b["origin"]), str(b["since"]), str(b["sha256"]))
                for b in document["connected"]
            ]
        except (ValueError, KeyError, TypeError, RecursionError):
            msg = f"{self.path} is damaged; `prohori ui --forget-browsers` makes a new one"
            raise TokenError(msg) from None
        return str(document["token"]), browsers

    def _write(self, token: str, browsers: list[Connected]) -> None:
        document = {
            "format": FORMAT,
            "token": token,
            "connected": [vars(b) for b in browsers[-MAX_BROWSERS:]],
        }
        try:
            write_private(self.path, json.dumps(document, indent=2))
        except OSError as error:
            raise TokenError(f"cannot write {self.path}: {error.strerror or error}") from None

    def token(self) -> str:
        """The user's token, made when it is first asked for."""
        with self._lock:
            found = self._read()
            if found is None:
                found = (new_key(), [])
                self._write(*found)
            return found[0]

    def connected(self) -> list[Connected]:
        with self._lock:
            found = self._read()
            return found[1] if found else []

    def connect(self, origin: str) -> str:
        """A new token for ``origin``, in the place of an earlier one."""
        with self._lock:
            token, browsers = self._read() or (new_key(), [])
            fresh = new_key()
            now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
            kept = [b for b in browsers if not origin or b.origin != origin]
            self._write(token, [*kept, Connected(origin, now, _hash(fresh))])
            return fresh

    def disconnect(self, token: str) -> bool:
        """End the token of one browser or program; the user's own ends only with ``forget``."""
        with self._lock:
            found = self._read()
            if found is None:
                return False
            given = _hash(token)
            kept = [b for b in found[1] if not same(given, b.sha256)]
            if len(kept) == len(found[1]):
                return False
            self._write(found[0], kept)
            return True

    def end(self, mark: str) -> None:
        """End the connection with this :attr:`Connected.mark`."""
        with self._lock:
            found = self._read()
            if found is not None:
                self._write(found[0], [b for b in found[1] if b.mark != mark])

    def forget(self) -> int:
        """Every token ends here, the user's own too; returns how many browsers there were."""
        with self._lock:
            try:
                found = self._read()
            except TokenError:
                found = None
            self._write(new_key(), [])
            return len(found[1]) if found else 0

    def admits(self, token: str, origin: str) -> bool:
        """Whether ``token`` may ask from ``origin`` (empty: not from a page or an extension).

        A browser's token counts for its own origin only, the user's token for none.
        """
        with self._lock:
            found = self._read()
        if found is None or not token:
            return False
        if same(token, found[0]):
            return not origin
        given = _hash(token)
        return any(same(given, b.sha256) and origin in ("", b.origin) for b in found[1])


# ---------------------------------------------------------------------- the code


@dataclass
class Pairing:
    """The six digits a person carries from the page into the extension.

    One code at a time, made only when the person asks for it. It ends after five minutes, after
    it was used, or after a few wrong tries: guessing has five chances in a million.
    """

    LIFETIME = 5 * 60.0
    TRIES = 5

    clock: Callable[[], float] = time.monotonic
    _code: str = field(default="", repr=False)
    _ends: float = 0.0
    _wrong: int = 0
    _outcome: str = ""  # "", "used" or "guessed", of the last code
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def new(self) -> str:
        with self._lock:
            self._code = f"{secrets.randbelow(1_000_000):06}"
            self._ends = self.clock() + self.LIFETIME
            self._wrong = 0
            self._outcome = ""
            return self._code

    def _current(self) -> str:
        if self._code and self.clock() >= self._ends:
            self._code = ""
        return self._code

    def shown(self) -> tuple[str, int, str]:
        """The code (empty: none), how many seconds it has left, and how the last one ended."""
        with self._lock:
            code = self._current()
            return code, max(0, round(self._ends - self.clock())) if code else 0, self._outcome

    def use(self, given: str) -> bool:
        with self._lock:
            code = self._current()
            if not code:
                return False
            if same(given, code):
                self._code, self._outcome = "", "used"
                return True
            self._wrong += 1
            if self._wrong >= self.TRIES:
                self._code, self._outcome = "", "guessed"
            return False
