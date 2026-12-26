# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Whether there is a newer version. Asked at most once a day, only if the user switched it on, and
only told: nothing is downloaded or installed."""

import contextlib
import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path

import httpx

from prohori.ownfolder import write_private
from prohori.version import __version__

FILE_NAME = "app.json"
LATEST = "https://api.github.com/repos/UtshaBasak/Prohori/releases/latest"
PAGE = "https://github.com/UtshaBasak/Prohori/releases/latest"
DAY = 24 * 3600.0
MAX_ANSWER = 1024 * 1024
_VERSION = re.compile(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})")


@dataclass
class Choices:
    """What the user chose in the app, and what was found last."""

    look_for_updates: bool = False
    #: Whether the user was asked about that, and answered.
    asked: bool = False
    #: Watch over copied bank and crypto addresses.
    watch_copied: bool = False
    looked: float = 0.0
    latest: str = ""


def numbers(version: str) -> tuple[int, ...]:
    """A version as numbers; empty for anything that is none, such as a release candidate."""
    found = _VERSION.fullmatch(version)
    return tuple(int(n) for n in found.groups()) if found else ()


def ask_github() -> str:
    """The tag of the newest release. Nothing about the user or the PC is sent."""
    headers = {"User-Agent": f"prohori/{__version__}", "Accept": "application/vnd.github+json"}
    answer = httpx.get(LATEST, headers=headers, timeout=10, follow_redirects=False)
    answer.raise_for_status()
    return str(json.loads(answer.content[:MAX_ANSWER])["tag_name"])


@dataclass
class Updates:
    path: Path
    ask: Callable[[], str] = ask_github
    clock: Callable[[], float] = time.time
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def choices(self) -> Choices:
        try:
            data = json.loads(self.path.read_bytes()[:MAX_ANSWER])
            return Choices(
                data["look_for_updates"] is True,
                data.get("asked") is True,
                data.get("watch_copied") is True,
                float(data["looked"]),
                str(data["latest"]),
            )
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return Choices()  # nothing chosen yet, or not readable: then nothing is asked

    def choose(self, look: bool, watch_copied: bool = False) -> None:
        with self._lock:
            kept = self.choices()
            kept.look_for_updates = look
            kept.watch_copied = watch_copied
            kept.asked = True
            write_private(self.path, json.dumps(asdict(kept)))

    def answer(self, look: bool) -> None:
        """The answer to the question on the home page; nothing else is changed."""
        self.choose(look, self.choices().watch_copied)

    def look(self) -> None:
        """Ask, if the user wants that and the last time is a day ago. Never fails: the app is
        there without an answer, too."""
        with self._lock:
            kept = self.choices()
            if not kept.look_for_updates or 0 <= self.clock() - kept.looked < DAY:
                return
            kept.looked = self.clock()
            with contextlib.suppress(httpx.HTTPError, ValueError, KeyError, TypeError):
                kept.latest = self.ask()
            try:
                write_private(self.path, json.dumps(asdict(kept)))
            except OSError:
                return

    def newer(self) -> str:
        """The newer version, or nothing."""
        kept = self.choices()
        found, own = numbers(kept.latest), numbers(__version__)
        return kept.latest.removeprefix("v") if kept.look_for_updates and found > own else ""
