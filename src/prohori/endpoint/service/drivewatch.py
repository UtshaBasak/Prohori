# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs that come from a stick or a disk image, and those that go onto one (step 85b,
ADR-0165). What a rule cannot know, namely what kind of drive a letter is, is added to the event:

- ``extra.from_drive``: a program nobody vouches for was started from a stick, card, USB disk or
  mounted image, or a script on one was started with a program of Windows (PRH-SPREAD-006).
  Signed programs, such as the installer of a printer, are not told;
- ``extra.onto_drive``: a program nobody vouches for, or a script, put a program onto a stick
  (PRH-SPREAD-007, needs Sysmon). That is how such malware travels. Copies made in Explorer or in
  a terminal are not told.

Images that were mounted when the service started belong to the PC, such as a drive for
developers that Windows keeps in a file.
"""

import contextlib
import re
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta
from typing import Protocol

from prohori.endpoint.drives import WORDS, DriveKind
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.pathstyle import basename
from prohori.endpoint.service.loadwatch import RUNNERS
from prohori.endpoint.service.trust import installed
from prohori.schema import Event

FROM_DRIVE = "from_drive"
ONTO_DRIVE = "onto_drive"
PROGRAMS = frozenset(
    {
        "exe",
        "scr",
        "com",
        "dll",
        "bat",
        "cmd",
        "ps1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "hta",
        "lnk",
    }
)
#: People copy files with these.
COPIES = frozenset({"powershell.exe", "pwsh.exe"})
#: Programs of Windows that run a script or a library somebody names.
STARTERS = RUNNERS | {"cmd.exe"}
_LETTER = re.compile(r"(?<![a-z0-9])([a-z]):[\\/]", re.IGNORECASE)
#: One program is told once in this time.
AGAIN = timedelta(minutes=10)
MAX_TOLD = 1000


class DriveReader(Protocol):
    """Asks Windows about the drives (:mod:`prohori.endpoint.drives`)."""

    def letters(self) -> int:
        """The letters in use, one bit each."""

    def read(self) -> Mapping[str, DriveKind]:
        """The sticks and images, by letter."""


class DriveWatch:
    def __init__(
        self,
        letters: Callable[[], int],
        read: Callable[[], Mapping[str, DriveKind]],
        signature: Callable[[str], Signature],
        clock: Callable[[], datetime],
    ) -> None:
        self._letters = letters
        self._read = read
        self.signature = signature
        self._clock = clock
        self._used: int | None = None
        self._own: frozenset[str] = frozenset()
        self.drives: dict[str, DriveKind] = {}
        self._told: OrderedDict[str, datetime] = OrderedDict()

    def look(self) -> None:
        """Ask again what the drives are, if a letter came or went."""
        used = self._letters()
        if used == self._used:
            return
        found = dict(self._read())
        if self._used is None:
            self._own = frozenset(k for k, kind in found.items() if kind is DriveKind.IMAGE)
        # A letter that went and came again is a new image.
        self._own &= found.keys()
        self.drives = {k: kind for k, kind in found.items() if k not in self._own}
        self._used = used

    def feed(self, events: Iterable[Event]) -> list[Event]:
        events = list(events)
        if any(e.event.action in {"process.created", "file.created"} for e in events):
            with contextlib.suppress(OSError):  # tried again at the next program
                self.look()
        return [self._judge(event) for event in events] if self.drives else events

    def _judge(self, event: Event) -> Event:
        process = event.process
        if process is None or not process.executable:
            return event
        program = process.executable
        if event.event.action == "process.created":
            field, kind = FROM_DRIVE, self._from(program, process.command_line or "")
            about = f"{program}|{process.command_line}"
        elif event.event.action == "file.created" and event.file is not None:
            field, kind = ONTO_DRIVE, self._onto(program, event.file.path or "")
            about = program
        else:
            return event
        if kind is None or not self._new(f"{field}|{about}".casefold()):
            return event
        return event.model_copy(update={"extra": {**event.extra, field: WORDS[kind]}})

    def _kind(self, path: str) -> DriveKind | None:
        return self.drives.get(path[:1].upper()) if path[1:2] == ":" else None

    def _from(self, program: str, command: str) -> DriveKind | None:
        kind = self._kind(program)
        if kind is not None:
            return kind if self.signature(program) is not Signature.VALID else None
        if basename(program).casefold() not in STARTERS:
            return None
        named = (self.drives.get(letter.upper()) for letter in _LETTER.findall(command))
        return next((found for found in named if found is not None), None)

    def _onto(self, program: str, path: str) -> DriveKind | None:
        kind = self._kind(path)
        ending = basename(path).rpartition(".")[2].casefold()
        if kind is not DriveKind.STICK or ending not in PROGRAMS:
            return None
        name = basename(program).casefold()
        if name in RUNNERS - COPIES:
            return kind
        if name in COPIES or installed(program) or self.signature(program) is Signature.VALID:
            return None
        return kind

    def _new(self, about: str) -> bool:
        now = self._clock()
        last = self._told.get(about)
        if last is not None and now - last < AGAIN:
            return False
        self._told[about] = now
        self._told.move_to_end(about)
        while len(self._told) > MAX_TOLD:
            self._told.popitem(last=False)
        return True
