# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Libraries put under honest programs, and programs that read a browser's memory (step 85a,
ADR-0164). Both come from Sysmon; what a rule cannot know is added to the event here.

- **A side-loaded library.** An honest, signed program looks for its libraries in its own folder
  first. Malware lays one there and has the honest program run it. Unsigned libraries are common,
  so only two kinds are told (``extra.side_loaded``): one that carries **the name of a library of
  Windows** and lies where any program may write, and one beside **a copy of a program of
  Windows**. On one developer's PC, of 1,937 libraries beside programs 143 had such a name, and 5
  of those were not signed: all ``vulkan-1.dll``, which many programs bring along.
- **A browser's memory** holds what is signed in and typed at the moment. Many honest programs
  open other programs to list them. Told (``extra.reads_browser``) is one that may read the memory
  and that nobody vouches for, or that runs what somebody else wrote, such as PowerShell. Whoever
  starts a program gets every right to it from Windows, so a browser's own starter is left out.
"""

import ntpath
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable
from datetime import datetime, timedelta

from prohori.endpoint.lookback.places import OPEN_PLACE
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.trust import installed
from prohori.schema import Event

SIDE_LOADED = "side_loaded"
READS_BROWSER = "reads_browser"
NAME_OF_WINDOWS = "it has the name of a library of Windows"
COPY_OF_WINDOWS = "it lies beside a copy of a program of Windows"
#: Names of Windows that programs bring along without a signature.
BROUGHT_ALONG = frozenset({"vulkan-1.dll"})
BROWSERS = frozenset({"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"})
#: Signed programs that run what somebody else wrote: their signature says nothing.
RUNNERS = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "msbuild.exe",
        "installutil.exe",
    }
)
#: The same, but tools written for them list processes all day with these rights (measured with
#: ``psutil``). A script that only asks for them is missed; one that asks for all rights is not.
LANGUAGES = frozenset({"python.exe", "pythonw.exe", "node.exe"})
LISTING = frozenset({0x410, 0x1010, 0x1410})
#: ``PROCESS_VM_READ``.
MAY_READ = 0x10
#: The same program and library, or browser, are told again after this long.
AGAIN = timedelta(minutes=10)
MAX_SEEN = 2000


class LoadWatch:
    def __init__(
        self,
        names: Callable[[], Collection[str]],
        signature: Callable[[str], Signature],
        clock: Callable[[], datetime],
        parent_of: Callable[[int], int | None] = lambda _pid: None,
    ) -> None:
        #: The libraries and programs in Windows' own folder, lower case. Read when first needed.
        self._read = names
        self._names: Collection[str] | None = None
        self.signature = signature
        self.clock = clock
        #: Who started a process that still runs.
        self._parent_of = parent_of
        self._started: OrderedDict[int, int] = OrderedDict()
        self._told: OrderedDict[tuple[int | None, str], datetime] = OrderedDict()
        self._signed: OrderedDict[str, tuple[datetime, Signature]] = OrderedDict()

    def feed(self, events: Iterable[Event]) -> list[Event]:
        return [self._judge(event) for event in events]

    def _judge(self, event: Event) -> Event:
        if event.event.action == "process.created":
            self._note_start(event)
            return event
        if event.event.action == "process.image_loaded":
            field, why = SIDE_LOADED, self._side_loaded(event)
            about = event.file.path if event.file else None
        elif event.event.action == "process.accessed":
            field, why = READS_BROWSER, self._reads_browser(event)
            about = str(event.extra.get("target_name"))
        else:
            return event
        if not why or not self._new(event, f"{field}|{about}".casefold()):
            return event
        return event.model_copy(update={"extra": {**event.extra, field: why}})

    # ------------------------------------------------------------------ libraries

    def _side_loaded(self, event: Event) -> str:
        library = (event.file.path if event.file else None) or ""
        if event.extra.get("signed") != "false" or not OPEN_PLACE.match(library):
            return ""
        name = ntpath.basename(library).lower()
        if name in self.names and name not in BROUGHT_ALONG:
            return NAME_OF_WINDOWS
        program = (event.process.executable if event.process else None) or ""
        beside = ntpath.dirname(program).lower() == ntpath.dirname(library).lower()
        if beside and ntpath.basename(program).lower() in self.names:
            return COPY_OF_WINDOWS
        return ""

    @property
    def names(self) -> Collection[str]:
        if self._names is None:
            try:
                self._names = frozenset(self._read())
            except OSError:
                return frozenset()  # tried again at the next library
        return self._names

    # ------------------------------------------------------------------ memory

    def _reads_browser(self, event: Event) -> str:
        target = str(event.extra.get("target_name") or "").lower()
        program = (event.process.executable if event.process else None) or ""
        name = ntpath.basename(program).lower()
        rights = _number(event.extra.get("granted_access"))
        if target not in BROWSERS or not program or name == target or not rights & MAY_READ:
            return ""
        if self._is_starter(event):
            return ""
        if name in RUNNERS or (name in LANGUAGES and rights not in LISTING):
            return "a program that runs what somebody else wrote"
        if name in LANGUAGES or installed(program):
            return ""
        return "" if self._signature(program) is Signature.VALID else "nobody vouches for it"

    def _note_start(self, event: Event) -> None:
        process = event.process
        parent = process.parent.pid if process is not None and process.parent is not None else None
        if process is None or process.pid is None or parent is None:
            return
        self._started[process.pid] = parent
        self._started.move_to_end(process.pid)
        while len(self._started) > MAX_SEEN:
            self._started.popitem(last=False)

    def _is_starter(self, event: Event) -> bool:
        """Whether the program opened a process it started itself."""
        source = event.process.pid if event.process is not None else None
        target = event.extra.get("target_pid")
        if source is None or not isinstance(target, int):
            return False
        return source in {self._started.get(target), self._parent_of(target)}

    def _signature(self, program: str) -> Signature:
        """Kept for a while: a program that lists processes opens dozens at once."""
        now, key = self.clock(), program.casefold()
        kept = self._signed.get(key)
        if kept is not None and now - kept[0] < AGAIN:
            return kept[1]
        found = self.signature(program)
        self._signed[key] = (now, found)
        self._signed.move_to_end(key)
        while len(self._signed) > MAX_SEEN:
            self._signed.popitem(last=False)
        return found

    def _new(self, event: Event, about: str) -> bool:
        now, key = self.clock(), (event.process.pid if event.process else None, about)
        last = self._told.get(key)
        if last is not None and now - last < AGAIN:
            return False
        self._told[key] = now
        self._told.move_to_end(key)
        while len(self._told) > MAX_SEEN:
            self._told.popitem(last=False)
        return True


def _number(value: object) -> int:
    try:
        return int(str(value), 16)
    except ValueError:
        return 0
