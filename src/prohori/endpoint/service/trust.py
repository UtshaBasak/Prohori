# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""How far a started program can be trusted, by where it came from (step 63b, ADR-0120).

Nothing is asked over the network. Four things count, each with points that are added up:

- nobody vouches for it: no signature, a broken one, or a signer Windows does not know (3);
- it lies where any program may put files, such as ``AppData`` or ``Temp`` (2);
- Windows marked it as downloaded (2);
- it has the name of one of Windows' own programs, but lies elsewhere (4).

With :data:`UNTRUSTED` points or more the event is tagged (``extra.trust``, ``trust_points``,
``trust_reasons``), once for each program and place. Only programs outside the folders of Windows
and of installed programs are looked at (``C:\\Windows\\Temp`` is): an ordinary program cannot write
there. A program that a playbook holds is asked about again at its next start, until the user lets
it run.
"""

import ntpath
import re
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from prohori.endpoint.lookback.places import OPEN_PLACE
from prohori.endpoint.os.provenance import Origin, Signature, stamp
from prohori.endpoint.policy import Action
from prohori.endpoint.response.engine import Handled, Status
from prohori.endpoint.service.downloads import RUN_FIELD, Programs
from prohori.schema import Event

RECORD_KIND = "programs"
RULES = frozenset({"PRH-WIN-019", "PRH-WIN-020"})
MAX_HELD = 1000
UNTRUSTED = 5
MAX_KNOWN = 20_000
MAX_PATH = 400
_LOCAL = re.compile(r"[A-Za-z]:\\")
_INSTALLED = re.compile(
    r"^[a-z]:\\(?:windows|program files|program files \(x86\))\\"
    r"|^/(?:usr|bin|sbin|lib(?:32|64)?|opt|snap|nix/store|var/lib/(?:flatpak|snapd))/",
    re.IGNORECASE,
)
_NOBODY = frozenset({Signature.NONE, Signature.BROKEN, Signature.UNTRUSTED})
#: Programs of Windows that malware likes to be mistaken for. They have no business elsewhere.
WINDOWS_NAMES = frozenset(
    {
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "services.exe",
        "winlogon.exe",
        "wininit.exe",
        "explorer.exe",
        "dwm.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "conhost.exe",
        "spoolsv.exe",
        "rundll32.exe",
        "dllhost.exe",
        "sihost.exe",
        "ctfmon.exe",
    }
)


def installed(path: str) -> bool:
    """Whether an ordinary program could not have put it there."""
    return _INSTALLED.match(path) is not None and OPEN_PLACE.match(path) is None


@dataclass(frozen=True)
class Trust:
    """What is known about a program, as points and the reasons for them."""

    points: int
    reasons: tuple[str, ...]
    imitates_windows: bool = False

    @property
    def untrusted(self) -> bool:
        return self.points >= UNTRUSTED


def _settled_place(path: str) -> bool:
    return _INSTALLED.match(path) is not None and OPEN_PLACE.match(path) is None


def judge(path: str, signature: Signature, origin: Origin | None) -> Trust:
    """Pure: the same facts always give the same answer."""
    found: list[tuple[int, str]] = []
    if signature in _NOBODY:
        found.append((3, f"no trusted signature ({signature.value})"))
    if OPEN_PLACE.match(path):
        found.append((2, "in a folder where any program may put files"))
    if origin is not None:
        found.append((2, "downloaded from the internet"))
    # A copy signed by Microsoft is still Microsoft's program, wherever it lies.
    imitates = (
        signature in _NOBODY
        and ntpath.basename(path).lower() in WINDOWS_NAMES
        and not _settled_place(path)
    )
    if imitates:
        found.append((4, "has the name of a program of Windows, but lies elsewhere"))
    return Trust(sum(p for p, _ in found), tuple(r for _, r in found), imitates)


class TrustWatch:
    """Judges each program the first time it starts from a place, and remembers that."""

    def __init__(
        self,
        programs: Programs,
        plain: Callable[[str], bool],
        record: Callable[[dict[str, Any]], str],
    ) -> None:
        self.programs = programs
        #: Whether a path leads through no link.
        self.plain = plain
        self.record = record
        self.known: OrderedDict[str, None] = OrderedDict()
        #: Those known because of their signature, as they were then. Another file under the same
        #: name has to show its own.
        self._signed: OrderedDict[str, tuple[int, int] | None] = OrderedDict()
        #: The actions that hold a program now, by their id.
        self.held: OrderedDict[str, dict[str, Any]] = OrderedDict()
        #: The starts tagged by :meth:`feed` that :meth:`note` has not dealt with yet, by pid.
        self._tagged: dict[str, dict[str, Any]] = {}

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for entry in records:
            data = entry.get("data")
            if entry.get("kind") == RECORD_KIND and isinstance(data, dict):
                self._remember(str(data.get("path", "")))

    def _remember(self, path: str) -> None:
        if path:
            self.known[path.casefold()] = None
        while len(self.known) > MAX_KNOWN:
            self.known.popitem(last=False)

    def _replaced(self, path: str) -> bool:
        key = path.casefold()
        return key in self._signed and stamp(path) != self._signed[key]

    def feed(self, events: Iterable[Event]) -> list[Event]:
        return [self._look(event) for event in events]

    def _look(self, event: Event) -> Event:
        if event.event.action != "process.created" or event.process is None:
            return event
        path = event.process.executable
        if not path or len(path) > MAX_PATH or not _LOCAL.match(path) or _settled_place(path):
            return event
        if path.casefold() in self.known and not self._replaced(path):
            return event
        try:
            if not self.plain(path):
                return event
            signature = self.programs.signature(path)
            if signature is Signature.UNKNOWN:
                return event  # it could not be checked now; it is looked at again next time
            if signature not in _NOBODY:  # never enough points; no need to read more
                self._remember(path)
                self._signed[path.casefold()] = stamp(path)
                while len(self._signed) > MAX_KNOWN:
                    self._signed.popitem(last=False)
                return event
            self._signed.pop(path.casefold(), None)
            trust = judge(path, signature, self.programs.origin(path))
        except Exception:  # a program that cannot be looked at never stops the events
            return event
        if not trust.untrusted:
            self._remember(path)  # not worth a line in the audit log
            return event
        if RUN_FIELD in event.extra and not trust.imitates_windows:
            return event  # PRH-WIN-018 asks about this very start already
        self._tagged[str(event.process.pid)] = {
            "path": path,
            "points": trust.points,
            "reasons": list(trust.reasons),
        }
        tags = {
            "trust": "imitation" if trust.imitates_windows else "untrusted",
            "trust_points": trust.points,
            "trust_reasons": "; ".join(trust.reasons),
        }
        return event.model_copy(update={"extra": {**event.extra, **tags}})

    # ------------------------------------------------------------------ what was done

    def note(self, handled: Mapping[str, list[Handled]]) -> None:
        """Remember the programs :meth:`feed` tagged, unless a playbook wanted them held."""
        tagged, self._tagged = self._tagged, {}
        for pid, data in tagged.items():
            holds = [
                r
                for h in handled.get(pid, ())
                for r in h.results
                if r.action is Action.SUSPEND_PROCESS
            ]
            if not holds:
                self._settle(data)
            for result in holds:
                if result.status in {Status.DONE, Status.PROPOSED}:
                    self.held[result.id] = data
            while len(self.held) > MAX_HELD:
                self.held.popitem(last=False)

    def approved(self, proposal_id: str, action_id: str) -> None:
        """The user said yes to the question whether to hold the program."""
        data = self.held.pop(proposal_id, None)
        if data is not None:
            self.held[action_id] = data

    def released(self, action_id: str) -> None:
        """The user let a held program run on: it is not asked about again at this place."""
        data = self.held.pop(action_id, None)
        if data is not None:
            self._settle(data)

    def _settle(self, data: dict[str, Any]) -> None:
        self._remember(str(data["path"]))
        self.record(data)
