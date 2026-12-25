# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Connections and names on the downloaded blocklists, and names a machine made up (step 86a,
ADR-0167).

``prohori intel update`` keeps lists of controllers of malware, stolen networks and, if asked for,
false sites. The service reads what the installing user downloaded, **downloads nothing itself**,
and looks every address and name up that a program goes to (Sysmon events 3 and 22):

- ``extra.blocklisted`` names the list and what it is about, ``extra.vouched`` says whether
  somebody vouches for the program (PRH-C2-005 and PRH-C2-006);
- ``extra.generated_name`` marks names that look made by a machine, for programs nobody vouches
  for (PRH-C2-007 counts them).

The lists lie in the user's folder, where a program of that user could change them. So they are
only ever a reason to tell something: an entry that is missing or false changes no other rule.
"""

import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.trust import installed
from prohori.intel.formats import ListType
from prohori.intel.store import IntelStore, ListMeta, Match
from prohori.schema import Event

LISTED = "blocklisted"
VOUCHED = "vouched"
GENERATED = "generated_name"
#: How often it is looked whether the lists were renewed.
EVERY = timedelta(minutes=1)
#: The same program and entry are told again after this long.
AGAIN = timedelta(hours=1)
#: Larger lists are left alone: the service holds them in memory.
MAX_BYTES = 40 * 1024 * 1024
MAX_KEPT = 5000
#: Shorter names are no evidence of anything.
SHORTEST_NAME = 9
_CONSONANTS = re.compile(r"[bcdfghjklmnpqrstvwxz]{4,}")
_SWITCHES = re.compile(r"[a-z](?=[0-9])|[0-9](?=[a-z])")
_VOWELS = frozenset("aeiouy")


def own_part(name: str) -> str:
    """The part of a name somebody had to register: ``shop`` of ``www.shop.co.uk``. What stands
    before it is often made by machines, for honest reasons."""
    parts = name.lower().rstrip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and len(parts[-2]) <= 3:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else ""


def looks_generated(name: str) -> bool:
    """Whether the registered part of ``name`` looks like letters drawn by chance. It errs towards
    no: names in many languages have few vowels, and no single name is told."""
    label = own_part(name)
    if len(label) < SHORTEST_NAME or label.startswith("xn--"):
        return False
    letters = [c for c in label if c.isalpha()]
    vowels = sum(c in _VOWELS for c in letters) / len(letters) if letters else 0.0
    longest = max(map(len, _CONSONANTS.findall(label)), default=0)
    signs = 2 * (longest >= 5) + (longest == 4)
    signs += (vowels < 0.2) + (vowels < 0.28)
    signs += 2 * (len(_SWITCHES.findall(label)) >= 4) + (len(label) >= 16)
    return signs >= 3


class ListWatch:
    def __init__(
        self,
        folder: Callable[[], Path | None],
        signature: Callable[[str], Signature],
        clock: Callable[[], datetime],
    ) -> None:
        #: Where the lists are; asked again each time, ``None`` for nowhere.
        self._folder = folder
        self.signature = signature
        self._clock = clock
        self._store: IntelStore | None = None
        self._stamp: tuple[Any, ...] = ()
        self._looked: datetime | None = None
        self._thread: threading.Thread | None = None
        self.lists: list[dict[str, Any]] = []
        self.problem = ""
        self._told: OrderedDict[tuple[str, str], datetime] = OrderedDict()
        self._known: OrderedDict[str, tuple[datetime, bool]] = OrderedDict()

    # ------------------------------------------------------------------ the lists

    def tick(self, now: datetime) -> None:
        if self._looked is not None and now - self._looked < EVERY:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._looked = now
        self._thread = threading.Thread(target=self.renew, name="prohori-lists", daemon=True)
        self._thread.start()

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def renew(self) -> None:
        """Read the lists again if they changed; reading takes up to some seconds, so no event
        waits for it: the old ones are used until the new ones are ready."""
        try:
            self._renew()
            self.problem = ""
        except Exception as error:  # a user's program can write these files: any fault is shown
            self.problem = f"{type(error).__name__}: {error}"[:200]

    def _renew(self) -> None:
        folder = self._folder()
        if folder is None or not folder.is_dir():
            self._store, self._stamp, self.lists = None, (), []
            return
        files = sorted(folder.glob("*.*"))
        if any(f.is_symlink() for f in (folder, *files)):
            msg = "the folder of the lists holds a link"
            raise OSError(msg)
        sizes = [(f.name, f.stat().st_size, f.stat().st_mtime_ns) for f in files]
        stamp = tuple(sizes)
        if stamp == self._stamp:
            return
        if sum(size for _name, size, _time in sizes) > MAX_BYTES:
            msg = f"the lists are larger than {MAX_BYTES // 2**20} MB together"
            raise OSError(msg)
        store = IntelStore(folder, monotonic=lambda: 0.0)  # it never looks at the disk again
        store.lookup_ip("192.0.2.1")
        store.lookup_domain("example.com")
        self.lists = [
            {"name": m.name, "entries": m.entries, "as_of": m.as_of.isoformat()}
            for m in store.metas()
            if isinstance(m, ListMeta) and m.type in {ListType.IP, ListType.DOMAIN}
        ]
        self._store, self._stamp = store, stamp

    def status(self) -> dict[str, Any]:
        return {"lists": self.lists, "problem": self.problem}

    # ------------------------------------------------------------------ events

    def feed(self, events: Iterable[Event]) -> list[Event]:
        return [self._judge(event) for event in events]

    def _judge(self, event: Event) -> Event:
        program = event.process.executable if event.process is not None else None
        if not program:
            return event
        more: dict[str, Any] = {}
        if event.event.action == "network.connection" and event.destination is not None:
            address = event.destination.ip
            if address is None or not address.is_global or event.extra.get("initiated") == "false":
                return event
            store = self._store
            more = self._listed(program, store.lookup_ip(str(address)) if store else [])
        elif event.event.action == "dns.query" and event.dns is not None and event.dns.question:
            name = event.dns.question
            store = self._store
            more = self._listed(program, store.lookup_domain(name) if store else [])
            if looks_generated(name) and not self._vouched(program):
                more[GENERATED] = own_part(name)
        return event.model_copy(update={"extra": {**event.extra, **more}}) if more else event

    def _listed(self, program: str, found: list[Match]) -> dict[str, Any]:
        if not found:
            return {}
        now, key = self._clock(), (program.casefold(), found[0].entry)
        last = self._told.get(key)
        if last is not None and now - last < AGAIN:
            return {}
        self._told[key] = now
        _bound(self._told)
        words = "; ".join(f"{m.meta.name}: {m.meta.category}" for m in found)
        return {LISTED: words[:300], VOUCHED: "yes" if self._vouched(program) else "no"}

    def _vouched(self, program: str) -> bool:
        if installed(program):
            return True
        now, key = self._clock(), program.casefold()
        kept = self._known.get(key)
        if kept is None or now - kept[0] >= AGAIN:
            kept = self._known[key] = (now, self.signature(program) is Signature.VALID)
            _bound(self._known)
        return kept[1]


def _bound(kept: OrderedDict[Any, Any]) -> None:
    while len(kept) > MAX_KEPT:
        kept.popitem(last=False)
