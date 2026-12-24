# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The first run of a downloaded, unsigned program (step 59c, ADR-0110).

Windows marks what a browser downloads, and asks once before it runs. A person in a hurry says yes,
and many ways of starting a program do not ask at all. The service looks at each program that
starts: if it carries the mark and no signature Windows trusts, the event is tagged
(``extra.download_*``), and rule PRH-WIN-018 raises an alert.

- **Held only when the policy says so.** With a playbook for PRH-WIN-018 that does
  ``suspend_process`` in ``enforce`` mode, the program is frozen a moment after its start. Undoing
  that lets it run on.
- **One question per program.** A program is known by its content (SHA-256). It is remembered when
  you let a held one run on, or when it was alerted and the policy wanted nothing done. One that
  is held and not let go, or that should have been held and was not (it had ended already, or the
  policy asks first), is asked about again at its next start.
- **Hold first, read later.** A program padded to a gigabyte takes a while to hash, and would run on
  meanwhile. It is hashed before the hold only if a known program has the very same size.
- **What is read, and how.** The service runs as SYSTEM: only a path on a local drive that leads
  through no link is looked at, so that nobody can point it at another computer.
"""

import re
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any, Protocol

from prohori.endpoint.guard.destinations import host_of
from prohori.endpoint.os.provenance import Origin, Signature
from prohori.endpoint.policy import Action
from prohori.endpoint.response.engine import Handled, Status
from prohori.schema import Event

RECORD_KIND = "downloads"
RULE = "PRH-WIN-018"
RUN_FIELD = "download_first_run"
#: States after which a program is not asked about again.
SETTLED = frozenset({"allowed", "seen"})
#: Several sensors can report one start.
SAME_START = timedelta(minutes=2)
MAX_RECENT = 2000
MAX_KNOWN = 20_000
#: Programs shown by ``status``.
SHOWN = 100
_LOCAL = re.compile(r"[A-Za-z]:\\")
_FIELDS = ("path", "host", "signature", "size")


class Programs(Protocol):
    """Reads what is known about a program's file (:mod:`prohori.endpoint.os.provenance`)."""

    def origin(self, path: str) -> Origin | None:
        """Where a downloaded program came from; ``None`` for one that was not downloaded."""

    def signature(self, path: str) -> Signature:
        """Whether its file carries a signature Windows trusts."""

    def digest(self, path: str) -> str:
        """The SHA-256 of its content; empty when it cannot be read."""


class Downloads:
    """Which downloaded programs were started, and which of them the user let run."""

    def __init__(
        self,
        programs: Programs,
        plain: Callable[[str], bool],
        record: Callable[[dict[str, Any]], str],
        clock: Callable[[], datetime],
    ) -> None:
        self.programs = programs
        #: Whether a path leads through no link.
        self.plain = plain
        self.record = record
        self.clock = clock
        #: By SHA-256 (or by path, when the file could not be read): what is known of a program.
        self.known: OrderedDict[str, dict[str, Any]] = OrderedDict()
        #: The actions that hold a program now, by their id.
        self.held: OrderedDict[str, str] = OrderedDict()
        self._recent: OrderedDict[tuple[int | None, str], datetime] = OrderedDict()
        #: The starts tagged by :meth:`feed` that :meth:`note` has not dealt with yet.
        self._tagged: list[tuple[Event, Origin]] = []

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        """Replay the audit log."""
        for entry in records:
            data = entry.get("data")
            if entry.get("kind") == RECORD_KIND and isinstance(data, dict):
                self._apply(data, str(entry.get("time", "")))

    def _apply(self, data: dict[str, Any], time: str) -> None:
        key, state = data.get("program"), data.get("state")
        if not isinstance(key, str) or not isinstance(state, str):
            return
        before = self.known.pop(key, {})
        fields = {k: str(data[k]) for k in _FIELDS if data.get(k)}
        self.known[key] = {**before, **fields, "state": state, "time": time}
        while len(self.known) > MAX_KNOWN:
            self.known.popitem(last=False)
        action = data.get("action")
        if isinstance(action, str) and action:
            if state in {"held", "asked"}:
                self.held[action] = key
                while len(self.held) > MAX_KNOWN:
                    self.held.popitem(last=False)
            else:
                self.held.pop(action, None)

    def _write(self, data: dict[str, Any]) -> None:
        self._apply(data, self.record(data))

    # ------------------------------------------------------------------ events

    def feed(self, events: Iterable[Event]) -> list[Event]:
        return [self._judge(event) for event in events]

    def _judge(self, event: Event) -> Event:
        if event.event.action != "process.created" or event.process is None:
            return event
        path = event.process.executable
        if not path or not _LOCAL.match(path) or self._repeated(event.process.pid, path):
            return event
        try:
            origin = self.programs.origin(path) if self.plain(path) else None
            if origin is None or origin.signature is Signature.VALID:
                return event
            if self._settled(path, origin.size):
                return event
        except Exception:  # a program that cannot be looked at never stops the events
            return event
        tags = {
            RUN_FIELD: "true",
            "download_host": host_of(origin.mark.address) or "",
            "download_signature": origin.signature.value,
        }
        tagged = event.model_copy(update={"extra": {**event.extra, **tags}})
        self._tagged.append((tagged, origin))
        return tagged

    def _settled(self, path: str, size: int) -> bool:
        """Whether this very program was answered before; read only if its size says it may be."""
        same = str(size)
        if not any(e["state"] in SETTLED and e.get("size") == same for e in self.known.values()):
            return False
        return self.known.get(self.programs.digest(path), {}).get("state") in SETTLED

    def _repeated(self, pid: int | None, path: str) -> bool:
        now, key = self.clock(), (pid, path.casefold())
        last = self._recent.pop(key, None)
        self._recent[key] = now
        while len(self._recent) > MAX_RECENT:
            self._recent.popitem(last=False)
        return last is not None and now - last < SAME_START

    # ------------------------------------------------------------------ what was done

    def note(self, handled: Mapping[str, list[Handled]]) -> None:
        """Remember the programs :meth:`feed` tagged. ``handled`` is what was done about the alert
        of each, by its process id."""
        tagged, self._tagged = self._tagged, []
        for event, origin in tagged:
            if event.process is None or not event.process.executable:
                continue
            path = event.process.executable
            holds = [
                r
                for h in handled.get(str(event.process.pid), ())
                for r in h.results
                if r.action is Action.SUSPEND_PROCESS
            ]
            done = next((r.id for r in holds if r.status is Status.DONE), None)
            asked = next((r.id for r in holds if r.status is Status.PROPOSED), None)
            state = "held" if done else "asked" if asked else "missed" if holds else "seen"
            digest = self.programs.digest(path)
            if not digest and state == "seen":
                continue  # nothing to know it by at its next start
            self._write(
                {
                    "state": state,
                    "program": digest or f"unread:{path.casefold()[:400]}",
                    "path": path[:400],
                    "host": (host_of(origin.mark.address) or "")[:253],
                    "signature": origin.signature.value,
                    "size": origin.size,
                    **({"action": done or asked} if done or asked else {}),
                }
            )

    def approved(self, proposal_id: str, action_id: str) -> None:
        """The user said yes to the question whether to hold the program."""
        key = self.held.pop(proposal_id, None)
        if key is not None:
            self._write({"state": "held", "program": key, "action": action_id})

    def released(self, action_id: str) -> None:
        """The user let a held program run on: it is not asked about again. One that could not be
        read then is read now; without its content there is nothing to remember it by."""
        key = self.held.get(action_id)
        if key is None:
            return
        if key.startswith("unread:"):
            entry = self.known.get(key, {})
            self._write({"state": "released", "program": key, "action": action_id})
            digest = self.programs.digest(str(entry.get("path", "")))
            if not digest:
                return
            key = digest
            fields = {k: entry[k] for k in _FIELDS if k in entry}
            self._write({"state": "allowed", "program": key, **fields})
            return
        self._write({"state": "allowed", "program": key, "action": action_id})

    def status(self, waiting: Collection[str] = ()) -> dict[str, Any]:
        """What is known, the newest first. ``waiting``: the questions that still can be answered;
        a program whose question ended without an answer simply ran."""
        newest = list(reversed(self.known.items()))[:SHOWN]
        actions = {key: action for action, key in self.held.items()}
        over = {"state": "missed"}
        return {
            "programs": [
                {
                    "sha256": "" if key.startswith("unread:") else key,
                    **entry,
                    **(
                        over
                        if entry["state"] == "asked" and actions.get(key) not in waiting
                        else {}
                    ),
                    **({"action": actions[key]} if key in actions else {}),
                }
                for key, entry in newest
            ],
            "count": len(self.known),
        }
