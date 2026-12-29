# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Messages on the screen of the signed-in user (step 80a, ADR-0154).

A frozen program is of no use to somebody who does not know why it froze, and a question nobody
sees is not answered. So the service shows a window (a notification on Linux) when it

- did something: froze a program, blocked an address, put a file aside,
- wants to do something and asks (``mode: ask``),
- or raised an alert of the severity the policy names (default: critical), and did nothing.

**One window at a time.** What happens while a window is open waits for the next one, which sums
it up; at most ``per_hour`` windows open in an hour. A window nobody closes is replaced after a few
minutes by one with what is new, so nothing is lost while the user is away.

**A message only tells.** It has one button, closing it answers nothing, and it says that Prohori
never asks for a password: malware can draw a window too, and a window that could say "yes" would
be worth clicking for it. Names of programs and files come from the attacker, so they are one line,
short, and without control characters.

:meth:`Teller.alert` only puts a note into a list: it is called with the core's lock
held. Showing happens on a thread of its own.
"""

import ipaddress
import re
import threading
from collections import deque
from collections.abc import Callable, Container, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from prohori.endpoint.policy import Action
from prohori.endpoint.policy.model import MessageSettings
from prohori.endpoint.response.engine import Handled, Result, Status
from prohori.parsers import sanitize
from prohori.schema import Alert, Severity

TITLE = "Prohori"
#: How long a window stays before what is new is added to it.
WINDOW_SECONDS = 300
#: How often it is tried again when nobody is signed in or no window can be opened.
RETRY_SECONDS = 30.0
#: Notes kept while nobody looks; the oldest go first.
MAX_NOTES = 50
#: Notes older than this are dropped: `prohori summary` still counts them.
NOTE_LIFE = timedelta(hours=24)
#: The same alert about the same program is told once in this time.
SAME_ALERT = timedelta(hours=1)
MAX_TOLD = 1000
#: Notes written out in one window; the rest are counted.
WRITTEN_OUT = 3
MAX_NAME = 60
HOUR = timedelta(hours=1)
FOOTER = "This window only informs you. Prohori never asks for a password."
REMOTE_FOOTER = "This message only informs you. Prohori never asks for a password."
HIDDEN = "(address left out)"

#: What Prohori did, as ``{} name``. An action that is missing here is not told.
DONE_WORDS = {
    Action.SUSPEND_PROCESS: "froze a program",
    Action.SUSPEND_PROCESS_TREE: "froze a program and what belongs to it",
    Action.KILL_PROCESS: "ended a program",
    Action.LOWER_PRIORITY: "slowed a program down",
    Action.BLOCK_PROCESS_NETWORK: "cut a program off the network",
    Action.BLOCK_ADDRESS: "blocked an address",
    Action.QUARANTINE_FILE: "put a file aside",
    Action.DISABLE_PERSISTENCE: "switched off something that starts by itself",
    Action.ISOLATE_HOST: "cut this PC off the network",
    Action.LOCK_SCREEN: "locked the screen",
    Action.SUSPEND_AGENT_TREE: "froze an AI agent",
    Action.RESTORE_AGENT_FILES: "put back files an AI agent deleted",
}
WANTED_WORDS = {
    Action.SUSPEND_PROCESS: "freeze a program",
    Action.SUSPEND_PROCESS_TREE: "freeze a program and what belongs to it",
    Action.KILL_PROCESS: "end a program",
    Action.LOWER_PRIORITY: "slow a program down",
    Action.BLOCK_PROCESS_NETWORK: "cut a program off the network",
    Action.BLOCK_ADDRESS: "block an address",
    Action.QUARANTINE_FILE: "put a file aside",
    Action.DISABLE_PERSISTENCE: "switch off something that starts by itself",
    Action.ISOLATE_HOST: "cut this PC off the network",
    Action.LOCK_SCREEN: "lock the screen",
    Action.SUSPEND_AGENT_TREE: "freeze an AI agent",
    Action.RESTORE_AGENT_FILES: "put back files an AI agent deleted",
}
_ADDRESS_ACTIONS = frozenset({Action.BLOCK_ADDRESS})
_FILE_ACTIONS = frozenset({Action.QUARANTINE_FILE, Action.DISABLE_PERSISTENCE})
_WHOLE_PC = frozenset({Action.ISOLATE_HOST, Action.LOCK_SCREEN})
_NAMES = ("process.executable", "process.name", "file.path", "registry.path", "destination.ip")
_SPACES = re.compile(r"\s+")


class Shown(StrEnum):
    """What became of a window."""

    #: Somebody closed it, or the desktop took the notification.
    READ = "read"
    #: It stood there the whole time.
    UNREAD = "unread"
    #: The user is not signed in, or not at this screen.
    NOBODY = "nobody"
    FAILED = "failed"


class Kind(StrEnum):
    DONE = "done"
    ASKED = "asked"
    FAILED = "failed"
    ALERT = "alert"
    TEST = "test"
    SUMMARY = "summary"


#: The order in a window: a question waits for the user, so it comes first.
_ORDER = {Kind.ASKED: 0, Kind.DONE: 1, Kind.FAILED: 2, Kind.ALERT: 3, Kind.SUMMARY: 4, Kind.TEST: 5}


@dataclass(frozen=True)
class Note:
    kind: Kind
    key: str
    what: str
    why: str
    when: datetime
    #: The journal's or the question's ids, for the command to type.
    ids: tuple[str, ...] = ()
    rule: str = ""
    severity: str = ""
    #: Instead of a reason and what to do.
    lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class Telling:
    """One window (or message): what it is about, and its text."""

    title: str
    text: str
    seconds: int
    #: The most important first.
    notes: tuple[Note, ...]


#: Shows or sends it. Returns when the window is gone, or the message is delivered.
Show = Callable[[Telling], Shown]


def name_of(value: str) -> str:
    """The last part of a path, as one short line without control characters."""
    text = _SPACES.sub(" ", sanitize(value)).strip()
    text = re.split(r"[\\/]", text.rstrip("\\/"))[-1] or text
    return text if len(text) <= MAX_NAME else text[: MAX_NAME - 1].rstrip() + "…"


def _about(alert: Alert, action: Action | None) -> str:
    if action in _WHOLE_PC:
        return ""
    fields: tuple[str, ...] = _NAMES
    if action in _ADDRESS_ACTIONS:
        fields = ("destination.ip", "source.ip")
    elif action in _FILE_ACTIONS:
        fields = ("file.path", "registry.path", "process.executable")
    return next((name_of(v) for f in fields if (v := alert.entities.get(f, "").strip())), "")


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _named(words: str, name: str) -> str:
    return f"{words}: {name}" if name else words


def notes_for(
    alert: Alert,
    handled: Handled,
    now: datetime,
    alerts: Severity | None,
    *,
    hide_addresses: bool = False,
) -> list[Note]:
    """What there is to tell about an alert and what was done about it."""
    why = sanitize(alert.title)
    found: list[Note] = []

    def about_of(action: Action | None) -> str:
        name = _about(alert, action)
        return HIDDEN if hide_addresses and name and _is_address(name) else name

    def told(status: Status, words: dict[Action, str]) -> list[Result]:
        return [r for r in handled.results if r.status is status and r.action in words]

    if done := told(Status.DONE, DONE_WORDS):
        what = ", ".join(DONE_WORDS[r.action] for r in done)
        about = about_of(done[0].action)
        ids = tuple(r.id for r in done)
        found.append(Note(Kind.DONE, ids[0], f"Prohori {_named(what, about)}", why, now, ids))
    for asked in told(Status.PROPOSED, WANTED_WORDS):
        what = _named(WANTED_WORDS[asked.action], about_of(asked.action))
        text = f"Prohori asks: {what}?"
        # Asked again about a program of that name, it waits in the app without another window.
        key = f"asked {alert.detector_id} {what}"
        found.append(Note(Kind.ASKED, key, text, why, now, (asked.id,)))
    for failed in told(Status.FAILED, WANTED_WORDS):
        what = _named(WANTED_WORDS[failed.action], about_of(failed.action))
        text = f"Prohori could not {what}"
        found.append(Note(Kind.FAILED, f"{alert.id}-{failed.action}", text, why, now))
    if not found and alerts is not None and alert.severity.rank >= alerts.rank:
        about = about_of(None)
        key = f"{alert.detector_id} {about}"
        text = _named(f"Prohori raised a {alert.severity.value} alert", about)
        found.append(Note(Kind.ALERT, key, text, why, now))
    return [replace(n, rule=alert.detector_id, severity=alert.severity.value) for n in found]


def _what_to_do(note: Note) -> list[str]:
    if note.kind is Kind.ASKED:
        (asked,) = note.ids
        return [
            "Nothing was done yet. In a terminal, type one of these:",
            f"    prohori respond approve {asked}     (yes, do it)",
            f"    prohori respond decline {asked}     (no, leave it)",
        ]
    if note.kind is Kind.DONE:
        return [
            "If you know it and want it back, type in a terminal:",
            *(f"    prohori respond undo {id_}" for id_ in note.ids[:MAX_IDS]),
        ]
    if note.kind is Kind.FAILED:
        return ["Look at it yourself: prohori story list"]
    return [
        "Nothing was done. What happened: prohori story list",
        "What to do now: prohori help-me",
    ]


MAX_IDS = 3


def in_order(notes: Iterable[Note]) -> tuple[Note, ...]:
    return tuple(sorted(notes, key=lambda n: (_ORDER[n.kind], n.when)))


def compose(notes: Iterable[Note], footer: str = FOOTER) -> str:
    """The text of one window about all ``notes``."""
    ordered = in_order(notes)
    parts: list[str] = []
    for note in ordered[:WRITTEN_OUT]:
        body = note.lines or (f"Why: {note.why}", *_what_to_do(note))
        parts += [note.what, *body, ""]
    more = len(ordered) - WRITTEN_OUT
    if more > 0:
        parts += [f"And {more} more: prohori respond waiting, prohori respond list --all", ""]
    return "\n".join([*parts, footer])


class Teller:
    """Keeps what is to be told and shows it, one window at a time."""

    def __init__(
        self,
        show: Show,
        settings: Callable[[], MessageSettings],
        clock: Callable[[], datetime],
        *,
        open_questions: Container[str] | None = None,
        window_seconds: int = WINDOW_SECONDS,
        retry_seconds: float = RETRY_SECONDS,
        footer: str = FOOTER,
        hide_addresses: bool = False,
        name: str = "screen",
    ) -> None:
        self._show = show
        self._settings = settings
        self._clock = clock
        self._open_questions = open_questions
        self._window_seconds = window_seconds
        self._retry_seconds = retry_seconds
        self._footer = footer
        self._hide_addresses = hide_addresses
        self._name = name
        self._notes: dict[str, Note] = {}
        self._told: dict[str, datetime] = {}
        self._opened: deque[datetime] = deque()
        self._wake = threading.Condition()
        self._thread: threading.Thread | None = None
        self._stopping = False
        self.shown = 0
        self.dropped = 0
        self.last: Shown | None = None

    # ------------------------------------------------------------------ from the core

    def alert(self, alert: Alert, handled: Handled) -> None:
        """Keep what there is to tell about ``alert`` (called with the core's lock held)."""
        settings = self._settings()
        if not settings.screen:
            return
        now = self._clock()
        notes = notes_for(alert, handled, now, settings.alerts, hide_addresses=self._hide_addresses)
        self._keep(notes, now)

    def test(self) -> None:
        """A message somebody asked for, to see that it arrives."""
        now = self._clock()
        said = ("You asked for this message. Nothing happened.",)
        note = Note(Kind.TEST, f"test {now}", "Prohori can reach you", "a test", now, lines=said)
        self._keep([note], now)

    def week(self, lines: Iterable[str]) -> None:
        """The summary of the week."""
        now = self._clock()
        what = "Your week with Prohori"
        note = Note(Kind.SUMMARY, f"week {now}", what, "a week", now, lines=tuple(lines))
        if self._settings().screen:
            self._keep([note], now)

    def _keep(self, notes: Iterable[Note], now: datetime) -> None:
        self._told = {k: when for k, when in self._told.items() if now - when < SAME_ALERT}
        with self._wake:
            for note in notes:
                if note.key in self._told:
                    continue
                while len(self._told) >= MAX_TOLD:
                    del self._told[next(iter(self._told))]
                self._told[note.key] = now
                while len(self._notes) >= MAX_NOTES:
                    # A question goes last: many alerts must not push it out of the window.
                    told = (k for k, n in self._notes.items() if n.kind is not Kind.ASKED)
                    del self._notes[next(told, next(iter(self._notes)))]
                    self.dropped += 1
                self._notes[note.key] = note
            if self._notes:
                self._start()
                self._wake.notify()

    def take_over(self, other: "Teller") -> None:
        """Go on with what ``other`` has not told yet."""
        with other._wake:
            notes = list(other._notes.values())
        if notes:
            self._keep(notes, self._clock())

    def stop(self) -> None:
        """Open no window any more. One that is open closes when the service ends."""
        with self._wake:
            self._stopping = True
            self._wake.notify()

    def status(self) -> dict[str, Any]:
        with self._wake:
            return {
                "screen": self._settings().screen,
                "shown": self.shown,
                "waiting": len(self._notes),
                "dropped": self.dropped,
                "last": self.last.value if self.last else None,
            }

    # ------------------------------------------------------------------ the thread

    def _start(self) -> None:
        if self._thread is None and not self._stopping:
            self._thread = threading.Thread(
                target=self._run, name=f"prohori-{self._name}", daemon=True
            )
            self._thread.start()

    def _run(self) -> None:  # the steps are tested one by one
        while True:
            pause = self.step()
            with self._wake:
                if self._stopping:
                    return
                if not self._notes:
                    self._wake.wait()
                elif pause > 0:
                    self._wake.wait_for(lambda: self._stopping, pause)

    def _due(self, now: datetime) -> list[Note]:
        """What still has to be told, without questions that were answered meanwhile."""
        for key, note in list(self._notes.items()):
            answered = (
                note.kind is Kind.ASKED
                and self._open_questions is not None
                and key not in self._open_questions
            )
            if answered or now - note.when > NOTE_LIFE:
                del self._notes[key]
        return list(self._notes.values())

    def step(self) -> float:
        """Show one window about everything that waits; returns how long to wait after it."""
        now = self._clock()
        settings = self._settings()
        with self._wake:
            if self._stopping:
                return 0.0
            if not settings.screen:
                self._notes.clear()
            notes = self._due(now)
            if not notes:
                return 0.0
            while self._opened and now - self._opened[0] >= HOUR:
                self._opened.popleft()
            if len(self._opened) >= settings.per_hour:
                return self._retry_seconds
        try:
            ordered = in_order(notes)
            text = compose(ordered, self._footer)
            shown = self._show(Telling(TITLE, text, self._window_seconds, ordered))
        except Exception:  # no message is worth a service that ends
            shown = Shown.FAILED
        with self._wake:
            self.last = shown
            if shown is Shown.READ:
                for note in notes:
                    self._notes.pop(note.key, None)
            if shown in {Shown.READ, Shown.UNREAD}:
                self.shown += 1
                self._opened.append(now)
                return 0.0
        return self._retry_seconds
