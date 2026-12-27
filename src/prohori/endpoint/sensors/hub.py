# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live event sensors: channel readers -> one bounded queue -> parse -> own-activity filter ->
a short reorder hold -> the service core (ADR-0069).

Everything that decides anything is here, in plain Python, tested with fake channels on every
OS; :mod:`~prohori.endpoint.sensors.winevent` only subscribes to real Windows channels.

- **Readers.** One thread per channel waits for new events and puts each rendered event (its
  XML) on one queue. When the queue is full, events are dropped and counted per channel, so the
  service never runs out of memory under an event storm and the loss is visible.
- **One parser.** Events are parsed on the thread that feeds the core, by one
  :class:`~prohori.parsers.windows_security.WindowsSecurityParser`, the same mapping used for
  exported logs (so PowerShell script block parts still join).
- **Prohori's own activity is not evaluated.** The response backend starts PowerShell,
  ``icacls`` and ``netsh``, and PowerShell is started with ``-EncodedCommand``, which a rule looks
  for. Events from the service's own process, from the processes it starts, and from theirs, are
  dropped and counted (``own``). Windows gives pids out again within seconds: a child's pid is
  forgotten when another program starts with it, does not count for a program of another name, and
  is forgotten after :data:`OWN_CHILD_TTL` in any case. That start may be told later than what
  the program did, in another channel, so what was dropped is kept for :data:`SECOND_THOUGHT`
  and judged again when the number turns out to be somebody else's.
- **A short reorder hold.** Each channel delivers in order, but channels race each other; the
  rules evaluate each event on arrival and treat an older event as late. So events wait
  :data:`HOLD` (by their own time) and are released oldest first. An event that still arrives
  after a newer one was released is counted as late for its channel.
- **Nothing is skipped across restarts.** Each channel's bookmark is the newest record that has
  been fed to the core (or deliberately skipped) with every older record of that channel done
  too. It is saved every :data:`SAVE_EVERY` and at stop, in a folder only SYSTEM and
  administrators can write; the next start reads from there. With no bookmark (the first start)
  only new events are read: replaying a whole Security log would flood the rules with history.
- **One process start, one event.** While Sysmon is read, Security 4688 events for process
  starts are skipped (counted as ``skipped``): both describe the same start, and threshold
  rules would count it twice.
- **Polling when nothing logs process starts** (step 46b): with no Sysmon and process creation
  auditing not known to be on, a :class:`~prohori.endpoint.sensors.poller.ProcessPoller` lists
  the processes every :data:`POLL_EVERY` and reports new ones, through the same filter and hold.
  It runs on a thread of its own: listing every process can take a moment, and the thread that
  feeds the rules must never wait for it.
- **Channels that cannot be read are gaps, not errors.** A missing channel (no Sysmon, no
  Defender) or a disabled one is retried every :data:`RETRY`, so Sysmon installed later is
  picked up without a restart; :meth:`SensorHub.status` lists what is missing and what that means.
"""

import contextlib
import heapq
import itertools
import json
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, NamedTuple, Protocol

from prohori.endpoint import moving
from prohori.endpoint.sensors.channels import (
    CHANNELS,
    SECURITY_CHANNEL,
    SYSMON_CHANNEL,
    Channel,
)
from prohori.endpoint.sensors.poller import ProcessPoller
from prohori.parsers.base import ParseError
from prohori.parsers.windows import POWERSHELL7_CHANNEL
from prohori.parsers.windows_security import WindowsSecurityParser
from prohori.schema import Event
from prohori.schema.event import ParentProcessInfo, ProcessInfo

#: How long events wait, by their own time, so events of other channels can sort before them.
HOLD = timedelta(milliseconds=300)
#: Longest any event waits, whatever its time says (a clock far ahead must not hold it forever).
MAX_HOLD_SECONDS = 2.0
#: Most events waiting in the hold; beyond it the oldest are released at once.
MAX_HELD = 10_000
#: Most rendered events waiting to be parsed; beyond it new ones are dropped and counted.
MAX_QUEUE = 50_000
#: How often a channel that cannot be read is tried again.
RETRY = timedelta(seconds=60)
#: How often the processes are listed when nothing logs process starts.
POLL_EVERY = timedelta(seconds=1)
#: The name the poller has in the status.
POLLER = "process polling"
#: How often the logging settings are checked again.
CHECK_EVERY = timedelta(minutes=10)
#: How often bookmarks are saved (and always at stop).
SAVE_EVERY = timedelta(seconds=5)
#: At start, events wait until every channel has delivered its backlog, at most this long.
START_WAIT_SECONDS = 10.0
#: How long a process started by Prohori (or by one of its processes) counts as its own.
OWN_CHILD_TTL = timedelta(minutes=10)
#: How long, and how many of them, dropped events are kept in case they were not Prohori's own.
SECOND_THOUGHT = timedelta(seconds=60)
MAX_DROPPED = 2000
#: Most such processes remembered.
MAX_OWN_CHILDREN = 4096
#: Longest rendered event read. Larger than the exported-XML limit: a 4104 script block part of
#: 32,000 characters can more than double when ``<`` and ``&`` are escaped.
MAX_LIVE_XML = 262_144

SCRIPT_ACTION = "powershell.script_block"
_EXECUTION_PID_RE = re.compile(r"<Execution\b[^>]*\bProcessID=['\"](\d{1,10})['\"]")
_RECORD_ID_RE = re.compile(r"<EventRecordID>\s*(\d{1,20})\s*</EventRecordID>")
_CREATED_RE = re.compile(r"TimeCreated SystemTime=['\"]([^'\"]+)['\"]")


@dataclass(frozen=True)
class RenderedEvent:
    """One event as a channel reader delivers it."""

    channel: str
    record_id: int
    xml: str


def _program(path: str | None) -> str:
    return (path or "").replace("/", "\\").rpartition("\\")[2].casefold()


def record_id_of(xml: str) -> int | None:
    """The ``EventRecordID`` of a rendered event, or ``None``."""
    found = _RECORD_ID_RE.search(xml)
    return int(found.group(1)) if found else None


def time_of(xml: str) -> datetime | None:
    """When a rendered event was written. Windows writes seven decimals of a second; Python reads
    six."""
    found = _CREATED_RE.search(xml)
    if found is None:
        return None
    try:
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z?$", r"\1+00:00", found.group(1)))
    except ValueError:
        return None


class ChannelState(StrEnum):
    STARTING = "starting"
    #: The poller, while something else logs process starts.
    IDLE = "idle"
    READING = "reading"
    MISSING = "missing"
    DISABLED = "disabled"
    DENIED = "denied"
    FAILED = "failed"


class SubscribeError(Exception):
    """A channel could not be subscribed to; ``state`` says why."""

    def __init__(self, state: ChannelState, message: str) -> None:
        super().__init__(message)
        self.state = state


class Subscription(Protocol):
    def wait(self, timeout: float) -> list[RenderedEvent]:
        """The events that arrived, waiting up to ``timeout`` seconds; ``[]`` when none did."""

    def close(self) -> None:
        """Stop the subscription."""


class EventSource(Protocol):
    def subscribe(self, channel: Channel, after: int | None) -> tuple[Subscription, str | None]:
        """Read ``channel`` from just after record ``after`` (``None``: only new events).

        Returns the subscription and a note when ``after`` could not be used (the record is
        gone because the log wrapped or was cleared), in which case reading starts at the
        oldest record left. Raises :class:`SubscribeError`.
        """


class EventParser(Protocol):
    def parse_rendered(self, text: str, source: str) -> Event | None:
        """One event from the text its channel delivers; ``None`` when it means nothing here."""


class Probe(Protocol):
    """Read-only checks of the settings that decide what Windows logs at all."""

    def settings(self) -> Mapping[str, bool | None]:
        """Each setting in :data:`SETTING_GAPS` and whether it is on (``None``: unknown)."""


#: Settings that, when off, leave a gap: name -> what is missing.
SETTING_GAPS: Mapping[str, str] = {
    "process_creation_audit": (
        "Process creation auditing is off: Windows writes no Security 4688 events, so without "
        "Sysmon no process starts are seen"
    ),
    "command_lines": "Process command lines are not recorded in Security 4688 events",
    "script_block_logging": (
        "PowerShell script block logging is off: only script blocks Windows itself flags as "
        "suspicious are logged"
    ),
    "file_system_audit": (
        "File system auditing is off: no Security 4663 events (they also need audit entries on "
        "the files to watch)"
    ),
}


#: Settings whose gap Sysmon fills: it logs every process start with its command line.
COVERED_BY_SYSMON = frozenset({"process_creation_audit", "command_lines"})


class NoProbe:
    def settings(self) -> Mapping[str, bool | None]:
        return {}


#: How many recent events each channel's delay figures are taken from.
DELAY_SAMPLES = 200


def _percentile(values: Iterable[float], share: float) -> int | None:
    ordered = sorted(values)
    if not ordered:
        return None
    return round(1000 * ordered[int(share * (len(ordered) - 1))])


@dataclass
class ChannelStats:
    state: ChannelState = ChannelState.STARTING
    note: str | None = None
    received: int = 0
    mapped: int = 0
    dropped: int = 0
    late: int = 0
    own: int = 0
    skipped: int = 0
    errors: int = 0
    caught_up: bool = False
    #: Seconds from each recent event's time to its arrival, and to its release to the rules.
    arrival: deque[float] = field(default_factory=lambda: deque(maxlen=DELAY_SAMPLES))
    release: deque[float] = field(default_factory=lambda: deque(maxlen=DELAY_SAMPLES))

    def as_dict(self, name: str) -> dict[str, Any]:
        return {
            "name": name,
            "state": self.state.value,
            "note": self.note,
            "received": self.received,
            "mapped": self.mapped,
            "dropped": self.dropped,
            "late": self.late,
            "own": self.own,
            "skipped": self.skipped,
            "errors": self.errors,
            "arrival_ms": {
                "p50": _percentile(self.arrival, 0.5),
                "p95": _percentile(self.arrival, 0.95),
            },
            "release_ms": {
                "p50": _percentile(self.release, 0.5),
                "p95": _percentile(self.release, 0.95),
            },
        }


class BookmarkStore:
    """Each channel's last record done, in one small JSON file (written atomically)."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.problem: str | None = None

    def load(self) -> dict[str, int]:
        if self.path is None or not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            self.problem = f"bookmarks unreadable, reading only new events: {type(error).__name__}"
            return {}
        if not isinstance(data, dict):
            self.problem = "bookmarks unreadable, reading only new events"
            return {}
        return {
            str(name): value
            for name, value in data.items()
            if isinstance(value, int) and not isinstance(value, bool) and value > 0
        }

    def save(self, marks: Mapping[str, int]) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(dict(sorted(marks.items()))), encoding="utf-8")
        moving.replace(temporary, self.path)


class _Records:
    """One channel's records in arrival order, and which are done, for its bookmark."""

    def __init__(self, mark: int | None) -> None:
        self.mark = mark
        self.pending: deque[list[int | bool]] = deque()
        self.index: dict[int, list[int | bool]] = {}

    def arrived(self, record_id: int) -> None:
        entry: list[int | bool] = [record_id, False]
        self.pending.append(entry)
        self.index[record_id] = entry

    def done(self, record_id: int) -> None:
        entry = self.index.pop(record_id, None)
        if entry is not None:
            entry[1] = True
        while self.pending and self.pending[0][1]:
            self.mark = int(self.pending.popleft()[0])


@dataclass(order=True)
class _Held:
    timestamp: datetime
    seq: int
    arrived: float = field(compare=False)
    event: Event = field(compare=False)
    channel: str = field(compare=False)
    record_id: int = field(compare=False)


class _Dropped(NamedTuple):
    """An event taken for Prohori's own, and the processes that made it so."""

    since: float
    event: Event
    channel: str
    record_id: int
    writer: int | None

    @property
    def pids(self) -> set[int | None]:
        process = self.event.process
        parent = process.parent.pid if process and process.parent else None
        return {self.writer, process.pid if process else None, parent} - {None}


class SensorHub:
    """Reads ``channels`` from ``source`` and feeds their events to the core in time order."""

    def __init__(
        self,
        source: EventSource,
        *,
        channels: Sequence[Channel] = CHANNELS,
        bookmarks: BookmarkStore | None = None,
        probe: Probe | None = None,
        own_pids: Iterable[int] = (),
        now: Callable[[], datetime],
        monotonic: Callable[[], float] = time.monotonic,
        hold: timedelta = HOLD,
        max_queue: int = MAX_QUEUE,
        retry: timedelta = RETRY,
        start_wait: float = START_WAIT_SECONDS,
        poller: ProcessPoller | None = None,
        poll_every: timedelta = POLL_EVERY,
        parser: EventParser | None = None,
        process_channel: str = SYSMON_CHANNEL,
    ) -> None:
        self.source = source
        self.channels = tuple(channels)
        self.bookmarks = bookmarks or BookmarkStore(None)
        self.probe = probe or NoProbe()
        self.now = now
        self.monotonic = monotonic
        self.hold = hold
        self.max_queue = max_queue
        self.retry = retry
        self.start_wait = start_wait
        self.parser: EventParser = parser or WindowsSecurityParser()
        #: The channel that tells of every process start; while it is read, nothing is polled.
        self.process_channel = process_channel
        self.stats = {c.name: ChannelStats() for c in self.channels}
        self.poller = poller
        self.poll_every = poll_every
        self._polling = False
        self._last_poll: float | None = None
        self._polled: list[Event] = []
        self._poll_thread: threading.Thread | None = None
        if poller is not None:
            self.stats[POLLER] = ChannelStats(state=ChannelState.IDLE, caught_up=True)
        self._own = frozenset(own_pids)
        #: Pid -> since when, and which program: Windows gives numbers out again.
        self._children: dict[int, tuple[float, str]] = {}
        self._dropped: deque[_Dropped] = deque(maxlen=MAX_DROPPED)
        self._lock = threading.Lock()
        self._arrived = threading.Condition(self._lock)
        self._queue: deque[RenderedEvent] = deque()
        self._held: list[_Held] = []
        self._seq = itertools.count()
        self._released: datetime | None = None
        marks = self.bookmarks.load()
        self._records = {c.name: _Records(marks.get(c.name)) for c in self.channels}
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._started = monotonic()
        self._last_save = monotonic()
        self._last_check = monotonic()
        self._settings: Mapping[str, bool | None] = {}

    # ------------------------------------------------------------------ life cycle

    def start(self) -> None:
        """Check the settings once, then start one reader thread per channel."""
        self._started = self.monotonic()
        self.refresh_settings()
        for channel in self.channels:
            thread = threading.Thread(
                target=self._read, args=(channel,), name=f"sensor {channel.name}", daemon=True
            )
            self._threads.append(thread)
            thread.start()
        if self.poller is not None:
            self._poll_thread = threading.Thread(
                target=self._poll_loop, name="sensor process polling", daemon=True
            )
            self._threads.append(self._poll_thread)
            self._poll_thread.start()

    def _poll_loop(self) -> None:
        while not self._stop.is_set():
            self.poll_once()
            self._stop.wait(self.poll_every.total_seconds())

    def stop(self) -> None:
        """Stop the readers and save the bookmarks."""
        self._stop.set()
        with self._arrived:
            self._arrived.notify_all()
        for thread in self._threads:
            thread.join(timeout=5)
        self.save_bookmarks()

    def refresh_settings(self) -> None:
        try:
            settings = dict(self.probe.settings())
        except Exception:  # a failed check is "unknown", never a failed service
            settings = {}
        with self._lock:
            self._settings = settings
        self._last_check = self.monotonic()

    # ------------------------------------------------------------------ readers

    def _read(self, channel: Channel) -> None:
        stats = self.stats[channel.name]
        subscription: Subscription | None = None
        while not self._stop.is_set():
            if subscription is None:
                subscription = self._subscribe(channel, stats)
                if subscription is None:
                    self._stop.wait(self.retry.total_seconds())
                    continue
            try:
                batch = subscription.wait(0.25)
            except Exception as error:  # one channel failing must not stop others
                with self._lock:
                    stats.state, stats.note = ChannelState.FAILED, str(error)[:200]
                with contextlib.suppress(Exception):
                    subscription.close()
                subscription = None
                self._stop.wait(self.retry.total_seconds())
                continue
            self._count_lost(stats, subscription)
            if not batch:
                stats.caught_up = True
                continue
            self.put(batch)
        if subscription is not None:
            with contextlib.suppress(Exception):
                subscription.close()

    def _count_lost(self, stats: ChannelStats, subscription: Subscription) -> None:
        """Events the system itself dropped before they could be read, where it tells."""
        take = getattr(subscription, "take_lost", None)
        lost = take() if take is not None else 0
        if lost:
            with self._lock:
                stats.dropped += lost

    def _subscribe(self, channel: Channel, stats: ChannelStats) -> Subscription | None:
        with self._lock:
            after = self._records[channel.name].mark
        try:
            subscription, note = self.source.subscribe(channel, after)
        except SubscribeError as error:
            with self._lock:
                stats.state, stats.note = error.state, str(error)[:200]
                stats.caught_up = True  # nothing to wait for at start
            return None
        except Exception as error:  # any failure leaves a gap, never a failed service
            with self._lock:
                stats.state, stats.note = ChannelState.FAILED, str(error)[:200]
                stats.caught_up = True
            return None
        with self._lock:
            stats.state, stats.note = ChannelState.READING, note
        return subscription

    def put(self, batch: Iterable[RenderedEvent]) -> None:
        """Queue rendered events (called by the reader threads)."""
        with self._arrived:
            for item in batch:
                stats = self.stats.get(item.channel)
                if stats is None:
                    continue
                stats.received += 1
                records = self._records[item.channel]
                records.arrived(item.record_id)
                if len(self._queue) >= self.max_queue:
                    stats.dropped += 1
                    records.done(item.record_id)
                    continue
                self._queue.append(item)
            self._arrived.notify_all()

    # ------------------------------------------------------------------ feeding

    def drain(self, feed: Callable[[list[Event]], None], timeout: float) -> int:
        """Parse what arrived (waiting up to ``timeout`` seconds), release what is due to
        ``feed`` oldest first, and return how many events were fed."""
        with self._arrived:
            if not self._queue and not self._stop.is_set():
                self._arrived.wait(timeout)
            items = list(self._queue)
            self._queue.clear()
        for item in items:
            self._accept(item)
        if self._poll_thread is None:  # tests drive the hub without threads
            self.poll_once()
        self._take_polled()
        due = self._due()
        try:
            if due:
                feed([h.event for h in due])
        finally:  # done either way, or a failed batch would hold the bookmark back for good
            with self._lock:
                for held in due:
                    if held.channel in self._records:
                        self._records[held.channel].done(held.record_id)
        if self.monotonic() - self._last_save >= SAVE_EVERY.total_seconds():
            self.save_bookmarks()
        if self.monotonic() - self._last_check >= CHECK_EVERY.total_seconds():
            self.refresh_settings()
        return len(due)

    def _accept(self, item: RenderedEvent) -> None:
        stats = self.stats[item.channel]
        try:
            event = self._parse(item)
        except Exception as error:  # not only ParseError: one odd event must not hold up the rest
            with self._lock:
                stats.errors += 1
                stats.note = f"unreadable event {item.record_id}: {error}"[:200]
                self._records[item.channel].done(item.record_id)
            return
        found = _EXECUTION_PID_RE.search(item.xml)
        writer = int(found.group(1)) if found else None
        if event is None:
            with self._lock:
                self._records[item.channel].done(item.record_id)
            return
        self._take(event, item.channel, item.record_id, writer)

    def _take(self, event: Event, channel: str, record_id: int, writer: int | None) -> None:
        """Hold an event for the rules, unless it is Prohori's own or told twice."""
        stats = self.stats[channel]
        if self._is_own(event, channel, writer):
            now = self.monotonic()
            while self._dropped and now - self._dropped[0].since > SECOND_THOUGHT.total_seconds():
                self._dropped.popleft()
            self._dropped.append(_Dropped(now, event, channel, record_id, writer))
            with self._lock:
                stats.own += 1
                if channel in self._records:
                    self._records[channel].done(record_id)
            return
        if self._duplicate(channel, event):
            with self._lock:
                stats.skipped += 1
                self._records[channel].done(record_id)
            return
        if writer is not None and event.event.action == SCRIPT_ACTION and event.process is None:
            # PowerShell writes its own log, so the writer is the process that runs the script.
            event = event.model_copy(update={"process": ProcessInfo(pid=writer)})
        self._hold(event, channel, record_id)

    def _judge_again(self, pid: int, started: datetime) -> None:
        """``pid`` belongs to somebody else since ``started``: what it did was not Prohori's."""
        wrong = [d for d in self._dropped if pid in d.pids and d.event.timestamp >= started]
        if not wrong:
            return
        again = {id(d) for d in wrong}
        self._dropped = deque((d for d in self._dropped if id(d) not in again), MAX_DROPPED)
        for dropped in wrong:
            with self._lock:
                self.stats[dropped.channel].own -= 1
            self._take(dropped.event, dropped.channel, dropped.record_id, dropped.writer)

    def _hold(self, event: Event, channel: str, record_id: int) -> None:
        delay = (self.now() - event.timestamp).total_seconds()
        with self._lock:
            self.stats[channel].arrival.append(delay)
            self.stats[channel].mapped += 1
            heapq.heappush(
                self._held,
                _Held(
                    event.timestamp, next(self._seq), self.monotonic(), event, channel, record_id
                ),
            )

    def _starts_told(self) -> bool:
        told = self.stats.get(self.process_channel)
        return told is not None and told.state is ChannelState.READING

    def _duplicate(self, channel: str, event: Event) -> bool:
        """A Security 4688 process start while Sysmon reports the same start."""
        return (
            channel == SECURITY_CHANNEL
            and event.event.action == "process.created"
            and self._starts_told()
        )

    def poll_once(self) -> None:
        """List the processes when nothing else logs process starts (and is due); the new ones
        wait for the feeding thread."""
        if self.poller is None:
            return
        with self._lock:
            audited = self._settings.get("process_creation_audit") is True
        active = not self._starts_told() and not audited
        stats = self.stats[POLLER]
        if not active:
            if self._polling:
                self.poller.reset()
            self._polling = False
            stats.state = ChannelState.IDLE
            return
        mono = self.monotonic()
        if self._last_poll is not None and mono - self._last_poll < self.poll_every.total_seconds():
            return
        self._last_poll = mono
        if not self._polling:
            self.poller.reset()  # the first list is a baseline
            self._polling = True
        try:
            events = self.poller.poll(self.now())
        except Exception as error:  # a failed list is a gap, never a failed service
            with self._lock:
                stats.state, stats.note = ChannelState.FAILED, str(error)[:200]
                stats.errors += 1
            return
        with self._lock:
            stats.state, stats.note = ChannelState.READING, None
            stats.received += len(events)
            self._polled.extend(events)

    def _take_polled(self) -> None:
        with self._lock:
            events, self._polled = self._polled, []
        for event in events:
            self._take(event, POLLER, -1, None)

    def _parse(self, item: RenderedEvent) -> Event | None:
        if len(item.xml) > MAX_LIVE_XML:
            msg = f"event longer than {MAX_LIVE_XML} characters"
            raise ParseError(msg)
        return self.parser.parse_rendered(item.xml, f"{item.channel}:{item.record_id}")

    def _is_own(self, event: Event, channel: str, writer: int | None) -> bool:
        """Whether the event comes from Prohori itself (and remember the processes it starts).

        ``writer`` is the process that wrote the event to its channel, when known.
        """
        process = event.process
        pid = process.pid if process else None
        parent = process.parent.pid if process and process.parent else None
        now = self.monotonic()
        ttl = OWN_CHILD_TTL.total_seconds()
        for expired in [p for p, (since, _) in self._children.items() if now - since > ttl]:
            del self._children[expired]
        by_parent = self._ours(parent, process.parent if process else None)
        if event.event.action == "process.created" and by_parent and pid is not None:
            if len(self._children) >= MAX_OWN_CHILDREN:
                del self._children[next(iter(self._children))]
            self._children[pid] = (now, _program(process.executable if process else None))
            return True
        if (
            event.event.action == "process.created"
            and pid is not None
            and self._children.pop(pid, None) is not None
        ):  # somebody else's program got the number
            self._judge_again(pid, event.timestamp)
        # The writer of a Security or System event is the logging service, never the cause.
        by_writer = self._ours(writer, None) and channel not in {"Security", "System"}
        return by_writer or self._ours(pid, process) or by_parent

    def _ours(self, pid: int | None, info: ProcessInfo | ParentProcessInfo | None) -> bool:
        """Whether this is Prohori or a program it started, and not another that got its number."""
        if pid in self._own:
            return True
        child = self._children.get(pid) if pid is not None else None
        if child is None:
            return False
        name = _program(info.executable if info is not None else None)
        return not name or not child[1] or name == child[1]

    def _due(self) -> list[_Held]:
        with self._lock:
            waiting = not all(s.caught_up for s in self.stats.values())
            starting = waiting and self.monotonic() - self._started < self.start_wait
            if starting and len(self._held) <= MAX_HELD:
                return []
            cutoff = self.now() - self.hold
            mono = self.monotonic()
            due: list[_Held] = []
            while self._held and (
                self._held[0].timestamp <= cutoff
                or mono - self._held[0].arrived >= MAX_HOLD_SECONDS
                or len(self._held) > MAX_HELD
            ):
                held = heapq.heappop(self._held)
                self.stats[held.channel].release.append(
                    (self.now() - held.timestamp).total_seconds()
                )
                if self._released is not None and held.timestamp < self._released:
                    self.stats[held.channel].late += 1
                else:
                    self._released = held.timestamp
                due.append(held)
            return due

    def save_bookmarks(self) -> None:
        with self._lock:
            marks = {name: r.mark for name, r in self._records.items() if r.mark is not None}
        with contextlib.suppress(OSError):
            self.bookmarks.save(marks)
        self._last_save = self.monotonic()

    # ------------------------------------------------------------------ status

    def status(self) -> dict[str, Any]:
        """Each channel's state and counts, and what Prohori cannot see, in plain words."""
        with self._lock:
            channels = [self.stats[c.name].as_dict(c.name) for c in self.channels]
            if POLLER in self.stats:
                channels.append(self.stats[POLLER].as_dict(POLLER))
            settings = dict(self._settings)
            queued = len(self._queue)
        return {
            "channels": channels,
            "queue": {"size": queued, "limit": self.max_queue},
            "gaps": self.gaps(channels, settings),
            "bookmarks_problem": self.bookmarks.problem,
        }

    def gaps(
        self, channels: list[dict[str, Any]], settings: Mapping[str, bool | None]
    ) -> list[str]:
        covers = {c.name: c.covers for c in self.channels}
        found: list[str] = []
        for channel in channels:
            name, state = channel["name"], channel["state"]
            if name == POLLER:
                if state == ChannelState.READING.value:
                    found.append(
                        "Process starts come from listing the processes once a second: programs "
                        "that run for less than a second are missed"
                    )
                elif state == ChannelState.FAILED.value:
                    found.append(f"Listing the processes failed: {channel['note']}")
                continue
            if name == SYSMON_CHANNEL and state == ChannelState.MISSING.value:
                found.append(
                    "Sysmon is not installed: no network connections, DNS lookups, file or "
                    "registry changes; process starts come from Security 4688 only"
                )
            elif name == POWERSHELL7_CHANNEL and state == ChannelState.MISSING.value:
                continue  # most PCs have no PowerShell 7, and then nothing is missed
            elif state not in {ChannelState.READING.value, ChannelState.STARTING.value}:
                found.append(f"{name} is {state}: no {covers[name]}")
            if channel["dropped"]:
                found.append(f"{name}: {channel['dropped']} events dropped (too many at once)")
        sysmon = any(
            c["name"] == SYSMON_CHANNEL and c["state"] == ChannelState.READING.value
            for c in channels
        )
        found.extend(
            text
            for key, text in SETTING_GAPS.items()
            if settings.get(key) is False and not (sysmon and key in COVERED_BY_SYSMON)
        )
        return found
