# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Single-pass, bounded-state evaluation of compiled rules over a stream of events.

Evaluation semantics (see ``docs/RULES.md``, "Evaluation semantics"):

* **Order.** Events reach rules in one total order: by timestamp, ties broken by event id. A
  reorder buffer holds events until the *watermark* (the newest timestamp seen) has moved
  ``lateness`` past them, so any arrival order within that bound gives identical alerts.
* **Ordered input** (``ordered=True``, for live sources that deliver in time order, such as
  one Windows event channel). Each event is evaluated as soon as it arrives, with no reorder
  buffer: an event with the same timestamp as the last one evaluated is evaluated after it,
  in arrival order, and one with an earlier timestamp is late. Input already sorted by
  timestamp and id gives the same alerts as the default mode. A late event still goes through
  the stateless rules, which do not depend on order (one slow source, such as Sysmon, must not
  lose its single-event alerts because a faster source delivered something newer); it skips
  the threshold and sequence rules, and is counted in both :attr:`EngineStats.late_events` and
  :attr:`EngineStats.late_evaluated`.
* **Late events.** An event that arrives with a timestamp at least ``watermark - lateness`` is
  never late. One that sorts before an event already released is dropped and counted in
  :attr:`EngineStats.late_events` (in ordered mode, only the stateful rules drop it).
* **Future events.** With a ``reference_time``, events more than ``max_future`` after it are
  dropped and counted in :attr:`EngineStats.future_events`, so one bogus timestamp cannot push the
  watermark ahead and make every later event "late". The engine never reads the clock itself.
* **Windows.** An event is inside a sliding window at time ``t`` when ``t - event.timestamp <
  window``. Tumbling windows are aligned to the Unix epoch in UTC.
* **Re-alerting.** When a threshold or sequence fires, that group's state is cleared; the next
  alert needs the threshold to be reached again by later events. Stateless rules alert once per
  matching event.
* **Missing group fields.** An event without a value for every ``group_by`` / ``by`` field is
  skipped for that rule and counted in :attr:`EngineStats.ungrouped_events`. An entry that lists
  alternatives (``[source.ip, source.host]``) takes the first one with a value; the field used is
  part of the group key and of the alert's entities, so an address and a host name never share
  a group.
* **Follow-ups.** An aggregate with ``unless_followed`` holds each candidate event until its
  ``within`` has passed in event time (an event later than its timestamp plus ``within``
  arrives); if an event of the follow-up selection with the same ``by`` values came first, the
  candidate is dropped, otherwise it is counted then, in timestamp order. :meth:`RuleEngine.finish`
  (the end of the input) decides the ones still waiting as not followed. At most
  :data:`MAX_WAITING_EVENTS` wait per rule; beyond that the oldest is decided early, as not
  followed, and counted in :attr:`EngineStats.waiting_decided_early`.
"""

import heapq
from collections import OrderedDict, deque
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from prohori.rules.compiler import CompiledRule
from prohori.rules.model import AggregateSpec, GroupField, SequenceSpec, WindowMode
from prohori.schema import Alert, DetectorKind, Event, Severity, get_field

#: Event ids kept in one alert (the most recent ones); the explanation gives the full count.
MAX_ALERT_EVENT_IDS = 100
#: Events kept per group for ratio thresholds (older ones are dropped and counted).
MAX_GROUP_EVENTS = 10_000
#: Candidate events one ``unless_followed`` rule holds while their follow-up time runs.
MAX_WAITING_EVENTS = 10_000
#: Kinds of events (category, source, action) whose rules are remembered.
MAX_KINDS = 4096
#: After this many events every rule drops what is too old, also one that no event concerned.
IDLE_EVERY = 1024
#: Fields copied into the entities of alerts from stateless rules, when present. The AI agent's
#: process tree (set by the endpoint service, step 52) lets an action act on the whole tree.
ENTITY_FIELDS = (
    "source.ip",
    "source.host",
    "user.name",
    "user.id",
    "host",
    "request_id",
    "extra.agent",
    "extra.agent_root",
    "extra.agent_destination",
    "extra.agent_outside",
    "extra.download_host",
    "extra.quota",
    "extra.sign_rules",
)
#: Copied too for a rule with ``names_process`` (ADR-0116), so that a playbook can act on that very
#: process. Other rules leave them out: a policy for them must not begin to act with an update.
PROCESS_ENTITIES = (
    "process.pid",
    "process.executable",
    "process.name",
    # For allow entries: who signed the program, and what started it.
    "process.signer",
    "process.parent.executable",
    "process.parent.name",
)

#: Copied too for a rule with ``names_item``: the file or registry value a playbook can undo.
ITEM_ENTITIES = ("registry.path", "file.path", "extra.startup_command")

_SCORES = {Severity.LOW: 25.0, Severity.MEDIUM: 50.0, Severity.HIGH: 75.0, Severity.CRITICAL: 100.0}
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


@dataclass
class EngineStats:
    """Counters for one engine run."""

    events_in: int = 0
    events_evaluated: int = 0
    late_events: int = 0
    #: Late events that still went through the stateless rules (ordered mode only).
    late_evaluated: int = 0
    future_events: int = 0
    ungrouped_events: int = 0
    groups_expired: int = 0
    groups_evicted: int = 0
    group_events_dropped: int = 0
    buffer_overflows: int = 0
    waiting_decided_early: int = 0
    alerts: int = 0

    def as_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


@dataclass(frozen=True, slots=True)
class _Seen:
    timestamp: datetime
    event_id: str


#: A group: the ``(field, value)`` pair each ``group_by`` / ``by`` entry resolved to.
GroupKey = tuple[tuple[str, str], ...]


def _group_key(event: Event, fields: Sequence[GroupField]) -> GroupKey | None:
    pairs: list[tuple[str, str]] = []
    for entry in fields:
        for path in (entry,) if isinstance(entry, str) else entry:
            value = get_field(event, path)
            if value is not None:
                pairs.append((path, str(value)))
                break
        else:
            return None
    return tuple(pairs)


def _build_alert(
    rule: CompiledRule,
    seen: Sequence[_Seen],
    total: int,
    entities: dict[str, str],
    explanation: str,
    first_seen: datetime | None = None,
) -> Alert:
    kept = list(seen)[-MAX_ALERT_EVENT_IDS:]
    meta = rule.meta
    return Alert(
        detector_id=meta.id,
        detector_kind=DetectorKind.RULE,
        title=meta.title,
        severity=meta.severity,
        score=_SCORES[meta.severity],
        event_ids=tuple(s.event_id for s in kept),
        entities=entities,
        first_seen=first_seen or seen[0].timestamp,
        last_seen=seen[-1].timestamp,
        attack=meta.attack_tags,
        explanation=explanation
        if total <= len(kept)
        else f"{explanation} (showing the last {len(kept)} event ids)",
    )


def _first_value(event: Event, field: GroupField) -> str | None:
    """The value of ``field``, or of the first of its alternatives that has one."""
    for path in (field,) if isinstance(field, str) else field:
        value = get_field(event, path)
        if value is not None:
            return f"{path}={value}" if not isinstance(field, str) else str(value)
    return None


def _describe(key: GroupKey) -> str:
    return ", ".join(f"{f}={v}" for f, v in key)


# ---------------------------------------------------------------- per-rule evaluators


class _Evaluator:
    def __init__(self, rule: CompiledRule, stats: EngineStats, max_groups: int) -> None:
        self.rule = rule
        self.stats = stats
        self.max_groups = max_groups

    def process(self, event: Event) -> list[Alert]:  # pragma: no cover - overridden
        raise NotImplementedError

    def finish(self) -> list[Alert]:
        """Decide whatever waits for later events (the end of the input)."""
        return []

    def waiting_size(self) -> int:
        """Events held for a follow-up time."""
        return 0

    def concerns(self, event: Event) -> bool:
        """Whether an event of this kind can change anything here but let time pass."""
        return self.rule.could_match(event)

    def idle(self, now: datetime) -> None:
        """Time passed with events that do not concern the rule: let old groups go."""

    def state_size(self) -> int:
        return 0


class _StatelessEvaluator(_Evaluator):
    def process(self, event: Event) -> list[Alert]:
        if not self.rule.matches_filter(event):
            return []
        entities = {}
        meta = self.rule.meta
        more = (PROCESS_ENTITIES if meta.names_process else ()) + (
            ITEM_ENTITIES if meta.names_item else ()
        )
        for path in ENTITY_FIELDS + more:
            value = get_field(event, path)
            if value is not None:
                entities[path] = str(value)
        seen = [_Seen(event.timestamp, event.id)]
        return [
            _build_alert(self.rule, seen, 1, entities, f"{event.event.action} matched the rule")
        ]


class _AggregateGroup:
    __slots__ = ("bucket", "distinct", "first_ts", "last_seen", "ratio_hits", "seen")

    def __init__(self, distincts: int = 0) -> None:
        self.seen: deque[_Seen] = deque()
        # One ordered set per distinct threshold: value -> last seen, oldest first.
        self.distinct: list[OrderedDict[str, datetime]] = [OrderedDict() for _ in range(distincts)]
        self.ratio_hits: deque[bool] = deque()
        self.bucket: int | None = None
        self.last_seen: datetime = _EPOCH
        # Earliest counted event, kept separately because evidence ids may be trimmed.
        self.first_ts: datetime | None = None

    def size(self) -> int:
        return len(self.seen) + sum(len(d) for d in self.distinct)


@dataclass(slots=True)
class _Waiting:
    """A candidate event of an ``unless_followed`` rule, waiting for its follow-up time."""

    event: Event
    key: GroupKey | None
    followed: bool = False


class _AggregateEvaluator(_Evaluator):
    def __init__(self, rule: CompiledRule, stats: EngineStats, max_groups: int) -> None:
        super().__init__(rule, stats, max_groups)
        if rule.aggregate is None:
            msg = f"rule {rule.id} has no aggregate block"
            raise ValueError(msg)
        self.spec: AggregateSpec = rule.aggregate
        self.groups: OrderedDict[GroupKey, _AggregateGroup] = OrderedDict()
        self.waiting: deque[_Waiting] = deque()
        self.waiting_by_key: dict[GroupKey, deque[_Waiting]] = {}

    def state_size(self) -> int:
        return sum(g.size() for g in self.groups.values()) + len(self.groups) + len(self.waiting)

    def concerns(self, event: Event) -> bool:
        # Waiting events are decided by the time of any event, so these rules see them all.
        return self.spec.unless_followed is not None or super().concerns(event)

    def idle(self, now: datetime) -> None:
        if self.spec.unless_followed is None:
            self._expire_groups(now)

    def process(self, event: Event) -> list[Alert]:
        follow = self.spec.unless_followed
        if follow is None:
            self._expire_groups(event.timestamp)
            return self._count(event) if self.rule.matches_filter(event) else []
        alerts = self._decide(event.timestamp - follow.within)
        if self.rule.matches_follow_up(event):
            key = _group_key(event, follow.by)
            for waiting in self.waiting_by_key.pop(key, ()) if key is not None else ():
                waiting.followed = True
        if self.rule.matches_filter(event):
            key = _group_key(event, follow.by)
            waiting = _Waiting(event, key)
            self.waiting.append(waiting)
            if key is not None:
                self.waiting_by_key.setdefault(key, deque()).append(waiting)
            if len(self.waiting) > MAX_WAITING_EVENTS:
                self.stats.waiting_decided_early += 1
                alerts.extend(self._decide_oldest())
        return alerts

    def waiting_size(self) -> int:
        return len(self.waiting)

    def finish(self) -> list[Alert]:
        alerts: list[Alert] = []
        while self.waiting:
            alerts.extend(self._decide_oldest())
        return alerts

    def _decide(self, before: datetime) -> list[Alert]:
        """Decide the waiting events older than ``before``: their follow-up time is over."""
        alerts: list[Alert] = []
        while self.waiting and self.waiting[0].event.timestamp < before:
            alerts.extend(self._decide_oldest())
        return alerts

    def _decide_oldest(self) -> list[Alert]:
        waiting = self.waiting.popleft()
        if waiting.followed:
            return []
        if waiting.key is not None:
            same = self.waiting_by_key[waiting.key]
            same.popleft()  # the oldest of its key too: both are in arrival order
            if not same:
                del self.waiting_by_key[waiting.key]
        return self._count(waiting.event)

    def _expire_groups(self, now: datetime) -> None:
        window = self.spec.window
        while self.groups:
            key, group = next(iter(self.groups.items()))
            if now - group.last_seen < window:
                break
            del self.groups[key]
            self.stats.groups_expired += 1

    def _group(self, key: GroupKey, now: datetime) -> _AggregateGroup:
        group = self.groups.pop(key, None)
        if group is None:
            group = _AggregateGroup(len(self.spec.distincts))
            if len(self.groups) >= self.max_groups:
                self.groups.popitem(last=False)
                self.stats.groups_evicted += 1
        group.last_seen = now
        self.groups[key] = group  # most recently used at the end
        return group

    def _slide(self, group: _AggregateGroup, now: datetime) -> None:
        window = self.spec.window
        if self.spec.mode is WindowMode.TUMBLING:
            bucket = (now - _EPOCH) // window
            if group.bucket != bucket:
                group.bucket = bucket
                group.first_ts = None
                group.seen.clear()
                for values in group.distinct:
                    values.clear()
                group.ratio_hits.clear()
            return
        while group.seen and now - group.seen[0].timestamp >= window:
            group.seen.popleft()
            if group.ratio_hits:
                group.ratio_hits.popleft()
        for values in group.distinct:
            while values:
                value, last = next(iter(values.items()))
                if now - last < window:
                    break
                del values[value]
        if group.first_ts is not None and now - group.first_ts >= window:
            group.first_ts = None  # left the window; fall back to the oldest evidence kept

    def _count(self, event: Event) -> list[Alert]:
        """Count one event that passed the condition (and was not followed up)."""
        now = event.timestamp
        self._expire_groups(now)
        key = _group_key(event, self.spec.group_by)
        if key is None:
            self.stats.ungrouped_events += 1
            return []
        group = self._group(key, now)
        self._slide(group, now)
        group.seen.append(_Seen(now, event.id))
        if group.first_ts is None:
            group.first_ts = group.seen[0].timestamp
        spec = self.spec
        fired = False
        detail = ""
        if spec.count_gte is not None:
            fired = len(group.seen) >= spec.count_gte
            detail = f"{len(group.seen)} matching events (threshold {spec.count_gte})"
        elif spec.distinct is not None:
            for threshold, values in zip(spec.distincts, group.distinct, strict=True):
                found = _first_value(event, threshold.field)
                if found is not None:
                    values.pop(found, None)
                    values[found] = now
                    if len(values) > threshold.gte:  # the newest gte values decide alone
                        values.popitem(last=False)
            fired = all(
                len(values) >= t.gte
                for t, values in zip(spec.distincts, group.distinct, strict=True)
            )
            detail = " and ".join(
                f"{len(values)} distinct {t.name} values (threshold {t.gte})"
                for t, values in zip(spec.distincts, group.distinct, strict=True)
            )
        elif spec.ratio is not None:
            group.ratio_hits.append(self.rule.selection_matches(spec.ratio.selection, event))
            if len(group.seen) > MAX_GROUP_EVENTS:
                group.seen.popleft()
                group.ratio_hits.popleft()
                self.stats.group_events_dropped += 1
            total = len(group.ratio_hits)
            hits = sum(group.ratio_hits)
            fired = total >= spec.ratio.min_count and hits / total >= spec.ratio.gte
            detail = (
                f"{hits} of {total} events matched {spec.ratio.selection} "
                f"(threshold {spec.ratio.gte:.0%}, minimum {spec.ratio.min_count})"
            )
        if not fired:
            if spec.distinct is not None and len(group.seen) > MAX_ALERT_EVENT_IDS:
                group.seen.popleft()  # distinct thresholds only need recent ids as evidence
            return []
        mode = "window" if spec.mode is WindowMode.SLIDING else "tumbling window"
        explanation = (
            f"{detail} for {_describe(key)} within a {_format_duration(spec.window)} {mode}"
        )
        alert = _build_alert(
            self.rule,
            list(group.seen),
            len(group.seen),
            dict(key),
            explanation,
            first_seen=group.first_ts,
        )
        del self.groups[key]  # re-alert only after the threshold is reached again
        return [alert]


class _SequenceGroup:
    __slots__ = ("count", "extra", "first", "last_seen", "matched", "prefix", "start", "step")

    def __init__(self) -> None:
        self.step = 0
        self.count = 0
        self.first: deque[_Seen] = deque()
        self.matched: list[_Seen] = []
        self.start: datetime | None = None
        self.last_seen: datetime = _EPOCH
        self.prefix: list[_Seen] = []  # after completion: the events of every step but the last
        self.extra: list[_Seen] = []  # after completion: further final-step events

    def size(self) -> int:
        return len(self.first) + len(self.matched) + len(self.extra)


class _SequenceEvaluator(_Evaluator):
    """Ordered steps per entity.

    * Step 1 keeps a sliding list of its matches within ``within``; when it reaches its count,
      the sequence starts at the oldest of those matches.
    * Later steps must complete before ``start + within``; an event at or after that moment
      expires the sequence, which restarts with that event as a possible first step (step-1
      matches still inside the window are kept towards it).
    * While step 1 has completed but no later step has matched yet, new step-1 events build up
      a fresh first step; when it completes, the sequence restarts from it, so the window always
      follows the latest sign-in (an attacker signing in inside the owner's window is still
      matched). Once a later step has matched, step-1 events no longer restart it.
    * An event matching several steps counts for the current step.
    * After the sequence completes, until ``start + within``, every further ``count_gte`` events
      matching the last step raise another alert with the earlier steps' events: a second
      account change after one sign-in is reported too, not swallowed. Meanwhile new step-1
      events count towards a fresh sequence, which replaces the completed one once its first step
      completes (a second sign-in opens a new window).
    """

    def __init__(self, rule: CompiledRule, stats: EngineStats, max_groups: int) -> None:
        super().__init__(rule, stats, max_groups)
        if rule.sequence is None:
            msg = f"rule {rule.id} has no sequence block"
            raise ValueError(msg)
        self.spec: SequenceSpec = rule.sequence
        self.groups: OrderedDict[GroupKey, _SequenceGroup] = OrderedDict()

    def state_size(self) -> int:
        return sum(g.size() for g in self.groups.values()) + len(self.groups)

    def idle(self, now: datetime) -> None:
        self._expire_groups(now)

    def _expire_groups(self, now: datetime) -> None:
        within = self.spec.within
        while self.groups:
            key, group = next(iter(self.groups.items()))
            if now - group.last_seen < within:
                break
            del self.groups[key]
            self.stats.groups_expired += 1

    def process(self, event: Event) -> list[Alert]:
        now = event.timestamp
        self._expire_groups(now)
        if not self.rule.matches_filter(event):
            return []
        key = _group_key(event, self.spec.by)
        if key is None:
            self.stats.ungrouped_events += 1
            return []
        group = self.groups.pop(key, None)
        if group is None:
            group = _SequenceGroup()
            if len(self.groups) >= self.max_groups:
                self.groups.popitem(last=False)
                self.stats.groups_evicted += 1
        group.last_seen = now
        self.groups[key] = group
        steps = self.spec.steps
        within = self.spec.within

        if group.step > 0 and group.start is not None and now - group.start >= within:
            # Expired: start over with this event, keeping step-1 matches still in the window.
            kept = deque(s for s in group.first if now - s.timestamp < within)
            group = _SequenceGroup()
            group.first = kept
            group.last_seen = now
            self.groups[key] = group

        if group.step == 0:
            self._first_step(group, event)
            return []

        if group.step == len(steps):  # completed
            last = steps[-1]
            if self.rule.selection_matches(last.selection, event):
                # Later final-step events raise further alerts with the earlier steps' events.
                group.extra.append(_Seen(now, event.id))
                if len(group.extra) < last.count_gte:
                    return []
                seen, group.extra = group.prefix + group.extra, []
                return [self._alert(seen, key)]
            # New first-step events build up a fresh sequence, which replaces this one once its
            # first step completes (a second sign-in starts a new 30-minute window).
            self._first_step(group, event, restart=True)
            return []

        step = steps[group.step]
        if not self.rule.selection_matches(step.selection, event):
            if group.step == 1 and group.count == 0:
                # Nothing after step 1 has matched: a newer first step moves the window.
                self._first_step(group, event)
            return []
        group.matched.append(_Seen(now, event.id))
        group.count += 1
        if group.count < step.count_gte:
            return []
        group.step, group.count = group.step + 1, 0
        if group.step < len(steps):
            return []
        group.prefix = group.matched[: len(group.matched) - steps[-1].count_gte]
        return [self._alert(group.matched, key)]

    def _first_step(self, group: _SequenceGroup, event: Event, *, restart: bool = False) -> bool:
        """Count ``event`` towards step 1; start the sequence when the count is reached.

        With ``restart`` (the group already completed once), starting replaces the completed
        sequence. Returns whether a sequence started.
        """
        first = self.spec.steps[0]
        if not self.rule.selection_matches(first.selection, event):
            return False
        now = event.timestamp
        group.first.append(_Seen(now, event.id))
        while group.first and now - group.first[0].timestamp >= self.spec.within:
            group.first.popleft()
        if len(group.first) < first.count_gte:
            return False
        if restart:
            group.prefix, group.extra = [], []
        group.start = group.first[0].timestamp
        group.matched = list(group.first)
        group.first.clear()
        group.step, group.count = 1, 0
        return True

    def _alert(self, seen: Sequence[_Seen], key: GroupKey) -> Alert:
        steps = self.spec.steps
        names = " then ".join(f"{s.count_gte} x {s.selection}" for s in steps)
        explanation = f"{names} for {_describe(key)} within {_format_duration(self.spec.within)}"
        return _build_alert(self.rule, seen, len(seen), dict(key), explanation)


def _format_duration(value: timedelta) -> str:
    seconds = int(value.total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


# ---------------------------------------------------------------- engine


@dataclass(order=True)
class _Pending:
    timestamp: datetime
    event_id: str
    event: Event = field(compare=False)


class RuleEngine:
    """Evaluate compiled rules over events, one event at a time.

    Args:
        rules: Compiled rules to evaluate.
        lateness: How far behind the newest timestamp an event may arrive and still be processed
            in order.
        reference_time: Optional "now" for rejecting future timestamps (pass the current time for
            live data; omit for archived logs). The engine never reads the clock itself.
        max_future: How far after ``reference_time`` a timestamp may be.
        max_buffered: Upper bound on events held in the reorder buffer.
        max_groups: Upper bound on groups (entities) tracked per stateful rule.
        ordered: Evaluate each event as it arrives, without a reorder buffer (``lateness``
            is ignored); an event earlier than the last one evaluated is late, and only the
            stateless rules evaluate it.
    """

    def __init__(
        self,
        rules: Iterable[CompiledRule],
        *,
        lateness: timedelta = timedelta(0),
        reference_time: datetime | None = None,
        max_future: timedelta = timedelta(days=1),
        max_buffered: int = 100_000,
        max_groups: int = 50_000,
        ordered: bool = False,
    ) -> None:
        if lateness < timedelta(0):
            msg = "lateness must not be negative"
            raise ValueError(msg)
        self.lateness = lateness
        self.ordered = ordered
        self.max_future = max_future
        self.limit = reference_time + max_future if reference_time is not None else None
        self.max_buffered = max_buffered
        self.stats = EngineStats()
        self._buffer: list[_Pending] = []
        self._watermark: datetime | None = None
        self._released: tuple[datetime, str] | None = None
        self._evaluators: list[_Evaluator] = []
        #: By kind of event, the evaluators it concerns, in their order.
        self._concerned: dict[tuple[str, str, str], tuple[_Evaluator, ...]] = {}
        self._until_idle = IDLE_EVERY
        for rule in rules:
            if rule.aggregate is not None:
                self._evaluators.append(_AggregateEvaluator(rule, self.stats, max_groups))
            elif rule.sequence is not None:
                self._evaluators.append(_SequenceEvaluator(rule, self.stats, max_groups))
            else:
                self._evaluators.append(_StatelessEvaluator(rule, self.stats, max_groups))

    def set_reference_time(self, reference_time: datetime) -> None:
        """Move "now" forward, for an engine that runs for longer than ``max_future``."""
        self.limit = reference_time + self.max_future

    def process(self, event: Event) -> list[Alert]:
        """Accept one event; return the alerts raised by events released from the buffer."""
        self.stats.events_in += 1
        if self.limit is not None and event.timestamp > self.limit:
            self.stats.future_events += 1
            return []
        if self.ordered:
            if self._released is not None and event.timestamp < self._released[0]:
                self.stats.late_events += 1
                return self._release_stateless(event)
            if self._watermark is None or event.timestamp > self._watermark:
                self._watermark = event.timestamp
            return self._release(event)
        if self._released is not None and (event.timestamp, event.id) < self._released:
            self.stats.late_events += 1
            return []
        heapq.heappush(self._buffer, _Pending(event.timestamp, event.id, event))
        if self._watermark is None or event.timestamp > self._watermark:
            self._watermark = event.timestamp
        alerts: list[Alert] = []
        horizon = self._watermark - self.lateness
        # Strictly older than the horizon: events at the horizon may still have ties to come.
        while self._buffer and (
            self._buffer[0].timestamp < horizon or len(self._buffer) > self.max_buffered
        ):
            if len(self._buffer) > self.max_buffered and self._buffer[0].timestamp >= horizon:
                self.stats.buffer_overflows += 1
            alerts.extend(self._release(heapq.heappop(self._buffer).event))
        return alerts

    def flush(self) -> list[Alert]:
        """Release every buffered event (a quiet input). Safe to call more than once.

        Events waiting for an ``unless_followed`` time keep waiting: more input may follow.
        """
        alerts: list[Alert] = []
        while self._buffer:
            alerts.extend(self._release(heapq.heappop(self._buffer).event))
        return alerts

    def finish(self) -> list[Alert]:
        """End of the input: release every buffered event, then decide every waiting one.

        Safe to call more than once.
        """
        alerts = self.flush()
        self._idle()
        for evaluator in self._evaluators:
            found = evaluator.finish()
            self.stats.alerts += len(found)
            alerts.extend(found)
        return alerts

    def run(self, events: Iterable[Event]) -> Iterator[Alert]:
        """Process an entire input and finish at the end."""
        for event in events:
            yield from self.process(event)
        yield from self.finish()

    def state_size(self) -> dict[str, int]:
        """Current amount of held state, for monitoring and tests."""
        self._idle()
        return {
            "buffered_events": len(self._buffer),
            "rule_state": sum(e.state_size() for e in self._evaluators),
            "waiting_events": sum(e.waiting_size() for e in self._evaluators),
        }

    def _release_stateless(self, event: Event) -> list[Alert]:
        """A late event in ordered mode: only rules that look at one event at a time see it."""
        self.stats.late_evaluated += 1
        alerts: list[Alert] = []
        for evaluator in self._for(event):
            if isinstance(evaluator, _StatelessEvaluator):
                alerts.extend(evaluator.process(event))
        self.stats.alerts += len(alerts)
        return alerts

    def _release(self, event: Event) -> list[Alert]:
        self._released = (event.timestamp, event.id)
        self.stats.events_evaluated += 1
        alerts: list[Alert] = []
        for evaluator in self._for(event):
            alerts.extend(evaluator.process(event))
        self.stats.alerts += len(alerts)
        self._until_idle -= 1
        if self._until_idle <= 0:
            self._idle()
        return alerts

    def _for(self, event: Event) -> tuple[_Evaluator, ...]:
        """The evaluators ``event`` concerns. Most events are of a few kinds, and most rules ask
        for one kind, so nearly all rules are left out without being asked."""
        kind = (event.event.category.value, event.log_source, event.event.action)
        found = self._concerned.get(kind)
        if found is None:
            if len(self._concerned) >= MAX_KINDS:  # a log can make up as many as it likes
                self._concerned.clear()
            found = tuple(e for e in self._evaluators if e.concerns(event))
            self._concerned[kind] = found
        return found

    def _idle(self) -> None:
        """Let every rule drop what is too old, also those no event concerned lately."""
        self._until_idle = IDLE_EVERY
        if self._released is not None:
            for evaluator in self._evaluators:
                evaluator.idle(self._released[0])
