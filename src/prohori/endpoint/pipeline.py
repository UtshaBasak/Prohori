# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The low-latency endpoint path: events -> rules -> alerts -> policy decisions (ADR-0062).

It reuses the pipeline's in-memory transport and detector stage, with two differences from log
replay:

- **Each event is evaluated on arrival** (``RuleEngine(ordered=True)``). Log files are held in a
  reorder buffer for up to five minutes, because their lines can arrive out of order; a live
  Windows event channel delivers in time order, so a single-event rule alerts at once. An event
  older than one already evaluated (a slow channel such as Sysmon, behind a faster one) is late:
  the single-event rules still evaluate it, the threshold and sequence rules do not.
- **Decisions are made on alerts, never on incidents.** An incident waits to group related
  alerts; a response cannot wait for that.

The clock is the operating system's (:meth:`OperatingSystem.now`), so on ``FakeOS`` the whole
path is deterministic. Nothing here acts on the machine:
:class:`~prohori.endpoint.response.ResponseEngine` carries out the decisions.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from prohori.endpoint.attribution import Attribution
from prohori.endpoint.audit import AuditLog
from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.policy import DEFAULT_POLICY, Decision, Policy, decide
from prohori.pipeline.messages import Topic
from prohori.pipeline.stages import Detector
from prohori.pipeline.transport import MemoryTransport
from prohori.rules import CompiledRule
from prohori.schema import Alert, Event
from prohori.suppress import NO_SUPPRESSIONS, Suppressions

#: The consumer group that reads alerts to decide on them.
DECIDE_GROUP = "endpoint-decide"
MAX_BATCH = 500
#: So long the same alert about the same program is a repeat.
REPEAT = timedelta(hours=1)
MAX_TOLD = 2000


@dataclass(frozen=True)
class Response:
    """An alert and what the policy says to do about it."""

    alert: Alert
    decision: Decision
    #: The same rule about the same program not long ago. It is written down and answered like any
    #: other, but not counted or listed again for a person.
    repeat: bool = False


@dataclass
class PathCounts:
    """What could go wrong silently. Any nonzero count means an event was not evaluated by
    every rule."""

    events: int = 0
    alerts: int = 0
    late_events: int = 0
    #: Of the late events, those the single-event rules still evaluated (all of them, live).
    late_evaluated: int = 0
    future_events: int = 0
    duplicates: int = 0
    dead_letters: int = 0
    extra: dict[str, int] = field(default_factory=dict)

    @property
    def lost(self) -> int:
        """Events that some or all rules never saw: late ones (missed by the threshold and
        sequence rules), future ones and unreadable ones."""
        return self.late_events + self.future_events + self.dead_letters


def record_response(audit: AuditLog, response: Response) -> None:
    """Write an alert and its decision to the audit log."""
    alert, decision = response.alert, response.decision
    audit.append(
        "alert",
        {
            "id": alert.id,
            "rule": alert.detector_id,
            "severity": alert.severity.value,
            "title": alert.title,
            "entities": dict(alert.entities),
            "first_seen": alert.first_seen.isoformat(),
            "last_seen": alert.last_seen.isoformat(),
            **({"repeat": True} if response.repeat else {}),
        },
    )
    audit.append(
        "decision",
        {
            "alert": alert.id,
            "outcome": decision.outcome.value,
            "mode": decision.mode.value,
            "actions": [a.value for a in decision.actions],
            "playbook": decision.playbook.id if decision.playbook else None,
            "allow": decision.allow.id if decision.allow else None,
            "dropped": [a.value for a, _ in decision.dropped],
            "reasons": list(decision.reasons),
        },
    )


class Repeats:
    """Which alerts say what was said a moment ago: the same rule about the very same process, or
    the same AI agent with all it started. What goes on for hours is told once an hour."""

    def __init__(self) -> None:
        self._told: dict[tuple[str, str], datetime] = {}

    def is_one(self, alert: Alert, now: datetime) -> bool:
        named = alert.entities
        whom = named.get("extra.agent_root") or (
            f"{named['process.pid']} {named.get('process.executable', '')}"
            if named.get("process.pid")
            else ""
        )
        if not whom:  # nobody knows whether it is the same program
            return False
        key = (alert.detector_id, whom)
        before = self._told.get(key)
        if before is not None and timedelta(0) <= now - before < REPEAT:
            return True
        self._told[key] = now
        if len(self._told) > MAX_TOLD:
            self._told = {k: when for k, when in self._told.items() if now - when < REPEAT}
            while len(self._told) > MAX_TOLD:
                del self._told[next(iter(self._told))]
        return False


class EndpointPath:
    """Feed events in time order; get each alert with its policy decision back at once."""

    def __init__(
        self,
        machine: OperatingSystem,
        rules: Sequence[CompiledRule],
        policy: Policy = DEFAULT_POLICY,
        *,
        suppressions: Suppressions = NO_SUPPRESSIONS,
        audit: AuditLog | None = None,
        attribution: Attribution | None = None,
    ) -> None:
        self.machine = machine
        #: Tags the events of AI agents' processes before the rules see them (off when ``None``).
        self.attribution = attribution
        #: Where each alert and decision is recorded (off by default; the service turns it on).
        self.audit = audit
        self.policy = policy
        self.transport = MemoryTransport()
        self.detector = Detector(
            self.transport,
            rules,
            lateness=timedelta(0),
            live=True,
            now=machine.now,
            suppressions=suppressions,
            ordered=True,
        )
        self.detector.start()
        self._events = 0
        self._repeats = Repeats()

    def feed(self, events: Iterable[Event]) -> list[Response]:
        """Evaluate ``events`` (oldest first) and return the new alerts with their decisions."""
        if self.attribution is not None:
            events = self.attribution.feed(events)
        for event in events:
            self.transport.publish(Topic.EVENTS, event.id, event.model_dump(mode="json"))
            self._events += 1
        while self.detector.step(MAX_BATCH):
            pass
        return self._decide()

    def finish(self) -> list[Response]:
        """End of input: rules waiting for a follow-up decide now (as not followed)."""
        self.detector.finish()
        return self._decide()

    def _decide(self) -> list[Response]:
        responses: list[Response] = []
        while records := self.transport.poll(Topic.ALERTS, DECIDE_GROUP, MAX_BATCH):
            for record in records:
                alert = Alert.model_validate(record.value)
                again = self._repeats.is_one(alert, self.machine.now())
                response = Response(alert, decide(alert, self.policy), repeat=again)
                responses.append(response)
                if self.audit is not None:
                    record_response(self.audit, response)
            self.transport.commit(records[-1], DECIDE_GROUP)
        self.transport.forget_read()  # the service runs for months
        return responses

    @property
    def counts(self) -> PathCounts:
        engine = self.detector.engine.stats
        return PathCounts(
            events=self._events,
            alerts=self.detector.metrics.produced,
            late_events=engine.late_events,
            late_evaluated=engine.late_evaluated,
            future_events=engine.future_events,
            duplicates=self.detector.metrics.duplicates,
            dead_letters=self.detector.metrics.dead_letters,
            extra=dict(self.detector.metrics.extra),
        )
