# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Running the stages: the lite-mode runner, and :func:`serve` for one stage per process.

**Lite mode** (:class:`LitePipeline`) runs every stage in one process, taking turns.

Each round, the producers publish new lines and every stage processes one batch, in pipeline
order. :meth:`LitePipeline.drain` repeats rounds until nothing moves; :meth:`LitePipeline.finish`
then lets each stage release what it still holds (the rule engine's reorder buffer, open
incidents) and drains again, stage by stage, so the last incidents reach the database.

Shutdown is graceful: :meth:`LitePipeline.follow` stops between rounds when its ``stop`` event is
set (the command sets it on Ctrl+C or SIGTERM), finishes the stages and commits.

**The Docker stack** runs each stage in its own container over Kafka with :func:`serve`, which
loops until it is stopped and touches a heartbeat file the container's health check reads. A
stopped stateful stage does not release what it holds; it rebuilds it on the next start.
"""

import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

from prohori.enrich import Enricher
from prohori.incidents import IncidentSettings
from prohori.pipeline.postgres import PostgresSink
from prohori.pipeline.producers import FileTailer
from prohori.pipeline.sink import DuckDBSink, Sink
from prohori.pipeline.stages import Detector, IncidentStage, Normaliser, ParserSettings, Stage
from prohori.pipeline.transport import Transport
from prohori.rules import CompiledRule
from prohori.schema import Incident
from prohori.suppress import NO_SUPPRESSIONS, Suppressions

#: Messages each stage reads per input and round.
BATCH_SIZE = 500
#: Longest default wait, in seconds, before quiet live logs' open incidents are written. The hold
#: time is far longer with a 24-hour rule (PRH-AUTH-006), and nobody following a log waits a day.
MAX_DEFAULT_IDLE_CLOSE = 3600.0
#: The stages, in pipeline order.
STAGES = ("normalise", "detect", "incidents", "sink")


@dataclass(frozen=True)
class LiteSettings:
    """Everything that shapes a lite-mode run."""

    rules: Sequence[CompiledRule]
    database: Path
    parsers: ParserSettings = field(default_factory=ParserSettings)
    incidents: IncidentSettings = field(default_factory=IncidentSettings)
    lateness: timedelta = timedelta(minutes=5)
    enricher: Enricher | None = None
    enrichment: str = "none"
    follow: bool = False  # live logs: reject future timestamps, close incidents when quiet
    #: Seconds without new alerts after which open incidents are written (default when
    #: following: the incident hold time, at most an hour; never otherwise).
    idle_close: float | None = None
    #: Applied by the detector (alerts are marked, not dropped) and the incident stage (marked
    #: alerts never join an incident; allow-listed addresses get no reputation points).
    suppressions: Suppressions = NO_SUPPRESSIONS
    #: Called with each incident after it is published (``--notify``); errors are counted.
    on_incident: Callable[[Incident], None] | None = None


def make_stage(
    name: str,
    transport: Transport,
    settings: LiteSettings,
    *,
    postgres: str | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Stage:
    """Create the stage called ``name`` (see :data:`STAGES`).

    The sink writes to PostgreSQL when ``postgres`` (a connection string) is given and to the
    DuckDB file in ``settings.database`` otherwise.
    """
    if name == "normalise":
        return Normaliser(transport, settings.parsers)
    if name == "detect":
        return Detector(
            transport,
            settings.rules,
            lateness=settings.lateness,
            live=settings.follow,
            suppressions=settings.suppressions,
        )
    if name == "incidents":
        stage = IncidentStage(
            transport,
            settings.rules,
            settings=settings.incidents,
            lateness=settings.lateness,
            enricher=settings.enricher,
            enrichment=settings.enrichment,
            clock=clock,
            suppressions=settings.suppressions,
            on_incident=settings.on_incident,
        )
        if settings.idle_close is not None:
            stage.idle_close = settings.idle_close
        elif settings.follow:
            stage.idle_close = min(stage.hold.total_seconds(), MAX_DEFAULT_IDLE_CLOSE)
        return stage
    if name == "sink":
        if postgres:
            return PostgresSink(transport, postgres)
        return DuckDBSink(transport, settings.database)
    msg = f"unknown stage {name!r}; choose from {', '.join(STAGES)}"
    raise ValueError(msg)


def serve(
    stages: Sequence[Stage],
    stop: threading.Event,
    *,
    poll_interval: float = 0.5,
    idle_after: float = 10.0,
    heartbeat: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
    batch_size: int = BATCH_SIZE,
    max_rounds: int | None = None,
) -> int:
    """Run ``stages`` until ``stop`` is set, then stop them; return the number of rounds.

    After ``idle_after`` quiet seconds each stage's :meth:`~Stage.idle` runs once (the detector
    releases its reorder buffer). ``heartbeat`` is touched after every round, so a health check
    can tell a stuck process from a quiet one. An error stops the loop without finishing or
    committing, so the batch is delivered again after a restart.

    When stopped, stateless stages finish; stateful ones (the detector and the incident stage)
    keep what they hold, because they rebuild it from their topics on the next start. Releasing
    it would write alerts and incidents that are not final, next to the final ones written after
    the restart.
    """
    if heartbeat is not None:
        heartbeat.touch()
    for stage in stages:
        stage.progress = heartbeat.touch if heartbeat is not None else None
        stage.start()
    quiet_since: float | None = None
    rounds = 0
    while not stop.is_set() and (max_rounds is None or rounds < max_rounds):
        rounds += 1
        moved = sum(stage.step(batch_size) for stage in stages)
        if heartbeat is not None:
            heartbeat.touch()
        if moved:
            quiet_since = None
            continue
        now = clock()
        if quiet_since is None:
            quiet_since = now
        elif now - quiet_since >= idle_after:
            for stage in stages:
                stage.idle()
            quiet_since = None
        stop.wait(poll_interval)
    for stage in stages:
        if stage.stateful:
            stage.transport.flush()
        else:
            stage.finish()
    return rounds


class LitePipeline:
    """The four consumers over one transport.

    Args:
        transport: Where the topics live (a :class:`~prohori.pipeline.transport.FileTransport`
            for runs that survive restarts).
        settings: Rules, database path and options.
        clock: Monotonic clock in seconds (tests pass a fake one).
    """

    def __init__(
        self,
        transport: Transport,
        settings: LiteSettings,
        *,
        clock: Callable[[], float] = time.monotonic,
        batch_size: int = BATCH_SIZE,
    ) -> None:
        self.transport = transport
        self.settings = settings
        self.clock = clock
        self.batch_size = batch_size
        stages = {name: make_stage(name, transport, settings, clock=clock) for name in STAGES}
        self.normaliser = cast(Normaliser, stages["normalise"])
        self.detector = cast(Detector, stages["detect"])
        self.incidents = cast(IncidentStage, stages["incidents"])
        self.sink = cast(Sink, stages["sink"])
        self.stages: tuple[Stage, ...] = (self.normaliser, self.detector, self.incidents, self.sink)
        self.rounds = 0
        self.lines = 0
        self.started = False

    def start(self) -> None:
        """Prepare the stages (stateful ones rebuild their state from the start of the topics)."""
        for stage in self.stages:
            stage.start()
        self.started = True

    def round(self) -> int:
        """One batch per stage; return the number of messages read."""
        self.rounds += 1
        return sum(stage.step(self.batch_size) for stage in self.stages)

    def drain(self) -> int:
        """Run rounds until a round reads nothing; return the messages read."""
        total = 0
        while moved := self.round():
            total += moved
        return total

    def finish(self) -> None:
        """Release held state stage by stage, draining after each, so everything is written."""
        self.drain()
        for stage in self.stages:
            stage.finish()
            self.drain()

    def run(self) -> dict[str, Any]:
        """Process everything already published (a replay) and return the metrics."""
        if not self.started:
            self.start()
        self.finish()
        return self.metrics()

    def follow(
        self,
        tailers: Sequence[FileTailer],
        stop: threading.Event,
        *,
        poll_interval: float = 1.0,
        idle_flush: float = 10.0,
        max_rounds: int | None = None,
    ) -> dict[str, Any]:
        """Tail files until ``stop`` is set, then finish and return the metrics.

        After ``idle_flush`` seconds without new lines the rule engine releases the events it is
        holding for reordering, so the last alerts of a quiet log are not delayed indefinitely.
        """
        if not self.started:
            self.start()
        quiet_since: float | None = None
        rounds = 0
        while not stop.is_set() and (max_rounds is None or rounds < max_rounds):
            rounds += 1
            produced = sum(tailer.poll() for tailer in tailers)
            self.lines += produced
            moved = self.drain()
            if produced or moved:
                quiet_since = None
                continue
            now = self.clock()
            if quiet_since is None:
                quiet_since = now
            elif now - quiet_since >= idle_flush:
                for stage in self.stages:
                    stage.idle()
                self.drain()
                quiet_since = None
            stop.wait(poll_interval)
        self.finish()
        for tailer in tailers:
            tailer.close()
        return self.metrics()

    def metrics(self) -> dict[str, Any]:
        """Counters for every stage, the parser and rule engine totals and the table sizes."""
        stages = {stage.name: stage.metrics.as_dict() for stage in self.stages}
        return {
            "rounds": self.rounds,
            "lines_tailed": self.lines,
            "stages": stages,
            "parse": self.normaliser.parse_counts(),
            "engine": self.detector.engine_counts,
            "tables": self.sink.counts(),
        }

    def close(self) -> None:
        self.sink.close()
        self.transport.close()
        if self.settings.enricher is not None:
            self.settings.enricher.close()
