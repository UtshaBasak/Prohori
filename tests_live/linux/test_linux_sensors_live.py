# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live events of a real Linux (a disposable GitHub machine only; see ``conftest.py``): program
starts from the kernel, entries from the journal, and how soon both reach the rules."""

import os
import statistics
import subprocess
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime

import pytest

from prohori.endpoint.sensors import SensorHub
from prohori.endpoint.sensors import linux as sensors
from prohori.endpoint.sensors.poller import ProcessPoller
from prohori.schema import Event
from tests_live.linux.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Linux tests run only on GitHub machines", allow_module_level=True)

P95_LIMIT = 1.0
MESSAGE = "Failed password for root from {} port 4242 ssh2"


class Watch:
    def __init__(self) -> None:
        self.hub = SensorHub(
            sensors.LinuxEventSource(lambda: datetime.now(UTC)),
            channels=sensors.LINUX_CHANNELS,
            parser=sensors.LinuxEventParser(),
            process_channel=sensors.PROCESS_CHANNEL,
            now=lambda: datetime.now(UTC),
            poller=ProcessPoller(),
        )
        self.events: list[tuple[float, Event]] = []

    def _keep(self, batch: list[Event]) -> None:
        self.events.extend((time.monotonic(), event) for event in batch)

    def until(self, wanted: Callable[[Event], bool], within: float = 10) -> float | None:
        """When the wanted event reached the rules, or ``None``."""
        deadline = time.monotonic() + within
        while time.monotonic() < deadline:
            self.hub.drain(self._keep, 0.02)
            for when, event in self.events:
                if wanted(event):
                    return when
        return None


@pytest.fixture(scope="module")
def watch() -> Iterator[Watch]:
    started = Watch()
    started.hub.start()
    deadline = time.monotonic() + 15
    names = {c.name for c in sensors.LINUX_CHANNELS}
    while any(
        c["state"] == "starting" for c in started.hub.status()["channels"] if c["name"] in names
    ):
        assert time.monotonic() < deadline
        time.sleep(0.1)
    channels = {c["name"]: c for c in started.hub.status()["channels"]}
    print({name: (c["state"], c["note"]) for name, c in channels.items()})
    assert {channels[c.name]["state"] for c in sensors.LINUX_CHANNELS} == {"reading"}
    yield started
    started.hub.stop()


def test_a_program_start_reaches_the_rules_in_time(watch: Watch) -> None:
    took = []
    for number in range(20):
        mark = f"2.{number:04d}7"

        def wanted(event: Event, mark: str = mark) -> bool:
            command = event.process.command_line if event.process else None
            return mark in (command or "")

        begun = time.monotonic()
        with subprocess.Popen(["/usr/bin/sleep", mark]) as process:
            when = watch.until(wanted)
            process.kill()
        assert when is not None, watch.hub.status()
        took.append(when - begun)
        event = next(e for _, e in watch.events if wanted(e))
        assert event.process is not None
        assert event.process.pid == process.pid
        assert event.process.parent is not None
        assert event.process.parent.pid == os.getpid()
        assert event.process.parent.name
    p95 = statistics.quantiles(took, n=20, method="inclusive")[-1]
    print(f"start to rules: median {statistics.median(took):.3f} s, p95 {p95:.3f} s, n 20")
    assert p95 < P95_LIMIT


def test_how_many_very_short_programs_are_seen(watch: Watch) -> None:
    """Measured, not required: a program can end before its name is read."""
    before = watch.hub.status()["channels"][0]["received"]
    for _ in range(100):
        subprocess.run(["/usr/bin/true"], check=True)
    watch.until(lambda _: False, within=2)
    seen = watch.hub.status()["channels"][0]["received"] - before
    print(f"seen of 100 programs that end at once: {seen}")


def test_the_journal_is_read_and_forged_entries_are_not(watch: Watch) -> None:
    logger = ["/usr/bin/logger", "-t", "sshd"]
    forged, real = MESSAGE.format("203.0.113.66"), MESSAGE.format("203.0.113.9")
    subprocess.run(["/usr/bin/sudo", "-u", "nobody", *logger, forged], check=True)
    subprocess.run([*logger, real], check=True)  # as root, like sshd itself
    assert watch.until(lambda e: str(e.source.ip) == "203.0.113.9") is not None, watch.hub.status()
    assert watch.until(lambda e: str(e.source.ip) == "203.0.113.66", within=2) is None
