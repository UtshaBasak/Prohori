# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Process starts by polling (step 46b), with fake process lists, and in the hub."""

import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from prohori.endpoint.sensors import SECURITY_CHANNEL, SYSMON_CHANNEL, Channel, SensorHub
from prohori.endpoint.sensors.channels import event_query
from prohori.endpoint.sensors.hub import POLLER, ChannelState
from prohori.endpoint.sensors.poller import MAX_NEW, ProcessInfo, ProcessPoller
from prohori.schema import Event
from tests.unit.endpoint.sensor_fakes import T0, Clock, FakeSource, security_process

SERVICE_PID = 500
SYSMON = Channel(SYSMON_CHANNEL, "*", "process starts", always_present=False)
SECURITY = Channel(SECURITY_CHANNEL, event_query([4688]), "process starts (4688)")


class Processes:
    def __init__(self) -> None:
        self.running: list[ProcessInfo] = []

    def __call__(self) -> list[ProcessInfo]:
        return list(self.running)

    def start(self, pid: int, started: float, *, parent: int = 1, name: str = "x.exe") -> None:
        self.running.append(
            ProcessInfo(
                pid,
                started,
                name,
                f"C:\\Tools\\{name}",
                f"{name} --run",
                parent,
                "PC01\\alice",
            )
        )


def test_the_first_list_is_a_baseline_and_new_processes_are_events() -> None:
    processes = Processes()
    processes.start(10, 100.0)
    poller = ProcessPoller(processes, host="PC01")
    assert poller.poll(T0) == []
    processes.start(11, 105.0, name="tool.exe")
    (event,) = poller.poll(T0 + timedelta(seconds=1))
    assert event.event.action == "process.created"
    assert event.log_source == "process-poll"
    assert event.timestamp == T0 + timedelta(seconds=1)  # when seen, not when started
    assert event.process is not None
    assert event.process.pid == 11
    assert event.process.name == "tool.exe"
    assert event.process.command_line == "tool.exe --run"
    assert event.process.parent is not None
    assert event.process.parent.pid == 1
    assert event.user.name == "alice"
    assert event.host == "pc01"
    assert str(event.extra["started"]).startswith("1970-01-01T00:01:45")
    assert poller.poll(T0 + timedelta(seconds=2)) == []


def test_a_reused_pid_is_a_new_process() -> None:
    processes = Processes()
    processes.start(10, 100.0)
    poller = ProcessPoller(processes, host="pc01")
    poller.poll(T0)
    processes.running.clear()
    processes.start(10, 200.0)
    assert len(poller.poll(T0)) == 1


def test_a_flood_of_new_processes_is_cut() -> None:
    processes = Processes()
    poller = ProcessPoller(processes, host="pc01")
    poller.poll(T0)
    for pid in range(MAX_NEW + 10):
        processes.start(1000 + pid, float(pid))
    assert len(poller.poll(T0)) == MAX_NEW
    assert poller.cut == 10


def test_reset_makes_the_next_list_a_baseline() -> None:
    processes = Processes()
    poller = ProcessPoller(processes, host="pc01")
    poller.poll(T0)
    processes.start(11, 1.0)
    poller.reset()
    assert poller.poll(T0) == []


# ---------------------------------------------------------------------- in the hub


class Settings:
    def __init__(self, values: Mapping[str, bool | None]) -> None:
        self.values = values

    def settings(self) -> Mapping[str, bool | None]:
        return self.values


def _hub(
    clock: Clock, processes: Processes, *, audited: bool | None = None
) -> tuple[SensorHub, list[Event]]:
    fed: list[Event] = []
    hub = SensorHub(
        FakeSource(),
        channels=(SYSMON, SECURITY),
        own_pids={SERVICE_PID},
        now=clock.now,
        monotonic=clock.monotonic,
        start_wait=0.0,
        probe=Settings({"process_creation_audit": audited}),
        poller=ProcessPoller(processes, host="pc01"),
    )
    hub.refresh_settings()
    return hub, fed


def _row(hub: SensorHub) -> dict[str, object]:
    row: dict[str, object] = next(c for c in hub.status()["channels"] if c["name"] == POLLER)
    return row


def test_with_nothing_logging_process_starts_the_hub_polls() -> None:
    clock, processes = Clock(), Processes()
    processes.start(10, 1.0)
    hub, fed = _hub(clock, processes)
    hub.drain(fed.extend, 0)  # baseline
    processes.start(11, 2.0)
    processes.start(12, 3.0, parent=SERVICE_PID)  # Prohori's own
    clock.advance(1.0)
    hub.drain(fed.extend, 0)
    clock.advance(1.0)
    hub.drain(fed.extend, 0)
    assert [e.process.pid for e in fed if e.process] == [11]
    row = _row(hub)
    assert row["state"] == "reading"
    assert row["own"] == 1
    assert any("listing the processes once a second" in g for g in hub.status()["gaps"])


def test_unknown_auditing_counts_as_off_and_audited_starts_stop_polling() -> None:
    clock, processes = Clock(), Processes()
    hub, fed = _hub(clock, processes, audited=None)
    hub.drain(fed.extend, 0)
    assert _row(hub)["state"] == "reading"
    audited, _fed = _hub(clock, processes, audited=True)
    audited.drain(_fed.extend, 0)
    assert _row(audited)["state"] == "idle"
    assert not any("listing the processes" in g for g in audited.status()["gaps"])


def test_polling_stops_while_sysmon_is_read_and_restarts_with_a_baseline() -> None:
    clock, processes = Clock(), Processes()
    hub, fed = _hub(clock, processes)
    hub.drain(fed.extend, 0)
    hub.stats[SYSMON_CHANNEL].state = ChannelState.READING
    clock.advance(1.0)
    processes.start(11, 2.0)
    hub.drain(fed.extend, 0)
    assert _row(hub)["state"] == "idle"
    hub.stats[SYSMON_CHANNEL].state = ChannelState.MISSING  # Sysmon was removed
    clock.advance(1.0)
    processes.start(12, 3.0)
    hub.drain(fed.extend, 0)  # a new baseline: 11 and 12 were not seen being started
    clock.advance(1.0)
    hub.drain(fed.extend, 0)
    assert fed == []


def test_a_failing_process_list_is_a_gap() -> None:
    def broken() -> list[ProcessInfo]:
        raise OSError("access denied")

    clock = Clock()
    hub = SensorHub(
        FakeSource(),
        channels=(SYSMON,),
        now=clock.now,
        monotonic=clock.monotonic,
        start_wait=0.0,
        poller=ProcessPoller(broken, host="pc01"),
    )
    hub.drain(lambda _events: None, 0)
    assert _row(hub)["state"] == "failed"
    assert any("Listing the processes failed: access denied" in g for g in hub.status()["gaps"])


def test_security_process_starts_are_skipped_while_sysmon_is_read() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub, fed = _hub(clock, Processes(), audited=True)
    hub.stats[SYSMON_CHANNEL].state = ChannelState.READING
    hub.put([security_process(1, T0, pid=900, parent=1, command_line="x")])
    hub.drain(fed.extend, 0)
    security = next(c for c in hub.status()["channels"] if c["name"] == SECURITY_CHANNEL)
    assert fed == []
    assert security["skipped"] == 1
    hub.stats[SYSMON_CHANNEL].state = ChannelState.MISSING
    hub.put([security_process(2, T0, pid=901, parent=1, command_line="x")])
    hub.drain(fed.extend, 0)
    assert [e.process.pid for e in fed if e.process] == [901]


def test_once_started_the_hub_polls_on_its_own_thread() -> None:
    processes = Processes()
    hub = SensorHub(
        FakeSource(),
        channels=(SECURITY,),
        now=lambda: datetime.now(UTC),
        hold=timedelta(0),
        start_wait=0.0,
        poller=ProcessPoller(processes, host="pc01"),
        poll_every=timedelta(seconds=0.01),
    )
    fed: list[Event] = []
    hub.start()
    try:
        deadline = time.monotonic() + 5
        while _row(hub)["state"] != "reading" and time.monotonic() < deadline:
            time.sleep(0.01)
        processes.start(11, 2.0)
        while not fed and time.monotonic() < deadline:
            hub.drain(fed.extend, 0.01)
    finally:
        hub.stop()
    assert [e.process.pid for e in fed if e.process] == [11]
