# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The live sensor hub, with fake channels and synthetic events (no real event log)."""

import time
from collections.abc import Mapping
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from prohori.endpoint.os import FakeOS
from prohori.endpoint.pipeline import EndpointPath
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors import (
    CHANNELS,
    SECURITY_CHANNEL,
    SYSMON_CHANNEL,
    BookmarkStore,
    Channel,
    ChannelState,
    RenderedEvent,
    SensorHub,
    record_id_of,
)
from prohori.endpoint.sensors.channels import HISTORY_CHANNELS, MAX_IDS_PER_QUERY, event_query
from prohori.endpoint.sensors.hub import MAX_LIVE_XML
from prohori.parsers.windows import OTHER_EVENTS, PROVIDER_CHANNELS
from prohori.schema import Event
from tests.unit.endpoint.sensor_fakes import (
    T0,
    Clock,
    FakeSource,
    event_xml,
    script_block,
    security_process,
    sysmon_process,
)

SERVICE_PID = 500
CMD = "C:\\Windows\\System32\\cmd.exe"
PWSH = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
TOOL = "C:\\Users\\me\\Downloads\\tool.exe"
SYSMON = Channel(SYSMON_CHANNEL, "*", "process starts", always_present=False)
SECURITY = Channel(SECURITY_CHANNEL, event_query([4688]), "process starts (4688)")
POWERSHELL = Channel("Microsoft-Windows-PowerShell/Operational", "*", "script blocks")
TEST_CHANNELS = (SYSMON, SECURITY, POWERSHELL)


def make_hub(
    clock: Clock,
    source: FakeSource | None = None,
    *,
    bookmarks: BookmarkStore | None = None,
    start_wait: float = 0.0,
    channels: tuple[Channel, ...] = TEST_CHANNELS,
    **options: object,
) -> SensorHub:
    return SensorHub(
        source or FakeSource(),
        channels=channels,
        bookmarks=bookmarks,
        own_pids={SERVICE_PID},
        now=clock.now,
        monotonic=clock.monotonic,
        start_wait=start_wait,
        **options,  # type: ignore[arg-type]
    )


class Fed:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def __call__(self, events: list[Event]) -> None:
        self.events.extend(events)

    @property
    def pids(self) -> list[int | None]:
        return [e.process.pid if e.process else None for e in self.events]


def stats(hub: SensorHub, channel: str) -> dict[str, object]:
    row: dict[str, object] = next(c for c in hub.status()["channels"] if c["name"] == channel)
    return row


# ---------------------------------------------------------------------- channels


def test_every_mapped_source_has_a_channel_and_queries_are_short() -> None:
    every = (*CHANNELS, *HISTORY_CHANNELS)
    assert set(PROVIDER_CHANNELS.values()) <= {c.name.lower() for c in every}
    for channel in every:
        if channel.query != "*":
            assert channel.query.count("EventID=") <= MAX_IDS_PER_QUERY
    system = next(c for c in CHANNELS if c.name == "System")
    for (provider, number), _mapping in OTHER_EVENTS.items():
        if PROVIDER_CHANNELS[provider] == "system":
            assert f"EventID={number}" in system.query


def test_a_query_needs_ids_and_stays_short() -> None:
    assert event_query([7045, 104, 7045]) == "*[System[(EventID=104 or EventID=7045)]]"
    with pytest.raises(ValueError, match="at least one"):
        event_query([])
    with pytest.raises(ValueError, match="at most"):
        event_query(range(MAX_IDS_PER_QUERY + 1))


def test_record_ids_are_read_from_the_xml() -> None:
    event = sysmon_process(42, T0, pid=7, parent=1)
    assert record_id_of(event.xml) == 42
    assert record_id_of("<Event/>") is None


# ---------------------------------------------------------------------- ordering


def test_events_of_two_channels_are_fed_oldest_first_after_the_hold() -> None:
    clock = Clock()
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0 + timedelta(seconds=0.2), pid=11, parent=1)])
    hub.put([security_process(1, T0 + timedelta(seconds=0.1), pid=10, parent=1, command_line="x")])
    clock.advance(0.25)
    assert hub.drain(fed, 0) == 0  # both still inside the 300 ms hold
    clock.advance(0.3)
    assert hub.drain(fed, 0) == 2
    assert fed.pids == [10, 11]
    assert stats(hub, SYSMON_CHANNEL)["late"] == 0


def test_an_event_older_than_one_already_fed_is_counted_as_late() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0 + timedelta(seconds=4), pid=11, parent=1)])
    hub.drain(fed, 0)
    hub.put([security_process(1, T0, pid=10, parent=1, command_line="x")])
    hub.drain(fed, 0)
    assert fed.pids == [11, 10]  # still evaluated; the rules count it as late too
    assert stats(hub, SECURITY_CHANNEL)["late"] == 1


ENCODED = "powershell.exe -NoProfile -EncodedCommand ZQB4AGkAdAAgADAAIAAjACAAcwB5AHMAbQBvAG4A"


def test_a_slow_channel_behind_a_fast_one_still_gets_its_single_event_alerts() -> None:
    """Sysmon delivers about a second late; a faster channel's newer event goes first."""
    clock = Clock(T0 + timedelta(seconds=1))
    hub = make_hub(clock)
    path = EndpointPath(FakeOS(start=T0 + timedelta(seconds=1)), builtin())
    alerts: list[str] = []

    def feed(events: list[Event]) -> None:
        alerts.extend(r.alert.detector_id for r in path.feed(events))

    hub.put([script_block(1, T0 + timedelta(seconds=0.5), text="Get-Date", writer_pid=900)])
    hub.drain(feed, 0)  # 500 ms old: past the hold, released
    hub.put(
        [
            sysmon_process(
                1,
                T0,
                pid=11,
                parent=1,
                image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                command_line=ENCODED,
            )
        ]
    )
    hub.drain(feed, 0)
    assert stats(hub, SYSMON_CHANNEL)["late"] == 1  # it sorts before the script block
    assert alerts == ["PRH-PROC-001"]  # exactly one alert, from the late event
    assert path.counts.late_events == path.counts.late_evaluated == 1


def test_an_event_with_a_time_far_ahead_is_not_held_for_ever() -> None:
    clock = Clock()
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0 + timedelta(hours=1), pid=11, parent=1)])
    hub.drain(fed, 0)
    assert fed.events == []
    clock.advance(2.5)
    hub.drain(fed, 0)
    assert fed.pids == [11]


def test_event_ids_are_the_same_however_often_an_event_is_read() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    event = sysmon_process(9, T0, pid=11, parent=1)
    first, second = Fed(), Fed()
    for fed in (first, second):
        hub = make_hub(clock)
        hub.put([event])
        hub.drain(fed, 0)
    assert first.events[0].id == second.events[0].id


# ---------------------------------------------------------------------- own activity


def test_prohoris_own_processes_and_theirs_are_not_evaluated() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock)
    fed = Fed()
    hub.put(
        [
            sysmon_process(1, T0, pid=600, parent=SERVICE_PID),  # started by the service
            sysmon_process(2, T0, pid=700, parent=600, parent_image=CMD),  # started by that one
            sysmon_process(3, T0, pid=800, parent=1234),  # someone else's
        ]
    )
    hub.put([security_process(1, T0, pid=601, parent=SERVICE_PID, command_line="-enc AAAA")])
    hub.put([script_block(1, T0, text="Get-NetFirewallRule", writer_pid=600)])
    hub.drain(fed, 0)
    assert fed.pids == [800]
    assert stats(hub, SYSMON_CHANNEL)["own"] == 2
    assert stats(hub, SECURITY_CHANNEL)["own"] == 1
    assert stats(hub, POWERSHELL.name)["own"] == 1


def test_what_a_stranger_did_before_its_start_was_told_is_not_lost() -> None:
    """GitHub's runner, 2026-12-25: PowerShell got the number of one that Prohori had started, and
    its script came in through another channel before Sysmon told of the start."""
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0, pid=600, parent=SERVICE_PID, image=PWSH)])
    hub.put([script_block(1, T0 + timedelta(seconds=0.1), text="Get-NetRule", writer_pid=600)])
    hub.put([script_block(2, T0 + timedelta(seconds=2), text="a script", writer_pid=600)])
    child = T0 + timedelta(seconds=2.1)
    hub.put([sysmon_process(2, child, pid=700, parent=600, parent_image=PWSH)])
    hub.put([script_block(3, T0 + timedelta(seconds=2.2), text="its child's", writer_pid=700)])
    hub.drain(fed, 0)
    assert fed.pids == []
    hub.put([sysmon_process(3, T0 + timedelta(seconds=1.9), pid=600, parent=1234, image=PWSH)])
    hub.drain(fed, 0)
    assert fed.pids == [600, 600, 700, 700]
    assert stats(hub, POWERSHELL.name)["own"] == 1  # Prohori's own stays Prohori's own
    assert stats(hub, SYSMON_CHANNEL)["own"] == 1


def file_event(record_id: int, time: datetime, *, pid: int, image: str) -> RenderedEvent:
    data = {"ProcessId": str(pid), "Image": image, "TargetFilename": "C:\\Users\\me\\a.txt"}
    xml = event_xml(
        provider="Microsoft-Windows-Sysmon",
        event_id=11,
        channel=SYSMON_CHANNEL,
        record_id=record_id,
        time=time,
        data=data,
    )
    return RenderedEvent(SYSMON_CHANNEL, record_id, xml)


@pytest.mark.parametrize("image", [TOOL, CMD])
def test_a_program_that_gets_the_number_of_an_ended_child_is_seen(image: str) -> None:
    """Windows gives process numbers out again within seconds. For ten minutes, whatever got the
    number of a program Prohori had started was taken for Prohori's own, with all it started."""
    clock = Clock(T0 + timedelta(seconds=30))
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0, pid=600, parent=SERVICE_PID)])
    later = T0 + timedelta(seconds=9)
    hub.put(
        [
            sysmon_process(2, later, pid=600, parent=1234, image=image),
            file_event(3, later, pid=600, image=image),
            sysmon_process(4, later, pid=700, parent=600, parent_image=image),
            file_event(5, later, pid=700, image=CMD),
        ]
    )
    hub.drain(fed, 0)
    assert fed.pids == [600, 600, 700, 700]


def test_it_is_seen_also_when_its_start_was_not() -> None:
    clock = Clock(T0 + timedelta(seconds=30))
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0, pid=600, parent=SERVICE_PID)])
    hub.put([sysmon_process(2, T0, pid=700, parent=600, parent_image=TOOL)])
    hub.put([file_event(3, T0, pid=600, image=TOOL)])
    hub.put([file_event(4, T0, pid=600, image=CMD)])  # the child itself
    hub.drain(fed, 0)
    assert sorted(p or 0 for p in fed.pids) == [600, 700]


def test_a_child_pid_is_forgotten_after_a_while() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock)
    fed = Fed()
    hub.put([sysmon_process(1, T0, pid=600, parent=SERVICE_PID)])
    hub.drain(fed, 0)
    clock.advance(11 * 60)
    hub.put([sysmon_process(2, clock.time - timedelta(seconds=1), pid=900, parent=600)])
    hub.drain(fed, 0)
    assert fed.pids == [900]  # pid 600 may belong to another program by now


# ---------------------------------------------------------------------- bookmarks


def test_the_bookmark_moves_only_past_records_that_were_fed(tmp_path: Path) -> None:
    clock = Clock(T0 + timedelta(seconds=1))
    store = BookmarkStore(tmp_path / "state" / "bookmarks.json")
    hub = make_hub(clock, bookmarks=store)
    fed = Fed()
    hub.put(
        [
            sysmon_process(1, T0, pid=11, parent=1),
            sysmon_process(2, T0 + timedelta(seconds=10), pid=12, parent=1),  # still held
            sysmon_process(3, T0, pid=13, parent=1),
        ]
    )
    hub.drain(fed, 0)
    assert fed.pids == [11, 13]
    hub.save_bookmarks()
    assert store.load() == {SYSMON_CHANNEL: 1}  # record 2 is not fed yet
    clock.advance(10)
    hub.drain(fed, 0)
    hub.save_bookmarks()
    assert store.load() == {SYSMON_CHANNEL: 3}


def test_the_next_start_reads_after_the_bookmark(tmp_path: Path) -> None:
    store = BookmarkStore(tmp_path / "bookmarks.json")
    store.save({SYSMON_CHANNEL: 41})
    source = FakeSource()
    hub = make_hub(Clock(), source, bookmarks=store, retry=timedelta(seconds=0.01))
    hub.start()
    try:
        _until(lambda: len(source.subscribed) == len(TEST_CHANNELS))
    finally:
        hub.stop()
    expected = {SYSMON_CHANNEL: 41, SECURITY_CHANNEL: None, POWERSHELL.name: None}
    assert dict(source.subscribed) == expected


def test_an_unreadable_bookmark_file_means_new_events_only(tmp_path: Path) -> None:
    path = tmp_path / "bookmarks.json"
    path.write_text("{not json", encoding="utf-8")
    store = BookmarkStore(path)
    assert store.load() == {}
    assert store.problem is not None
    path.write_text('{"Security": -3, "System": true, "Sysmon": 5}', encoding="utf-8")
    assert BookmarkStore(path).load() == {"Sysmon": 5}


def test_a_failed_batch_still_moves_the_bookmark(tmp_path: Path) -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    store = BookmarkStore(tmp_path / "bookmarks.json")
    hub = make_hub(clock, bookmarks=store)
    hub.put([sysmon_process(1, T0, pid=11, parent=1)])

    def fail(_events: list[Event]) -> None:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        hub.drain(fail, 0)
    hub.save_bookmarks()
    assert store.load() == {SYSMON_CHANNEL: 1}


def test_a_script_block_carries_the_process_that_wrote_it() -> None:
    clock = Clock()
    hub = make_hub(clock)
    hub.put([script_block(1, T0, text="Get-Date", writer_pid=4321)])
    clock.advance(5)
    fed = Fed()
    hub.drain(fed, 0)
    (event,) = fed.events
    assert event.process is not None
    assert event.process.pid == 4321
    assert event.process.name is None  # the service looks the program up


def test_a_note_about_the_bookmark_is_shown() -> None:
    source = FakeSource()
    source.note = "record 41 is gone (the log was full or cleared)"
    hub = make_hub(Clock(), source)
    hub.start()
    try:
        _until(lambda: stats(hub, SYSMON_CHANNEL)["state"] == "reading")
    finally:
        hub.stop()
    assert "gone" in str(stats(hub, SYSMON_CHANNEL)["note"])


# ---------------------------------------------------------------------- limits and errors


def test_a_full_queue_drops_new_events_and_says_so() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock, max_queue=2)
    fed = Fed()
    hub.put([sysmon_process(n, T0, pid=10 + n, parent=1) for n in (1, 2, 3)])
    hub.drain(fed, 0)
    assert fed.pids == [11, 12]
    assert stats(hub, SYSMON_CHANNEL)["dropped"] == 1
    assert any("1 events dropped" in gap for gap in hub.status()["gaps"])


def test_unreadable_and_unmapped_events_are_counted_and_skipped() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock)
    fed = Fed()
    unmapped = event_xml(
        provider="Microsoft-Windows-Security-Auditing",
        event_id=4999,
        channel="Security",
        record_id=2,
        time=T0,
    )
    hub.put(
        [
            RenderedEvent(SECURITY_CHANNEL, 1, "<Event><System>"),
            RenderedEvent(SECURITY_CHANNEL, 2, unmapped),
        ]
    )
    hub.drain(fed, 0)
    security = stats(hub, SECURITY_CHANNEL)
    assert fed.events == []
    assert security["errors"] == 1
    assert security["own"] == 0
    assert "unreadable event 1" in str(security["note"])


def test_a_long_escaped_script_block_is_read_and_cut() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock)
    fed = Fed()
    text = "<&>" * 10_000  # 30,000 characters, more than 100,000 once escaped
    event = script_block(1, T0, text=text, writer_pid=4321)
    assert 65_536 < len(event.xml) < MAX_LIVE_XML
    hub.put([event, RenderedEvent(POWERSHELL.name, 2, event.xml + " " * MAX_LIVE_XML)])
    hub.drain(fed, 0)
    assert len(fed.events) == 1
    script = fed.events[0].script
    assert script is not None
    assert script.text is not None
    assert len(script.text) == 8192
    assert stats(hub, POWERSHELL.name)["errors"] == 1


# ---------------------------------------------------------------------- readers and gaps


def test_a_pc_without_powershell_7_misses_nothing() -> None:
    name = "PowerShellCore/Operational"
    hub = make_hub(Clock(), FakeSource(missing={name}), channels=CHANNELS)
    hub.start()
    try:
        _until(lambda: stats(hub, name)["state"] == "missing")
        assert not any("PowerShellCore" in gap for gap in hub.status()["gaps"])
    finally:
        hub.stop()


def test_a_missing_channel_is_a_gap_and_is_picked_up_once_it_exists() -> None:
    source = FakeSource(missing={SYSMON_CHANNEL})
    hub = make_hub(Clock(), source, retry=timedelta(seconds=0.02))
    hub.start()
    try:
        _until(lambda: stats(hub, SYSMON_CHANNEL)["state"] == "missing")
        assert any(gap.startswith("Sysmon is not installed") for gap in hub.status()["gaps"])
        source.missing.clear()  # Sysmon was installed
        _until(lambda: stats(hub, SYSMON_CHANNEL)["state"] == "reading")
    finally:
        hub.stop()
    assert not any("Sysmon" in gap for gap in hub.status()["gaps"])


def test_readers_deliver_to_drain() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    source = FakeSource()
    hub = make_hub(clock, source)
    fed = Fed()
    hub.start()
    try:
        source.write(sysmon_process(1, T0, pid=11, parent=1))
        _until(lambda: hub.drain(fed, 0.01) > 0 or bool(fed.events))
    finally:
        hub.stop()
    assert fed.pids == [11]


def test_at_start_events_wait_until_every_channel_delivered_its_backlog() -> None:
    clock = Clock(T0 + timedelta(seconds=5))
    hub = make_hub(clock, start_wait=10.0)
    fed = Fed()
    hub.put([sysmon_process(1, T0, pid=11, parent=1)])
    hub.drain(fed, 0)
    assert fed.events == []  # the other channels may still hold older events
    for item in hub.stats.values():
        item.caught_up = True
    hub.drain(fed, 0)
    assert fed.pids == [11]


class Settings:
    def __init__(self, values: Mapping[str, bool | None]) -> None:
        self.values = values

    def settings(self) -> Mapping[str, bool | None]:
        return self.values


class BrokenProbe:
    def settings(self) -> Mapping[str, bool | None]:
        raise OSError("no")


def test_logging_settings_that_are_off_are_gaps() -> None:
    hub = make_hub(Clock(), probe=Settings({"command_lines": False, "script_block_logging": None}))
    hub.refresh_settings()
    gaps = hub.status()["gaps"]
    assert gaps == ["Process command lines are not recorded in Security 4688 events"]
    broken = make_hub(Clock(), probe=BrokenProbe())
    broken.refresh_settings()
    assert broken.status()["gaps"] == []


def _until(condition: object, timeout: float = 5.0) -> None:
    assert callable(condition)
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            msg = "condition not met in time"
            raise AssertionError(msg)
        time.sleep(0.005)


def test_gaps_sysmon_fills_are_not_listed_while_it_is_read() -> None:
    hub = make_hub(
        Clock(),
        probe=Settings(
            {"process_creation_audit": False, "command_lines": False, "script_block_logging": False}
        ),
    )
    hub.refresh_settings()
    assert len(hub.status()["gaps"]) == 3
    hub.stats[SYSMON_CHANNEL].state = ChannelState.READING
    assert hub.status()["gaps"] == [
        "PowerShell script block logging is off: only script blocks Windows itself flags as "
        "suspicious are logged"
    ]


def test_each_channel_reports_how_late_events_arrive_and_are_fed() -> None:
    clock = Clock(T0 + timedelta(seconds=0.5))
    hub = make_hub(clock)
    assert stats(hub, SYSMON_CHANNEL)["arrival_ms"] == {"p50": None, "p95": None}
    hub.put([sysmon_process(1, T0, pid=11, parent=1)])
    hub.drain(Fed(), 0)
    assert stats(hub, SYSMON_CHANNEL)["arrival_ms"] == {"p50": 500, "p95": 500}
    assert stats(hub, SYSMON_CHANNEL)["release_ms"] == {"p50": 500, "p95": 500}
