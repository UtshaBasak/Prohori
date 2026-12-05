# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The real Windows reader, with the Win32 calls faked: no event log is read (R8)."""

import sys

import pytest

assert sys.platform == "win32"  # collected only on Windows (tests/conftest.py)

import pywintypes
import win32event
import win32evtlog

from prohori.endpoint.sensors import ChannelState, SubscribeError, winevent
from prohori.endpoint.sensors.channels import CHANNELS
from tests.unit.endpoint.sensor_fakes import T0, sysmon_process

SYSMON = CHANNELS[0]


def test_unit_tests_cannot_read_the_pcs_logs() -> None:
    assert winevent.SUBSCRIBE_BLOCKED
    with pytest.raises(AssertionError, match="fake EventSource"):
        winevent.WinEventSource().subscribe(SYSMON, None)
    with pytest.raises(AssertionError):
        winevent.WinProbe().settings()
    with pytest.raises(AssertionError):
        winevent.query_works(SYSMON)


def test_a_bookmark_names_the_channel_and_record() -> None:
    xml = winevent.bookmark_xml("Microsoft-Windows-Sysmon/Operational", 42)
    assert 'Channel="Microsoft-Windows-Sysmon/Operational"' in xml
    assert "RecordId='42'" in xml
    assert winevent.bookmark_xml("a'b\"c", 1).count("Channel=") == 1


class FakeHandle:
    def __init__(self, xml: str = "") -> None:
        self.xml = xml
        self.closed = False

    def Close(self) -> None:  # noqa: N802 - pywin32's name
        self.closed = True


class Calls:
    """Stand-ins for ``EvtNext``, ``EvtRender`` and the signal event."""

    def __init__(self, batches: list[list[FakeHandle]], *, signalled: bool = True) -> None:
        self.batches = batches
        self.signalled = signalled
        self.resets = 0

    def next(self, _handle: object, _count: int, _timeout: int, _flags: int) -> tuple[object, ...]:
        if not self.batches:
            raise pywintypes.error(winevent.ERROR_NO_MORE_ITEMS, "EvtNext", "No more data")
        return tuple(self.batches.pop(0))

    def render(self, handle: FakeHandle, _flags: int) -> str:
        return handle.xml

    def wait(self, _signal: object, _ms: int) -> int:
        return win32event.WAIT_OBJECT_0 if self.signalled else win32event.WAIT_TIMEOUT

    def reset(self, _signal: object) -> None:
        self.resets += 1


def _patch(monkeypatch: pytest.MonkeyPatch, calls: Calls) -> None:
    monkeypatch.setattr(win32evtlog, "EvtNext", calls.next)
    monkeypatch.setattr(win32evtlog, "EvtRender", calls.render)
    monkeypatch.setattr(win32event, "WaitForSingleObject", calls.wait)
    monkeypatch.setattr(win32event, "ResetEvent", calls.reset)


def test_a_subscription_takes_everything_renders_it_and_closes_each_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handles = [FakeHandle(sysmon_process(n, T0, pid=10 + n, parent=1).xml) for n in (1, 2, 3)]
    calls = Calls([handles[:2], handles[2:]])
    _patch(monkeypatch, calls)
    subscription = winevent.WinSubscription(SYSMON.name, FakeHandle(), FakeHandle())
    events = subscription.wait(0.1)
    assert [e.record_id for e in events] == [1, 2, 3]
    assert all(h.closed for h in handles)
    assert calls.resets == 1  # reset once nothing was left, then looked once more


def test_no_signal_means_no_events(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = Calls([[FakeHandle("<Event/>")]], signalled=False)
    _patch(monkeypatch, calls)
    assert winevent.WinSubscription(SYSMON.name, FakeHandle(), FakeHandle()).wait(0.01) == []


def test_events_without_a_record_id_are_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, Calls([[FakeHandle("<Event/>")]]))
    assert winevent.WinSubscription(SYSMON.name, FakeHandle(), FakeHandle()).wait(0.01) == []


def test_invalid_operation_from_evtnext_means_nothing_waiting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = Calls([])

    def nothing(*_args: object) -> tuple[object, ...]:
        raise pywintypes.error(winevent.ERROR_INVALID_OPERATION, "EvtNext", "not valid")

    _patch(monkeypatch, calls)
    monkeypatch.setattr(win32evtlog, "EvtNext", nothing)
    assert winevent.WinSubscription(SYSMON.name, FakeHandle(), FakeHandle()).wait(0.01) == []


def test_other_errors_from_evtnext_are_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = Calls([])

    def broken(*_args: object) -> tuple[object, ...]:
        raise pywintypes.error(6, "EvtNext", "The handle is invalid")

    _patch(monkeypatch, calls)
    monkeypatch.setattr(win32evtlog, "EvtNext", broken)
    with pytest.raises(pywintypes.error):
        winevent.WinSubscription(SYSMON.name, FakeHandle(), FakeHandle()).wait(0.01)


def test_a_missing_channel_is_reported_as_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winevent, "SUBSCRIBE_BLOCKED", False)

    def missing(_name: str) -> object:
        raise pywintypes.error(winevent.ERROR_EVT_CHANNEL_NOT_FOUND, "Open", "not found")

    monkeypatch.setattr(win32evtlog, "EvtOpenChannelConfig", missing)
    with pytest.raises(SubscribeError) as raised:
        winevent.WinEventSource().subscribe(SYSMON, None)
    assert raised.value.state is ChannelState.MISSING


def test_a_disabled_channel_is_reported_as_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winevent, "SUBSCRIBE_BLOCKED", False)
    monkeypatch.setattr(win32evtlog, "EvtOpenChannelConfig", lambda _n: FakeHandle())
    monkeypatch.setattr(win32evtlog, "EvtGetChannelConfigProperty", lambda _c, _p: (False, 13))
    with pytest.raises(SubscribeError) as raised:
        winevent.WinEventSource().subscribe(SYSMON, None)
    assert raised.value.state is ChannelState.DISABLED


def test_a_lost_bookmark_starts_at_the_oldest_record(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winevent, "SUBSCRIBE_BLOCKED", False)
    monkeypatch.setattr(winevent, "channel_enabled", lambda _name: True)
    monkeypatch.setattr(win32evtlog, "EvtCreateBookmark", lambda _xml: FakeHandle())
    flags_seen: list[int] = []

    def subscribe(_name: str, flags: int, **_options: object) -> FakeHandle:
        flags_seen.append(flags)
        if flags & win32evtlog.EvtSubscribeStrict:
            raise pywintypes.error(winevent.ERROR_NOT_FOUND, "EvtSubscribe", "Element not found")
        return FakeHandle()

    monkeypatch.setattr(win32evtlog, "EvtSubscribe", subscribe)
    subscription, note = winevent.WinEventSource().subscribe(SYSMON, 99)
    assert note is not None
    assert "record 99 is gone" in note
    assert flags_seen[-1] == win32evtlog.EvtSubscribeStartAtOldestRecord
    subscription.close()


def test_access_denied_is_reported_as_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(winevent, "SUBSCRIBE_BLOCKED", False)
    monkeypatch.setattr(winevent, "channel_enabled", lambda _name: True)

    def denied(_name: str, _flags: int, **_options: object) -> object:
        raise pywintypes.error(winevent.ERROR_ACCESS_DENIED, "EvtSubscribe", "Access is denied")

    monkeypatch.setattr(win32evtlog, "EvtSubscribe", denied)
    with pytest.raises(SubscribeError) as raised:
        winevent.WinEventSource().subscribe(SYSMON, None)
    assert raised.value.state is ChannelState.DENIED
