# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Synthetic rendered events and fake channels for the sensor tests (no real event log)."""

import threading
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from xml.sax.saxutils import escape, quoteattr

from prohori.endpoint.sensors import Channel, ChannelState, RenderedEvent, SubscribeError

T0 = datetime(2026, 12, 6, 9, 0, 0, tzinfo=UTC)
EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_xml(
    *,
    provider: str,
    event_id: int,
    channel: str,
    record_id: int,
    time: datetime,
    data: Mapping[str, str] | None = None,
    writer_pid: int = 4,
    computer: str = "pc01.example.test",
) -> str:
    """One event as ``EvtRender(..., EvtRenderEventXml)`` writes it."""
    values = "".join(
        f"<Data Name={quoteattr(name)}>{escape(value)}</Data>"
        for name, value in (data or {}).items()
    )
    stamp = time.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
    return (
        f"<Event xmlns='{EVENT_NS}'><System><Provider Name={quoteattr(provider)}/>"
        f"<EventID>{event_id}</EventID><Version>0</Version><Level>4</Level>"
        f"<TimeCreated SystemTime='{stamp}'/><EventRecordID>{record_id}</EventRecordID>"
        f"<Execution ProcessID='{writer_pid}' ThreadID='8'/>"
        f"<Channel>{escape(channel)}</Channel><Computer>{computer}</Computer></System>"
        f"<EventData>{values}</EventData></Event>"
    )


SYSMON = "Microsoft-Windows-Sysmon"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Microsoft-Windows-Security-Auditing"


def sysmon_process(
    record_id: int,
    time: datetime,
    *,
    pid: int,
    parent: int,
    image: str = "C:\\Windows\\System32\\cmd.exe",
    command_line: str = "cmd.exe /c echo hi",
    parent_image: str = "C:\\Windows\\explorer.exe",
) -> RenderedEvent:
    data = {
        "UtcTime": time.strftime("%Y-%m-%d %H:%M:%S.000"),
        "ProcessId": str(pid),
        "Image": image,
        "CommandLine": command_line,
        "User": "PC01\\alice",
        "ParentProcessId": str(parent),
        "ParentImage": parent_image,
    }
    xml = event_xml(
        provider=SYSMON,
        event_id=1,
        channel=SYSMON_CHANNEL,
        record_id=record_id,
        time=time,
        data=data,
        writer_pid=2000,
    )
    return RenderedEvent(SYSMON_CHANNEL, record_id, xml)


def security_process(
    record_id: int, time: datetime, *, pid: int, parent: int, command_line: str
) -> RenderedEvent:
    data = {
        "SubjectUserSid": "S-1-5-21-1-2-3-1001",
        "SubjectUserName": "alice",
        "SubjectDomainName": "PC01",
        "NewProcessId": hex(pid),
        "NewProcessName": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "ProcessId": hex(parent),
        "CommandLine": command_line,
        "ParentProcessName": "C:\\Windows\\explorer.exe",
    }
    xml = event_xml(
        provider=SECURITY,
        event_id=4688,
        channel="Security",
        record_id=record_id,
        time=time,
        data=data,
        writer_pid=640,
    )
    return RenderedEvent("Security", record_id, xml)


def script_block(record_id: int, time: datetime, *, text: str, writer_pid: int) -> RenderedEvent:
    channel = "Microsoft-Windows-PowerShell/Operational"
    data = {
        "MessageNumber": "1",
        "MessageTotal": "1",
        "ScriptBlockText": text,
        "ScriptBlockId": "00000000-0000-4000-8000-000000000001",
        "Path": "",
    }
    xml = event_xml(
        provider="Microsoft-Windows-PowerShell",
        event_id=4104,
        channel=channel,
        record_id=record_id,
        time=time,
        data=data,
        writer_pid=writer_pid,
    )
    return RenderedEvent(channel, record_id, xml)


class FakeSubscription:
    def __init__(self, source: "FakeSource", channel: str) -> None:
        self.source = source
        self.channel = channel
        self.closed = False

    def wait(self, timeout: float) -> list[RenderedEvent]:
        with self.source.lock:
            ready = self.source.pending.pop(self.channel, [])
        if not ready:
            self.source.idle.wait(min(timeout, 0.01))
        return ready

    def close(self) -> None:
        self.closed = True


class FakeSource:
    """Channels whose events a test puts in by hand; ``missing`` channels cannot be read."""

    def __init__(self, missing: set[str] | None = None) -> None:
        self.lock = threading.Lock()
        self.idle = threading.Event()
        self.pending: dict[str, list[RenderedEvent]] = {}
        self.missing = set(missing or ())
        self.subscribed: list[tuple[str, int | None]] = []
        self.note: str | None = None

    def subscribe(self, channel: Channel, after: int | None) -> tuple[FakeSubscription, str | None]:
        self.subscribed.append((channel.name, after))
        if channel.name in self.missing:
            msg = "The specified channel could not be found (Windows error 15007)"
            raise SubscribeError(ChannelState.MISSING, msg)
        return FakeSubscription(self, channel.name), self.note

    def write(self, *events: RenderedEvent) -> None:
        with self.lock:
            for event in events:
                self.pending.setdefault(event.channel, []).append(event)


class Clock:
    """A clock a test moves by hand (both the wall clock and the monotonic one)."""

    def __init__(self, start: datetime = T0) -> None:
        self.time = start
        self.mono = 1000.0

    def now(self) -> datetime:
        return self.time

    def monotonic(self) -> float:
        return self.mono

    def advance(self, seconds: float) -> None:
        self.time += timedelta(seconds=seconds)
        self.mono += seconds
