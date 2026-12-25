# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Looking back over whole log files (step 84b, audit C11): made-up ``.evtx`` files, read by
Windows itself where there is Windows, and by the ``evtx`` package where that is installed."""

import sys
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.sax.saxutils import escape

import pytest

from prohori.endpoint.lookback.logs import LOGS, SHAREABLE_LOGS, Report, Verdict, look_back
from prohori.endpoint.lookback.render import as_text
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors import Channel, ChannelState, RenderedEvent, SubscribeError
from prohori.endpoint.sensors.hub import time_of
from prohori.parsers.evtx_file import evtx_available
from prohori.parsers.windows import (
    POWERSHELL_CHANNEL,
    POWERSHELL_PROVIDER,
    SESSION_CHANNEL,
    SESSION_PROVIDER,
    TASK_CHANNEL,
    TASK_PROVIDER,
    WMI_CHANNEL,
    WMI_PROVIDER,
)
from prohori.parsers.windows_security import WindowsSecurityParser
from tests.unit.endpoint.sensor_fakes import event_xml
from tests.unit.evtx_maker import write_evtx

NOW = datetime(2026, 12, 25, 9, tzinfo=UTC)
RULES = builtin()
#: Joined pieces of one letter each: how a script looks that nobody shall read. It says "harmless".
PIECES = " + ".join(f"'{letter}'" for letter in "harmless")


class PackageHistory:
    """The files as the ``evtx`` package reads them."""

    def __init__(self, files: Mapping[str, Path]) -> None:
        self.files = files

    def _all(self, channel: Channel) -> list[RenderedEvent]:
        from evtx import PyEvtxParser

        if channel.name not in self.files:
            raise SubscribeError(ChannelState.MISSING, "no file of this log")
        rows = PyEvtxParser(str(self.files[channel.name])).records()
        return [RenderedEvent(channel.name, r["event_record_id"], r["data"]) for r in rows]

    def oldest(self, channel: Channel) -> datetime | None:
        return min((t for r in self._all(channel) if (t := time_of(r.xml))), default=None)

    def read(self, channel: Channel, since: datetime, limit: int) -> list[RenderedEvent]:
        found = [r for r in self._all(channel) if (t := time_of(r.xml)) and t >= since]
        return found[::-1][:limit]


class Files:
    """One log file for each channel that was given a record."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.events: dict[str, list[tuple[datetime, str]]] = {}

    def add(
        self, channel: str, provider: str, number: int, ago: timedelta, data: Mapping[str, str]
    ) -> None:
        listed = self.events.setdefault(channel, [])
        xml = event_xml(
            provider=provider,
            event_id=number,
            channel=channel,
            record_id=len(listed) + 1,
            time=NOW - ago,
            data={} if channel in {SESSION_CHANNEL, WMI_CHANNEL} else data,
        )
        if channel in {SESSION_CHANNEL, WMI_CHANNEL}:  # these two keep their values elsewhere
            values = "".join(f"<{k}>{escape(v)}</{k}>" for k, v in data.items())
            body = f"<UserData><EventXML xmlns='Event_NS'>{values}</EventXML></UserData>"
            xml = xml.replace("<EventData></EventData>", body)
        listed.append((NOW - ago, xml))

    def written(self) -> dict[str, Path]:
        return {
            channel: write_evtx(self.folder / f"{index}.evtx", events)
            for index, (channel, events) in enumerate(self.events.items())
        }


@pytest.fixture
def files(tmp_path: Path) -> Files:
    return Files(tmp_path)


def _reports(files: Files, channels: tuple[Channel, ...] = LOGS) -> Iterator[Report]:
    paths = files.written()
    readers = 0
    if evtx_available():
        readers += 1
        yield look_back(PackageHistory(paths), RULES, NOW, 30, channels)
    if sys.platform == "win32":
        winevent = pytest.importorskip("prohori.endpoint.sensors.winevent")
        readers += 1
        yield look_back(winevent.WinHistory(paths), RULES, NOW, 30, channels)
    if not readers:
        pytest.skip("neither Windows nor the evtx package is here to read the files")


def _task(files: Files, name: str, number: int, ago: timedelta) -> None:
    who = {"TaskName": name, "UserContext" if number == 106 else "UserName": "PC01\\rahim"}
    files.add(TASK_CHANNEL, TASK_PROVIDER, number, ago, who)


def _session(files: Files, address: str, ago: timedelta, number: int = 21) -> None:
    data = {"User": "PC01\\rahim", "SessionID": "2", "Address": address}
    files.add(SESSION_CHANNEL, SESSION_PROVIDER, number, ago, data)


def _script(files: Files, text: str, ago: timedelta, block: str = "a", part: str = "1/1") -> None:
    number, _, total = part.partition("/")
    data = {
        "MessageNumber": number,
        "MessageTotal": total,
        "ScriptBlockText": text,
        "ScriptBlockId": block,
        "Path": "",
    }
    files.add(POWERSHELL_CHANNEL, POWERSHELL_PROVIDER, 4104, ago, data)


def test_ordinary_use_is_nothing(files: Files) -> None:
    day = timedelta(days=1)
    _task(files, "\\Updater", 106, 3 * day)
    _task(files, "\\Microsoft\\Windows\\UpdateOrchestrator\\Once", 106, 2 * day)
    _task(files, "\\Microsoft\\Windows\\UpdateOrchestrator\\Once", 141, 2 * day)
    _task(files, "\\Updater", 141, day)
    _session(files, "LOCAL", 3 * day)
    _session(files, "127.0.0.1", 2 * day)
    _script(files, "Get-Date", day)
    own = {"Namespace": "//./root/subscription", "ESS": "SCM Event Log Filter"}
    own["CONSUMER"] = 'NTEventLogEventConsumer="SCM Event Log Consumer"'
    files.add(WMI_CHANNEL, WMI_PROVIDER, 5861, day, own)
    for report in _reports(files):
        assert (report.verdict, report.findings) == (Verdict.NOTHING, [])
        read = {c.log: c.records for c in report.coverage if c.state is ChannelState.READING}
        assert read == {
            TASK_CHANNEL: 4,
            SESSION_CHANNEL: 2,
            POWERSHELL_CHANNEL: 1,
            WMI_CHANNEL: 1,
        }


def test_each_of_the_four_logs_has_something_to_tell(files: Files) -> None:
    day = timedelta(days=1)
    _task(files, "\\kx81", 106, 2 * day)
    _task(files, "\\kx81", 141, 2 * day - timedelta(seconds=4))
    _session(files, "203.0.113.9", 3 * day)
    _session(files, "2001:db8::7", 2 * day, 25)
    _script(files, f"Write-Output ({PIECES})", day)
    bound = {"ESS": "Odd", "CONSUMER": 'CommandLineEventConsumer="Odd"'}
    cause = "Binding EventFilter:\n instance of __EventFilter\n{\n\tCreatorSID = {1, 5, 0};"
    cause += '\n\tName = "Odd";\n};\nPerm. Consumer:\n instance of CommandLineEventConsumer\n{\n'
    bound["PossibleCause"] = cause + '\tCommandLineTemplate = "tool.exe \\"a b\\" /x";\n};'
    files.add(WMI_CHANNEL, WMI_PROVIDER, 5861, day, bound)
    for report in _reports(files):
        found = {f.kind: f for f in report.findings}
        assert set(found) == {
            "short-lived-task",
            "remote-session",
            "PRH-EXEC-009",
            "wmi-subscription",
        }
        assert found["short-lived-task"].examples == ("\\kx81",)
        assert set(found["remote-session"].examples) == {
            "PC01\\rahim from 203.0.113.9",
            "PC01\\rahim from 2001:db8::7",
        }
        assert found["wmi-subscription"].examples == (
            'CommandLineEventConsumer="Odd": tool.exe \\"a b\\" /x',
        )
        assert report.verdict is Verdict.LOOK
        assert all(report.records[kind] for kind in found)
        assert "Remote Desktop: back to" in as_text(report, 30, Language.EN)
        assert "Remote Desktop" in as_text(report, 30, Language.BN)


def test_a_long_script_is_read_across_its_parts(files: Files) -> None:
    """Records come the newest first; the parts are put together the oldest first."""
    text = f"Write-Output ({PIECES})"
    half = text.index("'m'")
    _script(files, "# " + "-" * 300 + "\n" + text[:half], timedelta(hours=2), "long", "1/2")
    _script(files, text[half:], timedelta(hours=1), "long", "2/2")
    for report in _reports(files):
        assert [f.kind for f in report.findings] == ["PRH-EXEC-009"]


def test_more_than_one_chunk(files: Files) -> None:
    for number in range(400):
        _task(files, f"\\Task {number} \u0995", 106, timedelta(hours=500 - number))
    for report in _reports(files):
        (tasks,) = [c for c in report.coverage if c.log == TASK_CHANNEL]
        assert (tasks.records, tasks.oldest) == (400, NOW - timedelta(hours=500))


def test_a_team_bundle_gets_no_commands(files: Files) -> None:
    _script(files, f"Write-Output ({PIECES})", timedelta(days=1))
    _session(files, "203.0.113.9", timedelta(days=1))
    for report in _reports(files, SHAREABLE_LOGS):
        assert [f.kind for f in report.findings] == ["remote-session"]
        assert all(e.script is None for e in report.events)


@pytest.mark.skipif(not evtx_available(), reason="needs the evtx extra")
def test_the_parser_reads_the_same_file(files: Files, tmp_path: Path) -> None:
    from prohori.parsers.evtx_file import EvtxLines

    _session(files, "203.0.113.9", timedelta(days=1))
    _task(files, "\\kx81", 106, timedelta(days=1))
    parser = WindowsSecurityParser()
    actions = []
    for path in files.written().values():
        lines = EvtxLines(path)
        while line := lines.readline():
            event = parser.parse_line(line.decode(), 1, "made up")
            assert event is not None
            actions.append((event.event.action, str(event.source.ip)))
    assert actions == [("windows.session.started", "203.0.113.9"), ("windows.task.created", "None")]
