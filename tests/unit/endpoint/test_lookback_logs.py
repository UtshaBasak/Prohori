# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Looking back over Windows' own logs (step 60a), with made-up records: no log of this PC is
read."""

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

import pytest
from typer.testing import CliRunner

from prohori.cli import app, check_pc
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.lookback import logs
from prohori.endpoint.lookback.logs import Verdict, look_back
from prohori.endpoint.lookback.places import Places
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors.channels import SECURITY_CHANNEL, Channel
from prohori.endpoint.sensors.hub import ChannelState, RenderedEvent, SubscribeError, time_of
from prohori.parsers.windows import (
    DEFENDER_CHANNEL,
    DEFENDER_PROVIDER,
    EVENTLOG_PROVIDER,
    POWERSHELL_CHANNEL,
    SECURITY_PROVIDER,
    SERVICE_PROVIDER,
    SYSTEM_CHANNEL,
)
from tests.unit.endpoint.sensor_fakes import event_xml

NOW = datetime(2026, 12, 23, 9, tzinfo=UTC)
RULES = builtin()
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


class FakeHistory:
    def __init__(self) -> None:
        self.records: dict[str, list[RenderedEvent]] = {}
        self.states: dict[str, ChannelState] = {}
        self.asked: list[str] = []

    def add(
        self, channel: str, provider: str, event_id: int, when: datetime, data: Mapping[str, str]
    ) -> None:
        listed = self.records.setdefault(channel, [])
        number = len(listed) + 1
        xml = event_xml(
            provider=provider,
            event_id=event_id,
            channel=channel,
            record_id=number,
            time=when,
            data=data,
        )
        listed.append(RenderedEvent(channel, number, xml))

    def oldest(self, channel: Channel) -> datetime | None:
        self.asked.append(channel.name)
        if channel.name in self.states:
            raise SubscribeError(self.states[channel.name], "no")
        times = [t for r in self.records.get(channel.name, []) if (t := time_of(r.xml))]
        return min(times, default=None)

    def read(self, channel: Channel, since: datetime, limit: int) -> list[RenderedEvent]:
        found = [
            (t, r)
            for r in self.records.get(channel.name, [])
            if (t := time_of(r.xml)) and t >= since
        ]
        return [r for _t, r in sorted(found, key=lambda p: p[0], reverse=True)][:limit]


def sign_in(history: FakeHistory, when: datetime, *, worked: bool) -> None:
    history.add(
        SECURITY_CHANNEL,
        SECURITY_PROVIDER,
        4624 if worked else 4625,
        when,
        {
            "TargetUserName": "rahim",
            "TargetUserSid": "S-1-5-21-1-1001",
            "TargetDomainName": "PC01",
            "IpAddress": "203.0.113.9",
            "LogonType": "10",
            "SubStatus": "0xc000006a",
            "Status": "0xc000006d",
        },
    )


def guessing(history: FakeHistory, start: datetime, *, worked: bool) -> None:
    for n in range(12):
        sign_in(history, start + timedelta(seconds=5 * n), worked=False)
    if worked:
        sign_in(history, start + timedelta(seconds=90), worked=True)


@pytest.fixture
def history() -> FakeHistory:
    made = FakeHistory()
    made.add(SYSTEM_CHANNEL, SERVICE_PROVIDER, 7045, NOW - timedelta(days=90), {})
    return made


def test_a_clean_pc(history: FakeHistory) -> None:
    sign_in(history, NOW - timedelta(days=2), worked=True)
    program = '"C:\\Program Files\\Example\\service.exe"'
    history.add(
        SYSTEM_CHANNEL,
        SERVICE_PROVIDER,
        7045,
        NOW - timedelta(days=1),
        {"ServiceName": "Example", "ImagePath": program},
    )
    report = look_back(history, RULES, NOW)
    assert (report.verdict, report.findings) == (Verdict.NOTHING, [])
    assert POWERSHELL_CHANNEL in history.asked


def test_a_guessed_password_is_a_sign_of_an_attack(history: FakeHistory) -> None:
    guessing(history, NOW - timedelta(days=3), worked=True)
    report = look_back(history, RULES, NOW)
    assert report.verdict is Verdict.SIGNS
    assert report.findings[0].kind == "PRH-WIN-003"
    assert any("203.0.113.9" in text for text in report.findings[0].examples)


def test_guessing_that_failed_is_worth_a_look(history: FakeHistory) -> None:
    guessing(history, NOW - timedelta(days=3), worked=False)
    report = look_back(history, RULES, NOW)
    assert report.verdict is Verdict.LOOK
    assert {f.kind for f in report.findings} == {"PRH-WIN-001"}


def test_what_is_older_is_left_out(history: FakeHistory) -> None:
    guessing(history, NOW - timedelta(days=20), worked=True)
    assert look_back(history, RULES, NOW, days=7).verdict is Verdict.NOTHING
    assert look_back(history, RULES, NOW, days=30).verdict is Verdict.SIGNS


def test_defender_and_odd_services(history: FakeHistory) -> None:
    for day in (5, 4):
        history.add(
            DEFENDER_CHANNEL,
            DEFENDER_PROVIDER,
            1116,
            NOW - timedelta(days=day),
            {"Threat Name": "Example:Test/File", "Path": "file:_C:\\x.bin"},
        )
    for name, program in (
        ("Updater", "C:\\Users\\rahim\\AppData\\Local\\Temp\\u.exe"),
        ("Shell", "%COMSPEC% /c cmd.exe /c echo"),
    ):
        data = {"ServiceName": name, "ImagePath": program}
        history.add(SYSTEM_CHANNEL, SERVICE_PROVIDER, 7045, NOW - timedelta(days=1), data)
    report = look_back(history, RULES, NOW)
    found = {f.kind: f for f in report.findings}
    assert found["defender-found"].count == 2
    assert found["defender-found"].examples == ("Example:Test/File",)
    assert found["odd-service"].count == 2
    assert report.verdict is Verdict.LOOK


def test_an_emptied_log(history: FakeHistory) -> None:
    when = NOW - timedelta(days=1)
    history.add(SECURITY_CHANNEL, EVENTLOG_PROVIDER, 1102, when, {"SubjectUserName": "rahim"})
    report = look_back(history, RULES, NOW)
    assert [f.kind for f in report.findings] == ["PRH-WIN-005"]


def test_how_far_back_it_saw(history: FakeHistory, monkeypatch: pytest.MonkeyPatch) -> None:
    history.states[SECURITY_CHANNEL] = ChannelState.DENIED
    monkeypatch.setattr(logs, "MAX_EVENTS", 3)
    for day in range(1, 6):
        when = NOW - timedelta(days=day)
        history.add(DEFENDER_CHANNEL, DEFENDER_PROVIDER, 1116, when, {"Threat Name": "x"})
    covered = {c.log: c for c in look_back(history, RULES, NOW).coverage}
    assert covered[SECURITY_CHANNEL].state is ChannelState.DENIED
    assert covered[SYSTEM_CHANNEL].oldest == NOW - timedelta(days=90)
    assert covered[DEFENDER_CHANNEL].cut_at == NOW - timedelta(days=3)


def test_unreadable_records_are_skipped(history: FakeHistory) -> None:
    broken = f"<Event><TimeCreated SystemTime='{NOW:%Y-%m-%dT%H:%M:%S}.0000000Z'/>"
    history.records[SECURITY_CHANNEL] = [RenderedEvent(SECURITY_CHANNEL, 1, broken)]
    assert look_back(history, RULES, NOW).verdict is Verdict.NOTHING
    assert time_of("<Event/>") is None
    assert time_of("<TimeCreated SystemTime='soon'/>") is None


def test_the_command(history: FakeHistory, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check_pc, "open_history", lambda: history)
    monkeypatch.setattr(check_pc, "read_places", Places)
    now = datetime.now(UTC)
    fine = runner.invoke(app, ["check-pc", "--days", "7"])
    assert fine.exit_code == 0, fine.output
    assert "Nothing suspicious was found" in fine.output
    assert "System: back to" in fine.output
    assert "Security: empty" in fine.output
    assert "cannot prove that a PC is clean" in fine.output
    guessing(history, now - timedelta(days=2), worked=True)
    history.states[DEFENDER_CHANNEL] = ChannelState.DENIED
    found = runner.invoke(app, ["check-pc"])
    assert found.exit_code == ExitCode.ALERTS_FOUND
    assert "There are signs of an attack." in found.output
    assert "Windows kept no older records" in found.output
    assert "Windows Defender: not read: needs administrator rights" in found.output
    assert "run this in an administrator prompt" in found.output
    data = json.loads(runner.invoke(app, ["check-pc", "-f", "json"]).stdout)
    assert data["verdict"] == "signs"
    assert {entry["log"] for entry in data["logs"]} >= {SECURITY_CHANNEL, SYSTEM_CHANNEL}


@pytest.fixture(autouse=True)
def _on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """These are about Windows, wherever the tests run; Linux has its own."""
    monkeypatch.setattr("prohori.cli.check_pc.on_linux", lambda: False)
