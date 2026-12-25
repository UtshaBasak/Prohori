# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Bundles of several made-up PCs: private, sealed, and more than the sum of their parts."""

import io
import json
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import team as team_cli
from prohori.cli.exit_codes import ExitCode
from prohori.schema import Event
from prohori.team import bundle as b
from prohori.team.bundle import BundleError, Names, Records, TeamKey, open_bundle, read_key, seal
from prohori.team.merge import merge

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
T0 = datetime(2026, 12, 24, 9, 0, tzinfo=UTC)
KEY = TeamKey(b"k" * 32)
ATTACKER = "203.0.113.50"
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
#: One password tried for five accounts, two of them on each PC: nothing for one PC alone.
PCS = {"DESK-AMINA": ("amina", "karim"), "DESK-RAHIM": ("rahim", "nadia"), "TILL": ("shop",)}


def event(at: float, action: str = "windows.logon.failure", **parts: Any) -> Event:
    return Event.model_validate(
        {
            "timestamp": T0 + timedelta(seconds=at),
            "log_source": "windows",
            "event": {"action": action, "category": "authentication", "outcome": "failure"},
            "raw": f"made up {at} {parts}",
            **parts,
        }
    )


def records(host: str, *more: Event) -> Records:
    start = list(PCS).index(host) * 100.0
    tried = [
        event(start + n, host=host, user={"name": who}, source={"ip": ATTACKER})
        for n, who in enumerate(PCS[host])
    ]
    logs = [
        {"log": "Security", "read": True, "oldest": None, "records": 2},
        {"log": "Sysmon", "read": host != "TILL", "oldest": None, "records": 0},
    ]
    finding = {"verdict": "look", "kind": "x", "what": f"Somebody was {PCS[host][0]}", "count": 1}
    return Records(host, T0 - timedelta(days=7), T0, [*tried, *more], [finding], logs)


def write(folder: Path, host: str, key: TeamKey = KEY, **options: Any) -> Path:
    path = folder / f"{host}{b.SUFFIX}"
    path.write_bytes(seal(records(host), key, made=T0, **options))
    return path


@pytest.fixture
def key_file(tmp_path: Path) -> Path:
    import base64

    path = tmp_path / "team.key"
    path.write_text(b.KEY_PREFIX + base64.b64encode(KEY.secret).decode() + "\n", encoding="ascii")
    return path


def report(key_file: Path, out: Path, *paths: Path) -> Any:
    return runner.invoke(
        app, ["team", "report", *map(str, paths), "--key", str(key_file), "-o", str(out)]
    )


# ---------------------------------------------------------------- the whole way


def test_a_password_spray_over_three_pcs_is_one_incident(tmp_path: Path, key_file: Path) -> None:
    paths = [write(tmp_path, host, label=f"pc {n}") for n, host in enumerate(PCS, 1)]
    for path in paths:
        alone = report(key_file, tmp_path / path.stem, path)
        assert alone.exit_code == 0, alone.output
    out = tmp_path / "team"
    result = report(key_file, out, *paths)
    assert result.exit_code == ExitCode.ALERTS_FOUND, result.output
    (incident,) = (out / "incidents.jsonl").read_text(encoding="utf-8").splitlines()
    assert "PRH-WIN-002" in incident
    page = (out / "team.md").read_text(encoding="utf-8")
    assert "3 PC(s), 5 events, 1 incident(s), 1 of them on more than one PC." in page
    assert "pc 1, pc 2, pc 3" in page
    assert "| Sysmon |" in page
    written = "".join(p.read_text(encoding="utf-8") for p in out.iterdir())
    for name in ("amina", "karim", "rahim", "nadia", "DESK-", "TILL"):
        assert name.casefold() not in written.casefold(), name
    assert ATTACKER in written


def test_two_bundles_of_one_pc_may_overlap(tmp_path: Path) -> None:
    path = write(tmp_path, "TILL")
    merged = merge([open_bundle(path, KEY), open_bundle(path, KEY)])
    assert len(merged.events) == 1
    assert merged.repeated == 1


def test_two_pcs_need_two_names(tmp_path: Path) -> None:
    same = [open_bundle(write(tmp_path, host, label="pc"), KEY) for host in ("TILL", "DESK-AMINA")]
    with pytest.raises(BundleError, match="same name"):
        merge(same)


# ---------------------------------------------------------------- private


def test_names_are_gone_and_the_same_everywhere(tmp_path: Path) -> None:
    more = event(
        50,
        "process.created",
        host="TILL",
        user={"name": "TILL\\shop", "id": SID},
        process={
            "pid": 5,
            "executable": r"C:\Users\amina\tool.exe",
            "command_line": r"tool.exe C:\Users\amina\amina-notes.docx --to karim@example.com "
            "--token ghp_" + "a1B2" * 9,
        },
        extra={"target_user_name": "Karim", "workstation": "DESK-AMINA", "logon_type": 3},
    )
    system = event(51, host="TILL", user={"name": "SYSTEM", "id": "S-1-5-18"})
    machine = event(52, host="TILL", user={"name": "TILL$"})
    data = seal(records("TILL", more, system, machine), KEY, made=T0, encrypt=False)
    with zipfile.ZipFile(io.BytesIO(data)) as packed:
        text = "".join(packed.read(name).decode() for name in packed.namelist())
    for name in ("amina", "karim", "shop", "till", SID, "ghp_", "made up"):
        assert name.casefold() not in text.casefold(), name
    path = tmp_path / "x"
    path.write_bytes(data)
    opened = open_bundle(path, KEY)
    assert not opened.encrypted
    tried, ran, of_system, of_machine = opened.events
    assert tried.user.name == KEY.word("user", "SHOP")
    assert ran.user.name == rf"{KEY.word('pc', 'till')}\{tried.user.name}"
    assert ran.process is not None
    assert ran.process.executable == rf"C:\Users\{KEY.word('user', 'amina')}\tool.exe"
    assert ran.extra["logon_type"] == 3
    assert (of_system.user.name, of_system.user.id) == ("SYSTEM", "S-1-5-18")
    assert of_machine.user.name == KEY.word("pc", "till") + "$"
    elsewhere = open_bundle(write(tmp_path, "DESK-AMINA"), KEY).events[0]
    assert elsewhere.user.name == KEY.word("user", "amina")


def test_a_word_is_told_only_with_the_key(key_file: Path) -> None:
    told = runner.invoke(app, ["team", "word", "Amina", "--key", str(key_file)])
    assert KEY.word("user", "amina") in told.output
    assert TeamKey(b"o" * 32).word("user", "amina") not in told.output
    everybody = runner.invoke(app, ["team", "word", "SYSTEM", "--key", str(key_file)])
    assert "every PC has it" in everybody.output


def test_a_pc_without_names_is_sealed_too() -> None:
    nothing = Records("", T0, T0, [], [], [])
    assert seal(nothing, KEY, made=T0, encrypt=False)
    names = Names(KEY)
    names.learn("user", "$")
    names.learn("user", "NT AUTHORITY\\SYSTEM")
    names.learn("user", "12")
    assert names.replacer()("$ 12") == "$ 12"


# ---------------------------------------------------------------- sealed


def test_an_encrypted_bundle_shows_nothing(tmp_path: Path) -> None:
    raw = write(tmp_path, "TILL").read_bytes()
    assert raw.startswith(b.MAGIC)
    assert b"manifest" not in raw
    assert ATTACKER.encode() not in raw


def _repacked(path: Path, **changes: bytes | None) -> None:
    with zipfile.ZipFile(path) as packed:
        parts = {name: packed.read(name) for name in packed.namelist()}
    for name, data in changes.items():
        real = {"events": b.EVENTS, "manifest": b.MANIFEST, "signature": b.SIGNATURE}.get(
            name, name
        )
        if data is None:
            del parts[real]
        else:
            parts[real] = data
    with zipfile.ZipFile(path, "w") as packed:
        for name, data in parts.items():
            packed.writestr(name, data)


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"events": b""}, "events.jsonl was changed"),
        ({"manifest": b"{}"}, "another key, or changed"),
        ({"signature": "ä".encode()}, "another key, or changed"),
        ({"events": None}, "not a team bundle"),
        ({"../evil": b"x"}, "not a team bundle"),
    ],
)
def test_a_changed_bundle_is_refused(
    tmp_path: Path, key_file: Path, changes: dict[str, bytes | None], why: str
) -> None:
    good, bad = write(tmp_path, "TILL"), write(tmp_path, "DESK-AMINA", encrypt=False)
    _repacked(bad, **changes)
    result = report(key_file, tmp_path / "team", good, bad)
    assert result.exit_code == ExitCode.USAGE
    assert why in result.output
    assert "nothing was used" in result.output
    assert not (tmp_path / "team").exists()


def _signed(path: Path, change: Any) -> None:
    with zipfile.ZipFile(path) as packed:
        manifest = json.loads(packed.read(b.MANIFEST))
    change(manifest)
    text = json.dumps(manifest).encode()
    _repacked(path, manifest=text, signature=KEY.sign(text).encode())


def test_a_signed_bundle_can_still_be_wrong(tmp_path: Path) -> None:
    path = write(tmp_path, "TILL", encrypt=False)
    _signed(path, lambda m: m.update(format="other/9"))
    with pytest.raises(BundleError, match="another version"):
        open_bundle(path, KEY)
    _signed(path, lambda m: m.pop("format"))
    with pytest.raises(BundleError, match="damaged"):
        open_bundle(path, KEY)


def test_a_bit_changed_in_an_encrypted_bundle_is_seen(tmp_path: Path) -> None:
    path = write(tmp_path, "TILL")
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 1
    path.write_bytes(raw)
    with pytest.raises(BundleError, match="another key, or changed"):
        open_bundle(path, KEY)
    path.write_bytes(raw[:20])
    with pytest.raises(BundleError, match="another key, or changed"):
        open_bundle(path, KEY)
    with pytest.raises(BundleError, match="another key"):
        open_bundle(write(tmp_path, "TILL"), TeamKey(b"o" * 32))


def test_too_large_and_missing_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, "TILL", encrypt=False)
    with pytest.raises(BundleError, match="cannot be read"):
        open_bundle(tmp_path / "none", KEY)
    monkeypatch.setattr(b, "MAX_PART", 10)
    with pytest.raises(BundleError, match="too large"):
        open_bundle(path, KEY)
    monkeypatch.setattr(b, "MAX_FILE", 10)
    with pytest.raises(BundleError, match="too large"):
        open_bundle(path, KEY)


# ---------------------------------------------------------------- the commands


def test_a_new_key_is_never_written_over(tmp_path: Path) -> None:
    file = tmp_path / "new.key"
    assert runner.invoke(app, ["team", "new-key", str(file)]).exit_code == 0
    first = read_key(file)
    assert runner.invoke(app, ["team", "new-key", str(file)]).exit_code == ExitCode.USAGE
    assert read_key(file).secret == first.secret
    assert "secret" not in repr(first)
    file.write_text("prohori-team-key-1:short", encoding="ascii")
    with pytest.raises(BundleError, match="not a team key"):
        read_key(file)


def test_collecting(tmp_path: Path, key_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(team_cli, "read_records", lambda _days: records("TILL"))
    out = tmp_path / "till.prohori"
    collect = ["team", "collect", "-o", str(out), "--key", str(key_file), "--name", "till"]
    done = runner.invoke(app, collect)
    assert done.exit_code == 0, done.output
    assert "Not read: Sysmon" in done.output
    opened = open_bundle(out, KEY)
    assert (opened.shown, opened.encrypted) == ("till", True)
    assert runner.invoke(app, collect).exit_code == ExitCode.USAGE  # it exists
    plain = [*collect[:3], str(tmp_path / "plain"), *collect[4:], "--no-encrypt"]
    assert "can be read by anybody" in runner.invoke(app, plain).output
    long = [*collect[:3], str(tmp_path / "long"), *collect[4:-1], "x" * 41]
    assert runner.invoke(app, long).exit_code != 0


def test_without_the_extra_nothing_is_read(
    tmp_path: Path, key_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)
    monkeypatch.setattr(team_cli, "read_records", lambda _days: pytest.fail("read"))
    done = runner.invoke(
        app, ["team", "collect", "-o", str(tmp_path / "x"), "--key", str(key_file)]
    )
    assert done.exit_code == ExitCode.USAGE
    assert "prohori[team]" in done.output


def test_the_logs_are_read_as_check_pc_does(monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.cli import check_pc
    from prohori.endpoint.lookback.places import Places
    from tests.unit.endpoint.test_lookback_logs import FakeHistory

    monkeypatch.setattr(check_pc, "on_linux", lambda: False)
    monkeypatch.setattr(team_cli, "on_mac", lambda: False)
    monkeypatch.setattr(check_pc, "open_history", FakeHistory)
    places = Places(remote_desktop=True, not_read={"scheduled tasks": "access is denied"})
    monkeypatch.setattr(check_pc, "read_places", lambda: places)
    found = team_cli.read_records(3)
    assert [f["kind"] for f in found.findings] == ["remote-desktop"]
    assert [log["log"] for log in found.logs if not log["read"]][-1] == "scheduled tasks"
    assert found.until - found.since == timedelta(days=3)
    assert found.host
    assert found.logs
    assert found.events == []


def test_a_linux_pc_and_a_mac_are_read_too(monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.cli import check_pc
    from prohori.endpoint.lookback import linux, macos
    from prohori.endpoint.lookback.logs import Coverage, Report, System
    from prohori.endpoint.lookback.places import Places
    from prohori.endpoint.lookback.places_linux import Tree
    from prohori.endpoint.sensors.hub import ChannelState

    places = Places(not_read={"/var/spool/cron/crontabs": "needs root"})
    journal = Coverage("journal", "x", ChannelState.DENIED)

    def back(_rules: object, now: datetime, days: int) -> Report:
        since = now - timedelta(days=days)
        return Report(since, now, coverage=[journal], system=System.LINUX)

    monkeypatch.setattr(linux, "look_back", back)
    monkeypatch.setattr(linux, "read_places", lambda: (places, Tree()))
    monkeypatch.setattr(check_pc, "on_linux", lambda: True)
    assert [log["log"] for log in team_cli.read_records(3).logs] == ["journal", linux.CRON]

    monkeypatch.setattr(check_pc, "on_linux", lambda: False)
    monkeypatch.setattr(team_cli, "on_mac", lambda: True)
    seen = Coverage(macos.NAME, "x", ChannelState.READING, None, 0)
    monkeypatch.setattr(macos, "read_log", lambda _since, _run: (seen, []))
    assert [(log["log"], log["read"]) for log in team_cli.read_records(3).logs] == [
        (macos.NAME, True)
    ]
