# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The response engine on a real Windows machine (a disposable GitHub runner only; see
``conftest.py``). Every test acts only on helper processes and files it created itself, and
checks that the ``Prohori`` firewall group is empty afterwards."""

import importlib
import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli.respond import recovery_script
from prohori.endpoint.audit import AuditLog, KeyringKeyStore
from prohori.endpoint.os import RegistryData
from prohori.endpoint.os.windows import ADD_RULE, WindowsOS
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Policy, decide, parse_policy
from prohori.endpoint.response import NOT_LOOPBACK, ResponseEngine, Status, UndoReason
from prohori.schema import Alert, Severity
from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

#: A plain Python, not a virtual-environment launcher (which would run the real interpreter as
#: a child process, so suspending the launcher would not stop the helper).
PYTHON = getattr(sys, "_base_executable", sys.executable)
HEARTBEAT = """
import pathlib, sys, time
beat = pathlib.Path(sys.argv[1])
n = 0
while True:
    n += 1
    beat.write_text(str(n))
    time.sleep(0.02)
"""
RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
P95_LIMIT = 0.5


def _policy(do: list[str]) -> Policy:
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": "enforce",
            "playbooks": [{"id": "live", "when": {"rule": "*"}, "do": do, "mode": "enforce"}],
        }
    )
    assert policy is not None, errors
    return policy


def _group(machine: WindowsOS) -> list[str]:
    return [r.name for r in machine.firewall_rules()]


@pytest.fixture
def machine() -> Iterator[WindowsOS]:
    real = WindowsOS()
    assert _group(real) == [], "the Prohori group must be empty before a live test"
    yield real
    left = _group(real)
    for name in left:
        real.remove_firewall_rule(name)
    assert left == [], f"firewall rules were left behind: {left}"


class Helper:
    """A process this test started, writing a heartbeat file every 20 ms."""

    def __init__(self, folder: Path) -> None:
        script = folder / "heartbeat.py"
        script.write_text(HEARTBEAT, encoding="utf-8")
        self.beat = folder / "beat.txt"
        self.process = subprocess.Popen([PYTHON, str(script), str(self.beat)])  # noqa: S603
        deadline = time.monotonic() + 10
        while self.count() == 0:
            assert time.monotonic() < deadline, "the helper did not start"
            time.sleep(0.05)

    def count(self) -> int:
        try:
            return int(self.beat.read_text() or 0)
        except (OSError, ValueError):
            return 0

    def running(self, within: float = 0.25) -> bool:
        """Whether the count goes up ``within`` so many seconds. One look can fall into the moment
        the helper has emptied its file, so it is read again until then."""
        first, deadline = self.count(), time.monotonic() + within
        while time.monotonic() < deadline:
            time.sleep(0.05)
            if self.count() > first:
                return True
        return False

    def stop(self) -> None:
        self.process.kill()
        self.process.wait(timeout=10)


@pytest.fixture
def helper(tmp_path: Path) -> Iterator[Helper]:
    started = Helper(tmp_path)
    yield started
    started.stop()


def _alert(machine: WindowsOS, helper: Helper, **extra: str) -> Alert:
    entry = machine.process(helper.process.pid)
    assert entry is not None
    assert entry.executable is not None
    # Sysmon logs milliseconds: use the start time cut to milliseconds, not "now".
    seen = entry.ref.started.replace(microsecond=entry.ref.started.microsecond // 1000 * 1000)
    return Alert(
        detector_id="PRH-LIVE-001",
        title="live test",
        severity=Severity.HIGH,
        event_ids=("evt-live",),
        entities={
            "process.pid": str(entry.pid),
            "process.executable": entry.executable,
            **extra,
        },
        first_seen=seen,
        last_seen=seen,
    )


def test_suspend_is_fast_and_resume_works(
    machine: WindowsOS, helper: Helper, tmp_path: Path
) -> None:
    policy = _policy(["suspend_process"])
    alert = _alert(machine, helper)
    timings: list[float] = []
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore()) as log:
        engine = ResponseEngine(
            machine, log, policy, own_pids=frozenset({os.getpid()}), breaker_limit=1000
        )
        # Of 20 rounds, the 95th percentile would be the slowest one: one stall of the runner.
        for _ in range(60):
            started = time.perf_counter()
            handled = engine.handle(Response(alert, decide(alert, policy)))
            timings.append(time.perf_counter() - started)
            assert [r.status for r in handled.results] == [Status.DONE], handled
            assert not helper.running(), "the helper kept writing while suspended"
            # As if its time were up: what the user lets go is asked about the next time.
            assert engine.undo(handled.results[0].id, UndoReason.EXPIRED).ok
            assert helper.running(within=5), "the helper did not continue after resume"
    # "inclusive": never beyond the slowest one measured, whatever the disk did once.
    p95 = statistics.quantiles(timings, n=20, method="inclusive")[-1]
    print(json.dumps({"suspend_p95_seconds": p95, "max": max(timings)}))
    assert p95 < P95_LIMIT
    assert statistics.median(timings) < P95_LIMIT / 2


def test_a_process_block_is_in_windows_and_release_all_removes_it(
    machine: WindowsOS, helper: Helper, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _policy(["block_process_network"])
    alert = _alert(machine, helper)
    audit = tmp_path / "audit"
    with AuditLog(audit, clock=machine.now, keys=KeyringKeyStore()) as log:
        engine = ResponseEngine(machine, log, policy)
        assert [
            r.status for r in engine.handle(Response(alert, decide(alert, policy))).results
        ] == [Status.DONE]
    rules = machine.firewall_rules()
    assert len(rules) == 2
    assert {r.program for r in rules} == {alert.entities["process.executable"]}
    active = machine.powershell(
        "$out = @(Get-NetFirewallRule -Group 'Prohori' -PolicyStore ActiveStore | "
        "ForEach-Object { [pscustomobject]@{ action = [string]$_.Action; "
        "enabled = [string]$_.Enabled; direction = [string]$_.Direction } })\n"
        "ConvertTo-Json -InputObject $out -Compress",
        {},
    )
    assert sorted(a["direction"] for a in active) == ["Inbound", "Outbound"]
    assert {a["action"] for a in active} == {"Block"}
    assert {a["enabled"] for a in active} == {"True"}
    result = CliRunner().invoke(app, ["respond", "release", "--all", "--dir", str(audit)])
    assert result.exit_code == 0, result.output
    assert _group(machine) == []


def test_the_recovery_script_undoes_without_python(
    machine: WindowsOS, helper: Helper, tmp_path: Path
) -> None:
    policy = _policy(["suspend_process", "block_address"])
    alert = _alert(machine, helper, **{"destination.ip": "203.0.113.77"})
    audit = tmp_path / "audit"
    with AuditLog(audit, clock=machine.now, keys=KeyringKeyStore()) as log:
        engine = ResponseEngine(machine, log, policy)
        statuses = [r.status for r in engine.handle(Response(alert, decide(alert, policy))).results]
    assert statuses == [Status.DONE, Status.DONE]
    assert not helper.running()
    assert len(_group(machine)) == 2
    script = tmp_path / "prohori-recover.ps1"
    script.write_text(recovery_script(), encoding="utf-8-sig", newline="\r\n")
    done = subprocess.run(  # noqa: S603
        [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
            "-AuditDir",
            str(audit),
            "-QuarantineDir",
            str(tmp_path / "quarantine"),
        ],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    print(done.stdout)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _group(machine) == []
    assert helper.running(within=5)


def test_a_quarantined_file_comes_back_byte_identical(machine: WindowsOS, tmp_path: Path) -> None:
    original = tmp_path / "docs" / "dummy.bin"
    original.parent.mkdir()
    content = secrets.token_bytes(64 * 1024)
    original.write_bytes(content)
    policy = _policy(["quarantine_file"])
    alert = Alert(
        detector_id="PRH-LIVE-002",
        title="live test",
        severity=Severity.HIGH,
        event_ids=("evt-live",),
        entities={"file.path": str(original)},
        first_seen=machine.now(),
        last_seen=machine.now(),
    )
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore()) as log:
        engine = ResponseEngine(machine, log, policy, quarantine_dir=str(tmp_path / "q"))
        result = engine.handle(Response(alert, decide(alert, policy))).results[0]
        assert result.status is Status.DONE, result
        assert not original.exists()
        stored = Path(str(engine.actions[result.id].undo["quarantined"]))  # type: ignore[index]
        acl = subprocess.run(  # noqa: S603
            ["icacls.exe", str(stored)], capture_output=True, text=True, check=True
        ).stdout
        assert "(DENY)" in acl
        assert engine.undo(result.id).ok
    assert original.read_bytes() == content


def test_a_file_is_not_put_back_through_a_junction(machine: WindowsOS, tmp_path: Path) -> None:
    folder, elsewhere = tmp_path / "docs", tmp_path / "elsewhere"
    folder.mkdir()
    elsewhere.mkdir()
    original = folder / "dummy.bin"
    original.write_bytes(b"live test")
    policy = _policy(["quarantine_file"])
    alert = Alert(
        detector_id="PRH-LIVE-002",
        title="live test",
        severity=Severity.HIGH,
        event_ids=("evt-live",),
        entities={"file.path": str(original)},
        first_seen=machine.now(),
        last_seen=machine.now(),
    )
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore()) as log:
        engine = ResponseEngine(machine, log, policy, quarantine_dir=str(tmp_path / "q"))
        result = engine.handle(Response(alert, decide(alert, policy))).results[0]
        assert result.status is Status.DONE, result
        folder.rmdir()
        subprocess.run(  # noqa: S603
            ["cmd.exe", "/c", "mklink", "/J", str(folder), str(elsewhere)],
            check=True,
            capture_output=True,
        )
        undone = engine.undo(result.id)
        print(undone.detail)
        assert not undone.ok
        assert list(elsewhere.iterdir()) == []
        folder.rmdir()  # removes the junction, not what it leads to
        assert engine.undo(result.id).ok
    assert original.read_bytes() == b"live test"


def test_a_run_value_is_disabled_and_restored(machine: WindowsOS, tmp_path: Path) -> None:
    name = f"ProhoriLiveTest{secrets.token_hex(4)}"
    path = f"{RUN_KEY}\\{name}"
    machine.registry_put(path, RegistryData(2, '"C:\\Tools\\never-run.exe" --quiet'))
    try:
        policy = _policy(["disable_persistence"])
        alert = Alert(
            detector_id="PRH-LIVE-003",
            title="live test",
            severity=Severity.HIGH,
            event_ids=("evt-live",),
            entities={"registry.path": path},
            first_seen=machine.now(),
            last_seen=machine.now(),
        )
        with AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore()) as log:
            engine = ResponseEngine(machine, log, policy, snapshot_dir=str(tmp_path / "s"))
            result = engine.handle(Response(alert, decide(alert, policy))).results[0]
            assert result.status is Status.DONE, result
            assert machine.registry_read(path) is None
            assert engine.undo(result.id).ok
        assert machine.registry_read(path) == '"C:\\Tools\\never-run.exe" --quiet'
    finally:
        machine.registry_delete(path)


def test_windows_accepts_the_isolation_ranges(machine: WindowsOS) -> None:
    """Isolating the runner would cut it off from GitHub, so the rule is added disabled: this
    checks that Windows accepts the address ranges, not the isolation itself."""
    disabled = ADD_RULE.replace("Enabled = 'True'", "Enabled = 'False'")
    assert disabled != ADD_RULE
    name = "Prohori live isolation check"
    expires = machine.now() + timedelta(minutes=5)
    try:
        machine.powershell(
            disabled,
            {
                "name": name,
                "group": "Prohori",
                "direction": "Outbound",
                "description": f"prohori-expires={expires.isoformat()}",
                "program": None,
                "remote": NOT_LOOPBACK,
            },
        )
        rules = machine.firewall_rules()
        assert [r.name for r in rules] == [name]
        assert "127.0.0.1" not in (rules[0].remote_address or "")
    finally:
        machine.remove_firewall_rule(name)


def test_the_look_back_reads_windows_logs() -> None:
    """Step 60a: every log is read or said why not, and a harmless service planted in an odd
    place is found. The service is never started, and removed again."""
    from prohori.endpoint.lookback.logs import look_back
    from prohori.endpoint.scenario import builtin
    from prohori.endpoint.sensors import winevent
    from prohori.endpoint.sensors.hub import ChannelState

    history = winevent.WinHistory()  # type: ignore[attr-defined,unused-ignore]
    name = f"ProhoriLookBack{os.getpid()}"
    program = Path.home() / "Downloads" / "prohori-nothing.exe"  # there is no such file
    sc = Path(os.environ["WINDIR"]) / "System32" / "sc.exe"
    subprocess.run(  # noqa: S603
        [str(sc), "create", name, "binPath=", str(program), "start=", "demand"],
        check=True,
        capture_output=True,
        timeout=60,
    )
    try:
        deadline = time.monotonic() + 30
        while True:
            started = time.monotonic()
            report = look_back(history, builtin(), datetime.now(UTC), days=1)
            found = [f for f in report.findings if f.kind == "odd-service"]
            if any(name in text for f in found for text in f.examples):
                break
            assert time.monotonic() < deadline, report
            time.sleep(2)
    finally:
        subprocess.run(  # noqa: S603
            [str(sc), "delete", name], check=False, capture_output=True, timeout=60
        )
    print(f"look back: {time.monotonic() - started:.1f} s, {report.verdict}")
    for coverage in report.coverage:
        print(f"  {coverage.log}: {coverage.state} {coverage.oldest} {coverage.records} records")
    states = {c.log: c.state for c in report.coverage}
    assert states["Security"] is ChannelState.READING
    assert states["System"] is ChannelState.READING


def test_a_team_bundle_of_this_pc_opens_and_names_nobody(tmp_path: Path) -> None:
    """Step 76: the runner's own logs, sealed and opened again."""
    import getpass
    import socket

    from typer.testing import CliRunner

    from prohori.cli import app
    from prohori.team.bundle import open_bundle, read_key

    key, bundle = tmp_path / "team.key", tmp_path / "runner.prohori"
    runner = CliRunner()
    assert runner.invoke(app, ["team", "new-key", str(key)]).exit_code == 0
    collect = ["team", "collect", "--key", str(key), "-o", str(bundle), "--days", "2"]
    done = runner.invoke(app, collect)
    print(done.output)
    assert done.exit_code == 0
    opened = open_bundle(bundle, read_key(key))
    print(f"{len(opened.events)} events, {opened.manifest['names_replaced']} names replaced")
    assert opened.events
    assert opened.encrypted
    text = "".join(event.model_dump_json() for event in opened.events).casefold()
    for name in (getpass.getuser(), socket.gethostname()):
        assert name.casefold() not in text
    out = tmp_path / "team"
    shown = runner.invoke(app, ["team", "report", str(bundle), "--key", str(key), "-o", str(out)])
    assert shown.exit_code in {0, 3}, shown.output
    assert (out / "team.md").exists()


def test_the_places_are_read() -> None:
    """Step 60b: every place can be read by an administrator, and a harmless entry planted in the
    user's Run key is found. It names a file that does not exist, and is removed again."""

    from prohori.endpoint.lookback import places, places_windows
    from prohori.endpoint.os.provenance import check_signature

    winreg: Any = importlib.import_module("winreg")  # typed on Windows only
    name = f"ProhoriPlaces{os.getpid()}"
    run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, run, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, r"C:\ProgramData\prohori-nothing.exe")
    try:
        started = time.monotonic()
        found = places_windows.read()  # type: ignore[attr-defined,unused-ignore]
        findings = places.judge(found, check_signature)
        print(f"places: {time.monotonic() - started:.1f} s, {len(found.autostarts)} entries")
    finally:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, run, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
    for finding in findings:
        print(f"  {finding.kind} {finding.count} {finding.examples}")
    assert found.not_read == {}
    unsigned = next(f for f in findings if f.kind == "unsigned-autostart")
    assert any(name in text for text in unsigned.examples)


def test_a_new_start_up_entry_is_found_disabled_and_put_back(tmp_path: Path) -> None:
    """Step 65a: the service's reader finds a Run entry in the user's own hive by its SID, and the
    response engine takes it out and puts it back as it was."""
    import win32api
    import win32con
    import win32security

    from prohori.endpoint.lookback.places import oddity
    from prohori.endpoint.os.provenance import check_signature

    # Loaded by name: the type checker on Linux knows nothing of this Windows-only module.
    places_windows: Any = importlib.import_module("prohori.endpoint.lookback.places_windows")
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    sid = win32security.ConvertSidToStringSid(
        win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    )
    machine = WindowsOS()
    name = f"ProhoriLive{secrets.token_hex(4)}"
    command = f'"{tmp_path}\\helper.exe" /quiet'
    machine.registry_put(f"{RUN_KEY}\\{name}", RegistryData(1, command))
    try:
        places = places_windows.read(sid, str(Path.home()))
        print(len(places.autostarts), "entries; not read:", places.not_read)
        (entry,) = [a for a in places.autostarts if a.name == name]
        assert entry.command == command
        assert oddity(entry, check_signature) is not None
        audit = AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore(), fsync=False)
        with audit:
            engine = ResponseEngine(
                machine,
                audit,
                _policy(["disable_persistence"]),
                quarantine_dir=str(tmp_path / "q"),
                snapshot_dir=str(tmp_path / "s"),
            )
            now = machine.now()
            alert = Alert(
                detector_id="PRH-WIN-021",
                title="live",
                severity=Severity.HIGH,
                event_ids=("evt-live",),
                entities={"registry.path": entry.item},
                first_seen=now,
                last_seen=now,
            )
            handled = engine.handle(Response(alert, decide(alert, engine.context.policy)))
            (result,) = handled.results
            assert result.status is Status.DONE, result
            assert machine.registry_read(f"{RUN_KEY}\\{name}") is None
            engine.undo(result.id)
            assert machine.registry_read(f"{RUN_KEY}\\{name}") == command
    finally:
        machine.registry_delete(f"{RUN_KEY}\\{name}")


def test_the_router_is_never_blocked(tmp_path: Path) -> None:
    """Step 66b: Windows tells its routers and DNS servers, and a policy cannot block them."""
    machine = WindowsOS()
    essential = sorted(a for a in machine.network_essentials() if ":" not in a and a != "0.0.0.0")  # noqa: S104 - compared, not bound
    print(f"{len(essential)} IPv4 routers and DNS servers")
    assert essential
    policy = _policy(["block_address"])
    now = machine.now()
    alert = Alert(
        detector_id="PRH-SPREAD-004",
        title="live",
        severity=Severity.MEDIUM,
        event_ids=("evt-live",),
        entities={"source.ip": essential[0]},
        first_seen=now,
        last_seen=now,
    )
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore()) as log:
        engine = ResponseEngine(machine, log, policy)
        (result,) = engine.handle(Response(alert, decide(alert, policy))).results
    assert result.status is Status.REFUSED, result
    assert _group(machine) == []


def test_a_message_window_opens_on_the_users_screen() -> None:
    """Windows opens the window in the session itself. Where nobody is at the screen (some of
    GitHub's machines), the service must say so instead of claiming that it told somebody."""
    from concurrent.futures import ThreadPoolExecutor

    from prohori.endpoint.service.messages import Shown, Telling

    screen_windows = importlib.import_module("prohori.endpoint.service.screen_windows")
    screen = importlib.import_module("tests_live.screen")

    def telling(text: str, seconds: int) -> Telling:
        return Telling("Prohori test", text, seconds, ())

    print(screen.sessions())
    sid = importlib.import_module("prohori.endpoint.service.pipe").current_user_sid()
    show = screen_windows.for_user(sid)
    if not screen_windows.sessions_of(sid):
        assert show(telling("nobody is there", 2)) is Shown.NOBODY
        return
    with ThreadPoolExecutor(1) as pool:
        waiting = pool.submit(show, telling("first line\nsecond line", 60))
        deadline = time.monotonic() + 20
        while not screen.windows("Prohori test") and not waiting.done():
            assert time.monotonic() < deadline, "no window"
            time.sleep(0.1)
        found = screen.windows("Prohori test")
        text = screen.text_of(found[0]) if found else ""
        screen.close_all("Prohori test")
        assert waiting.result(timeout=70) is Shown.READ
    assert "second line" in text
    assert show(telling("nobody closes this one", 2)) is Shown.UNREAD


@pytest.mark.parametrize("kind", ["service", "task", "debugger", "shell", "library"])
def test_what_starts_by_itself_is_switched_off_and_put_back(
    machine: WindowsOS, tmp_path: Path, kind: str
) -> None:
    """Step 82: each kind is switched off by the response engine, seen as off by Windows itself, and
    put back exactly."""
    name = f"prohori-test-{secrets.token_hex(4)}"
    program = f'"{PYTHON}" -c pass'
    nt = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"
    before = None
    if kind == "service":
        _tool("sc.exe", "create", name, "start=", "delayed-auto", "binPath=", program)
        entities = {"registry.path": f"HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name}"}

        def seen() -> str:
            return _tool("sc.exe", "qc", name)

        off = "DISABLED"
    elif kind == "task":
        _tool("schtasks.exe", "/create", "/tn", name, "/sc", "onlogon", "/tr", program, "/f")
        entities = {"file.path": f"C:\\Windows\\System32\\Tasks\\{name}"}

        def seen() -> str:
            return _tool("schtasks.exe", "/query", "/tn", name, "/xml")

        off = "<Enabled>false</Enabled>"
    else:
        path = {
            "debugger": f"{nt}\\Image File Execution Options\\{name}.exe\\Debugger",
            "shell": f"{nt}\\Winlogon\\Shell",
            "library": f"{nt}\\Windows\\AppInit_DLLs",
        }[kind]
        before = machine.registry_value(path)
        machine.registry_put(path, RegistryData(2, f"explorer.exe, {tmp_path}\\none.exe"))
        entities = {"registry.path": path}

        def seen() -> str:
            return repr(machine.registry_value(path))

        off = {"debugger": "None", "shell": "'explorer.exe'", "library": "data=''"}[kind]
    try:
        on = seen()
        assert off not in on
        alert = Alert(
            detector_id="PRH-LIVE-082",
            title="live test",
            severity=Severity.HIGH,
            event_ids=("evt-live",),
            entities=entities,
            first_seen=machine.now(),
            last_seen=machine.now(),
        )
        policy = _policy(["disable_persistence"])
        audit = AuditLog(tmp_path / "audit", clock=machine.now, keys=KeyringKeyStore(), fsync=False)
        with audit:
            engine = ResponseEngine(
                machine,
                audit,
                policy,
                quarantine_dir=str(tmp_path / "q"),
                snapshot_dir=str(tmp_path / "s"),
            )
            result = engine.handle(Response(alert, decide(alert, policy))).results[0]
            assert result.status is Status.DONE, result
            assert off in seen(), seen()
            undone = engine.undo(result.id)
            assert undone.ok, undone.detail
        back = seen().replace("<Enabled>true</Enabled>", "")
        assert "".join(back.split()) == "".join(on.replace("<Enabled>true</Enabled>", "").split())
    finally:
        if kind == "service":
            _tool("sc.exe", "delete", name)
        elif kind == "task":
            _tool("schtasks.exe", "/delete", "/tn", name, "/f")
        elif before is None:
            machine.registry_delete(entities["registry.path"])
        else:
            machine.registry_put(entities["registry.path"], before)


def _tool(name: str, *arguments: str) -> str:
    system32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
    done = subprocess.run(  # noqa: S603 - tools of Windows
        [str(system32 / name), *arguments], capture_output=True, text=True, timeout=60, check=False
    )
    print(name, arguments[0], done.returncode, done.stdout.strip()[-300:], done.stderr.strip())
    assert done.returncode == 0
    return done.stdout


SUBSCRIBE = """
$ErrorActionPreference = 'Stop'; $ns = 'root/subscription'; $name = '%s'
if ('%s' -eq 'add') {
    $filter = New-CimInstance -Namespace $ns -ClassName __EventFilter -Property @{
        Name = $name; EventNamespace = 'root/cimv2'; QueryLanguage = 'WQL'
        Query = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 " +
            "WHERE TargetInstance ISA 'Win32_Tape'" }
    $consumer = New-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -Property @{
        Name = $name; CommandLineTemplate = 'whoami.exe /never' }
    New-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -Property @{
        Filter = [ref]$filter; Consumer = [ref]$consumer } | Out-Null
} else {
    Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding |
        Where-Object { $_.Filter.Name -eq $name } | Remove-CimInstance
    foreach ($kind in '__EventFilter', 'CommandLineEventConsumer') {
        Get-CimInstance -Namespace $ns -ClassName $kind | Where-Object { $_.Name -eq $name } |
            Remove-CimInstance }
}
"""


def test_subscriptions_and_administrators_are_read(tmp_path: Path) -> None:
    places_windows: Any = importlib.import_module("prohori.endpoint.lookback.places_windows")
    name = f"prohori-test-{secrets.token_hex(4)}"
    before = places_windows.read()
    print("not read:", before.not_read, "administrators:", len(before.admins))
    assert not {"WMI subscriptions", "Administrators"} & set(before.not_read)
    script = tmp_path / "subscribe.ps1"

    def subscribe(what: str) -> None:
        script.write_text(SUBSCRIBE % (name, what), encoding="utf-8")
        _tool(
            "WindowsPowerShell\\v1.0\\powershell.exe",
            *("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)),
        )

    subscribe("add")
    try:
        found = {
            a.name: a for a in places_windows.read().autostarts if a.place.value == "on-an-event"
        }
        assert "whoami.exe /never" in found[name].command
        # Step 84b: Windows wrote it down as well, and the look back finds it there.
        told = _until_told("wmi-subscription", name)
        assert "whoami.exe /never" in told, told
    finally:
        subscribe("remove")
    assert name not in {a.name for a in places_windows.read().autostarts}


def _until_told(kind: str, name: str) -> str:
    """The example of a finding of the look back that holds ``name``; waits for the log."""
    from prohori.endpoint.lookback.logs import look_back
    from prohori.endpoint.scenario import builtin
    from prohori.endpoint.sensors import winevent

    history = winevent.WinHistory()  # type: ignore[attr-defined,unused-ignore]
    deadline = time.monotonic() + 60
    while True:
        report = look_back(history, builtin(), datetime.now(UTC), days=1)
        texts = [t for f in report.findings if f.kind == kind for t in f.examples if name in t]
        if texts:
            return texts[0]
        states = {c.log: (c.state.value, c.records) for c in report.coverage}
        assert time.monotonic() < deadline, (states, report.findings)
        time.sleep(2)


def test_a_task_that_lives_for_a_moment_is_found_afterwards() -> None:
    """Step 84b. The log of the Task Scheduler is off by default; the test turns it on."""
    log = "Microsoft-Windows-TaskScheduler/Operational"
    was_on = "enabled: true" in _tool("wevtutil.exe", "gl", log)
    _tool("wevtutil.exe", "sl", log, "/e:true")
    name = f"prohori-test-{secrets.token_hex(4)}"
    try:
        program = ("/tr", "whoami.exe", "/sc", "once", "/st", "23:59")
        _tool("schtasks.exe", "/create", "/tn", name, *program)
        _tool("schtasks.exe", "/delete", "/tn", name, "/f")
        assert _until_told("short-lived-task", name) == f"\\{name}"
    finally:
        if not was_on:
            _tool("wevtutil.exe", "sl", log, "/e:false")


def test_which_ordinary_scripts_the_rules_speak_about() -> None:
    """Nothing in these tests fetches a script and runs it. What the rules for scripts say about
    this machine's PowerShell log is shown with the lines that made them speak."""
    from prohori.endpoint.scenario import builtin
    from prohori.endpoint.sensors import winevent
    from prohori.endpoint.sensors.channels import CHANNELS
    from prohori.parsers.windows_security import WindowsSecurityParser
    from prohori.rules import RuleEngine

    history = winevent.WinHistory()  # type: ignore[attr-defined,unused-ignore]
    rules = [r for r in builtin() if r.id.startswith("PRH-EXEC")]
    parser, since = WindowsSecurityParser(), datetime.now(UTC) - timedelta(hours=2)
    (channel,) = [c for c in CHANNELS if c.name == "Microsoft-Windows-PowerShell/Operational"]
    told: dict[str, int] = {}
    for record in reversed(history.read(channel, since, 5000)):
        event = parser.parse_rendered(record.xml, str(record.record_id))
        if event is None or event.script is None or not event.script.text:
            continue
        for alert in RuleEngine(rules).run([event]):
            told[alert.detector_id] = told.get(alert.detector_id, 0) + 1
            if told[alert.detector_id] > 3:
                continue
            text = event.script.text
            words = r"(?i)iex|invoke-expression|downloadstring|frombase64|add-type|::load"
            near = [text[max(m.start() - 200, 0) : m.end() + 200] for m in re.finditer(words, text)]
            print(alert.detector_id, event.script.path, event.script.part, near[:3] or text[:400])
    print("spoken:", told)
    assert "PRH-EXEC-008" not in told  # PowerShell's own list of commands made it speak before


#: Asks Windows for every key and passes each on unread, for a few seconds. It stands for a program
#: that follows the keyboard; on this machine nobody types.
FOLLOWER = """
import ctypes, ctypes.wintypes as w, time
user = ctypes.WinDLL("user32")
kind = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, w.WPARAM, w.LPARAM)
user.CallNextHookEx.argtypes = [w.HHOOK, ctypes.c_int, w.WPARAM, w.LPARAM]
user.CallNextHookEx.restype = ctypes.c_ssize_t
user.SetWindowsHookExW.argtypes = [ctypes.c_int, kind, w.HINSTANCE, w.DWORD]
user.SetWindowsHookExW.restype = w.HHOOK
passed_on = kind(lambda code, first, second: user.CallNextHookEx(None, code, first, second))
print("set:", bool(user.SetWindowsHookExW(13, passed_on, None, 0)), flush=True)
time.sleep(12)
"""


def test_windows_reports_who_follows_the_keyboard() -> None:
    """Step 85c: the trace session starts, tells of the stand-in, and leaves nothing behind."""
    from prohori.endpoint.keys import KeyUse, Way

    # Loaded by name: the type checker on Linux knows nothing of this Windows-only module.
    keys_windows: Any = importlib.import_module("prohori.endpoint.keys_windows")

    trace = keys_windows.start()
    try:
        assert trace.problem == ""
        helper = subprocess.Popen(  # noqa: S603 - this test's own stand-in
            [sys.executable, "-c", FOLLOWER], stdout=subprocess.PIPE
        )
        try:
            assert helper.stdout is not None
            print(helper.stdout.readline())
            deadline = time.monotonic() + 20
            seen: list[KeyUse] = []
            while not any(use.way is Way.HOOK for use in seen):
                assert time.monotonic() < deadline, seen
                time.sleep(0.5)
                seen += trace.take()
            print(seen)
        finally:
            helper.kill()
            helper.communicate(timeout=30)
    finally:
        trace.close()
    assert "Prohori-Keys" not in _tool("logman.exe", "query", "-ets")
