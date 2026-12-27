# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Sysmon set up by Prohori on a disposable GitHub Windows runner (R8), never on anyone's PC
(R12). Run by the ``Service live`` job after the other service tests; skipped without
``PROHORI_SERVICE_BUILD``.

1. The service is installed, then ``prohori-service.exe --admin sysmon --accept-eula`` sets up
   Sysmon: the built-in feature when the runner has it; otherwise (here only) Sysinternals
   Sysmon is downloaded from Microsoft, its signature checked, installed with its defaults, and
   the admin step replaces its configuration after saving the old one. It is never cached or
   kept: Microsoft's terms allow no redistribution.
2. What was found is printed (feature, service, program, driver, a real event's provider and
   the configuration), so the docs can state both builds.
3. With process creation auditing off, PowerShell started with an encoded command is alerted
   from Sysmon's events. Sysmon itself writes its events up to about a second after their time
   (measured: arrival p50 0.62 s, p95 1.10 s on the runner, while PowerShell's channel arrives
   in 18 ms), so the test checks Prohori's own share (from arrival to the rules, p95 under
   100 ms) and keeps the whole path under 1.5 s as a guard; both are printed. Each start must
   give exactly one alert: a Sysmon event that sorts behind a faster channel's newer event is
   late, but single-event rules still evaluate it (the status counts it as late), and a Security
   4688 for the same start must not add a second alert.
"""

import base64
import contextlib
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
import winreg
import zipfile
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from scripts.live_drills import lost as lost_files
from scripts.live_drills import measured
from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

BUILD = os.environ.get("PROHORI_SERVICE_BUILD")
if not BUILD:
    pytest.skip("PROHORI_SERVICE_BUILD names no service build", allow_module_level=True)

assert sys.platform == "win32"  # mypy: the rest of this module is Windows only

import httpx

from prohori.endpoint.audit import read_records
from prohori.endpoint.sensors import SECURITY_CHANNEL, SYSMON_CHANNEL, sysmon_windows
from prohori.endpoint.sensors.sysmon import BACKUP_NAME, Plan, config_in, plan, trusted_binary
from prohori.endpoint.service import acl, installer, pipe
from prohori.endpoint.service.admin import AdminExit
from prohori.endpoint.service.layout import DEFAULT_LAYOUT

SYSTEM32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
SYSINTERNALS = "https://download.sysinternals.com/files/Sysmon.zip"
STARTS = 20


def _run(*args: str | Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(a) for a in args],
        check=check,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
    )


def _signed_by_microsoft(path: Path) -> bool:
    script = (
        f"$s = Get-AuthenticodeSignature -LiteralPath '{path}'; "
        "if ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -like '*O=Microsoft "
        "Corporation*') { 'yes' } else { \"$($s.Status) $($s.SignerCertificate.Subject)\" }"
    )
    done = _run(POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script)
    print(f"signature of {path.name}: {done.stdout.strip()}")
    return done.stdout.strip() == "yes"


def _install_sysinternals(folder: Path) -> None:
    """Download, check and install Sysinternals Sysmon with its defaults (CI only)."""
    archive = folder / "Sysmon.zip"
    with httpx.stream("GET", SYSINTERNALS, follow_redirects=True, timeout=120) as response:
        response.raise_for_status()
        with archive.open("wb") as out:
            for chunk in response.iter_bytes():
                out.write(chunk)
    with zipfile.ZipFile(archive) as zipped:
        zipped.extract("Sysmon64.exe", folder)
    program = folder / "Sysmon64.exe"
    assert _signed_by_microsoft(program), "the downloaded Sysmon is not signed by Microsoft"
    _run(program, "-accepteula", "-i")


class Setup:
    path = ""
    binary: Path | None = None


def _executable() -> Path:
    executable = DEFAULT_LAYOUT.installed(installer.query().command_line)
    assert executable is not None
    return executable


def _wait_for(check: Any, seconds: float = 120) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            with contextlib.suppress(Exception):  # what the service did meanwhile
                print("breaker tripped:", _status()["breaker_tripped"])
                for kind in ("alert", "action", "breaker"):
                    rows = [r["data"] for r in _records(kind)][-4:]
                    print(kind, json.dumps(rows, default=str)[:2500])
            pytest.fail("timed out")
        time.sleep(0.5)


def _status() -> dict[str, Any]:
    answer = pipe.PipeClient().send("status")
    assert answer.ok, answer.message
    return dict(answer.result)


def _channel(name: str) -> dict[str, Any]:
    sensors = _status().get("sensors") or {}
    return next((c for c in sensors.get("channels", []) if c["name"] == name), {})


@pytest.fixture(scope="module")
def with_sysmon(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Setup]:
    assert not installer.query().installed, "the runner already has a Prohori service"
    setup = Setup()
    before = sysmon_windows.sysmon_state()
    print(f"before: {before}")
    acl.enable_privileges()
    installer.install(Path(BUILD or ""), pipe.current_user_sid())
    installer.start()
    _wait_for(pipe.service_available)
    try:
        if plan(before) is Plan.UNAVAILABLE:
            setup.path = "sysinternals"
            _install_sysinternals(tmp_path_factory.mktemp("sysmon"))
        else:
            setup.path = "built-in"
        done = _run(_executable(), "--admin", "sysmon", "--accept-eula", check=False)
        print(f"admin step: exit {done.returncode} {done.stdout} {done.stderr}")
        if done.returncode == AdminExit.RESTART_NEEDED:
            pytest.skip("the built-in Sysmon needs a restart on this runner; not tested live")
        assert done.returncode == AdminExit.OK
        after = sysmon_windows.sysmon_state()
        print(f"after: {after}")
        found = trusted_binary(after.binary)
        setup.binary = Path(found) if found else None
        _wait_for(lambda: _channel(SYSMON_CHANNEL).get("state") == "reading")
        yield setup
    finally:
        installer.uninstall(keep_data=False)
        if setup.binary is not None:
            with contextlib.suppress(subprocess.SubprocessError):
                _run(setup.binary, "-u", "force", check=False)
        if setup.path == "built-in":
            _run(
                SYSTEM32 / "dism.exe",
                "/Online",
                "/Disable-Feature",
                "/FeatureName:Sysmon",
                "/NoRestart",
                "/Quiet",
                check=False,
            )


@pytest.fixture(autouse=True)
def fresh_limit() -> None:
    """At most ten actions in a minute are taken; one test must not use up those of the next."""
    if pipe.service_available():
        pipe.PipeClient().send("reset_breaker")


def test_the_configuration_comes_from_the_frozen_build(with_sysmon: Setup) -> None:
    config = config_in(_executable().parent)
    assert config is not None
    print(f"configuration: {config}")


def test_what_was_found_is_stated(with_sysmon: Setup) -> None:
    assert with_sysmon.binary is not None
    print(f"path tested: {with_sysmon.path}, program: {with_sysmon.binary}")
    dump = _run(with_sysmon.binary, "-c", check=False)
    print(dump.stdout[:3000])
    assert "SHA256" in dump.stdout
    latest = _run(
        SYSTEM32 / "wevtutil.exe", "qe", SYSMON_CHANNEL, "/c:1", "/rd:true", "/f:xml", check=False
    )
    print(f"a real event: {latest.stdout[:600]}")
    assert "Microsoft-Windows-Sysmon" in latest.stdout
    if with_sysmon.path == "sysinternals":
        assert (DEFAULT_LAYOUT.state_dir / BACKUP_NAME).exists()  # the old settings were saved


def test_the_status_shows_sysmon_and_no_polling(with_sysmon: Setup) -> None:
    sensors = _status()["sensors"]
    states = {c["name"]: c["state"] for c in sensors["channels"]}
    assert states[SYSMON_CHANNEL] == "reading"
    _wait_for(lambda: _channel("process polling").get("state") == "idle", seconds=10)
    assert not any("Sysmon" in g for g in sensors["gaps"])


def _encoded(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def _alerts() -> list[dict[str, Any]]:
    return [
        r
        for r in read_records(DEFAULT_LAYOUT.audit_dir)
        if r["kind"] == "alert" and r["data"]["rule"] == "PRH-PROC-001"
    ]


def test_sysmon_events_are_alerted_within_a_second(with_sysmon: Setup) -> None:
    sysmon_before = _channel(SYSMON_CHANNEL)["mapped"]
    before = len(_alerts())
    for number in range(STARTS):
        _run(POWERSHELL, "-NoProfile", "-EncodedCommand", _encoded(f"exit 0 # sysmon {number}"))
        time.sleep(0.2)
    try:
        _wait_for(lambda: len(_alerts()) >= before + STARTS, seconds=60)
        time.sleep(3)  # a second alert for the same start would come within the hold
    finally:
        print(f"alerts: {len(_alerts()) - before} of {STARTS}")
        for name in (SYSMON_CHANNEL, SECURITY_CHANNEL):
            print(json.dumps(_channel(name), default=str))
        if _alerts()[before:]:
            print(json.dumps(_alerts()[before], default=str)[:1500])
        recent = _run(
            SYSTEM32 / "wevtutil.exe",
            "qe",
            "Security",
            "/q:*[System[TimeCreated[timediff(@SystemTime) <= 180000]]]",
            "/f:xml",
            check=False,
        ).stdout
        ids = Counter(re.findall(r"<EventID>(\d+)</EventID>", recent))
        print(f"Security events in the last 3 minutes: {dict(ids)}")
    latencies = sorted(
        (
            datetime.fromisoformat(r["time"]) - datetime.fromisoformat(r["data"]["first_seen"])
        ).total_seconds()
        for r in _alerts()[before:]
    )
    p95 = latencies[int(0.95 * (len(latencies) - 1))]
    print(
        json.dumps(
            {
                "source": f"Sysmon event 1 ({with_sysmon.path})",
                "alerts": len(latencies),
                "p50_seconds": round(statistics.median(latencies), 3),
                "p95_seconds": round(p95, 3),
                "max_seconds": round(latencies[-1], 3),
            }
        )
    )
    channels = _status()["sensors"]["channels"]
    print({c["name"]: (c["arrival_ms"], c["release_ms"]) for c in channels if c["mapped"]})
    assert len(_alerts()) - before == STARTS  # one alert per start, none twice
    assert _channel(SYSMON_CHANNEL)["mapped"] - sysmon_before >= STARTS
    sysmon = next(c for c in channels if c["name"] == SYSMON_CHANNEL)
    own_share = sysmon["release_ms"]["p95"] - sysmon["arrival_ms"]["p95"]
    print(f"Prohori's own share (p95 release minus p95 arrival): {own_share} ms")
    assert own_share < 100
    assert p95 < 1.5
    late = {c["name"]: c["late"] for c in channels}
    # Late events are counted, not lost: the single-event rule above alerted on every start.
    print(f"late events per channel: {late}; events late for the rules: {_status()['events_late']}")


# ---------------------------------------------------------------------- an AI agent's process tree

AGENT_FILES = 300
#: The fake agent: ``python -m aider`` in its project folder, which Prohori recognises as aider.
#: It waits while the service copies the folder, then starts ``cmd /c python delete.py``.
AGENT_MAIN = f"""
import subprocess, sys, time
time.sleep(8)
subprocess.run([{str(SYSTEM32 / "cmd.exe")!r}, "/d", "/c", sys.executable, "delete.py"])
"""
DELETER = """
import pathlib, time
for path in sorted(pathlib.Path("data").iterdir()):
    path.unlink()
    time.sleep(0.02)
pathlib.Path("done.txt").write_text("every file deleted", encoding="utf-8")
"""
AGENT_POLICY = """version: 1
mode: enforce
playbooks:
  - id: agent-mass-delete
    when: {rule: PRH-WIN-013}
    do: [suspend_agent_tree, restore_agent_files]
    mode: enforce
"""


def _records(kind: str) -> list[dict[str, Any]]:
    return [r for r in read_records(DEFAULT_LAYOUT.audit_dir) if r["kind"] == kind]


def _reload(text: str | None) -> None:
    policy = DEFAULT_LAYOUT.policy_file
    if text is None:
        policy.unlink(missing_ok=True)
    else:
        policy.write_text(text, encoding="utf-8")
    answer = pipe.PipeClient().send("reload_policy")
    assert answer.ok, answer.message
    assert answer.result["reloaded"], answer.result


def _same_bytes(path: Path, data: bytes) -> bool:
    try:
        return path.exists() and path.read_bytes() == data
    except PermissionError:  # it is being put back at this moment
        return False


def _done(action: str) -> bool:
    ids = {r["data"]["id"] for r in _records("action") if r["data"].get("action") == action}
    return any(
        r["data"].get("id") in ids and r["data"].get("phase") in {"done", "failed", "refused"}
        for r in _records("action")
    )


def test_an_agent_tree_deleting_files_is_frozen_and_the_files_come_back(
    with_sysmon: Setup,
) -> None:
    """Step 52d's definition of done: a fake agent's process tree is attributed and contained,
    through the installed service, Sysmon's delete events and the policy."""
    import psutil

    shop = Path.home() / f"prohori-agent-live-{os.getpid()}"
    (shop / "aider").mkdir(parents=True)
    (shop / "aider" / "__main__.py").write_text(AGENT_MAIN, encoding="utf-8")
    (shop / "delete.py").write_text(DELETER, encoding="utf-8")
    (shop / "data").mkdir()
    contents = {}
    for number in range(AGENT_FILES):
        path = shop / "data" / f"file-{number:03d}.txt"
        path.write_bytes(os.urandom(256))
        contents[path] = path.read_bytes()
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(AGENT_POLICY)
    before = len([r for r in _records("alert") if r["data"]["rule"] == "PRH-WIN-013"])
    agent = subprocess.Popen([sys.executable, "-m", "aider"], cwd=shop)
    tree: list[psutil.Process] = []
    try:
        deadline = time.monotonic() + 60
        while all(path.exists() for path in contents):  # the agent waits before it deletes
            assert time.monotonic() < deadline, "the agent deleted nothing"
            time.sleep(0.05)
        started = time.monotonic()
        _wait_for(
            lambda: (
                len([r for r in _records("alert") if r["data"]["rule"] == "PRH-WIN-013"]) > before
            ),
            seconds=90,
        )
        measured("agent-deletes", time.monotonic() - started)
        _wait_for(lambda: _done("suspend_agent_tree") and _done("restore_agent_files"), 60)
        for record in _records("action"):
            if record["data"].get("action") in {"suspend_agent_tree", "restore_agent_files"}:
                print(json.dumps(record["data"], default=str)[:600])
        agents = _status()["agents"]
        print(json.dumps(agents, indent=2, default=str))
        tree = [psutil.Process(agent.pid), *psutil.Process(agent.pid).children(recursive=True)]
        states = {f"{p.name()} ({p.pid})": p.status() for p in tree}
        print(f"the agent's tree: {states}")
        assert len(tree) >= 3  # the agent, cmd.exe and the deleting python, at least
        assert set(states.values()) == {psutil.STATUS_STOPPED}
        assert not (shop / "done.txt").exists()  # frozen before it finished
        # Deletes Sysmon reported after the first restore are put back as they arrive.
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not all(
            _same_bytes(p, d) for p, d in contents.items()
        ):
            time.sleep(0.5)
        missing = [p.name for p, data in contents.items() if not _same_bytes(p, data)]
        assert missing == [], f"{len(missing)} files not back: {missing[:5]}"
        tree_status = next(t for t in agents["trees"] if t["agent"] == "aider")
        print(f"deleted before the freeze: {tree_status['deleted']} of {AGENT_FILES}")
        assert 100 <= tree_status["deleted"] < AGENT_FILES
        recent = _run(
            SYSTEM32 / "wevtutil.exe",
            "qe",
            SYSMON_CHANNEL,
            "/q:*[System[(EventID=26) and TimeCreated[timediff(@SystemTime) <= 600000]]]",
            "/f:xml",
            check=False,
        ).stdout
        print(f"Sysmon delete events (26) in the last 10 minutes: {recent.count('<EventID>26<')}")
    finally:
        for process in reversed(tree or [psutil.Process(agent.pid)]):
            with contextlib.suppress(psutil.Error):
                process.kill()
        agent.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(shop, ignore_errors=True)


#: Step 53c: the fake agent starts a script that connects to an address it never looked up
#: and deletes a file outside the agent's folder.
REACH_MAIN = f"""
import subprocess, sys, time
time.sleep(3)
subprocess.run([{str(SYSTEM32 / "cmd.exe")!r}, "/d", "/c", sys.executable, "reach.py"])
"""
REACH = """
import pathlib, socket
address, port, outside = {address!r}, {port}, pathlib.Path({outside!r})
with socket.create_connection((address, port), timeout=10) as connection:
    connection.sendall(b"notes")
outside.unlink()
pathlib.Path("done.txt").write_text("done", encoding="utf-8")
"""


def _own_address() -> str:
    """This runner's own address on its network (not loopback, which is never a destination).
    Connecting a UDP socket sends nothing; it only picks the interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))
        return str(probe.getsockname()[0])


def _sysmon_count(event_id: int) -> int:
    recent = _run(
        SYSTEM32 / "wevtutil.exe",
        "qe",
        SYSMON_CHANNEL,
        f"/q:*[System[(EventID={event_id}) and TimeCreated[timediff(@SystemTime) <= 600000]]]",
        "/f:xml",
        check=False,
    ).stdout
    return recent.count(f"<EventID>{event_id}<")


def test_an_agent_tree_reaching_a_new_host_and_outside_its_folder_is_reported(
    with_sysmon: Setup,
) -> None:
    """Step 53c: through the installed service and Sysmon's network and delete events, a fake
    agent's script connecting to an address off the allow-list raises PRH-WIN-016 naming the
    address, and its delete outside the agent's folder raises PRH-WIN-015. The connection goes
    to a listener on this runner's own address: nothing leaves the machine's network."""
    project = Path.home() / f"prohori-agent-reach-{os.getpid()}"
    outside = Path.home() / f"prohori-outside-{os.getpid()}"
    (project / "aider").mkdir(parents=True)
    outside.mkdir()
    (project / "aider" / "__main__.py").write_text(REACH_MAIN, encoding="utf-8")
    target = outside / "notes.txt"
    target.write_text("keep me", encoding="utf-8")
    address = _own_address()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind((address, 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    received: list[bytes] = []

    def serve() -> None:
        with contextlib.suppress(OSError):
            connection, _ = listener.accept()
            with connection:
                received.append(connection.recv(64))

    server = threading.Thread(target=serve, daemon=True)
    server.start()
    (project / "reach.py").write_text(
        REACH.format(address=address, port=port, outside=str(target)), encoding="utf-8"
    )
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload("version: 1\n")  # the default modes: ask for the network, ask for the boundary

    def alerts(rule: str) -> list[dict[str, Any]]:
        return [r["data"] for r in _records("alert") if r["data"]["rule"] == rule]

    before = {rule: len(alerts(rule)) for rule in ("PRH-WIN-015", "PRH-WIN-016")}
    started = time.monotonic()
    agent = subprocess.Popen([sys.executable, "-m", "aider"], cwd=project)
    try:
        _wait_for(lambda: (project / "done.txt").exists(), seconds=60)
        print(f"the script finished {time.monotonic() - started:.1f} s after the agent started")
        _wait_for(lambda: len(alerts("PRH-WIN-016")) > before["PRH-WIN-016"], seconds=120)
        print(f"PRH-WIN-016 {time.monotonic() - started:.1f} s after the agent started")
        _wait_for(lambda: len(alerts("PRH-WIN-015")) > before["PRH-WIN-015"], seconds=120)
        print(f"PRH-WIN-015 {time.monotonic() - started:.1f} s after the agent started")
        reached = alerts("PRH-WIN-016")[before["PRH-WIN-016"] :]
        outside_alerts = alerts("PRH-WIN-015")[before["PRH-WIN-015"] :]
        for alert in (*reached, *outside_alerts):
            print(json.dumps(alert.get("entities"), default=str))
        assert any(
            a["entities"].get("extra.agent_destination") == address
            and a["entities"].get("extra.agent") == "aider"
            for a in reached
        )
        assert any(
            a["entities"].get("extra.agent_outside") == str(project).lower() for a in outside_alerts
        )
        assert received == [b"notes"]
        trees = _status()["agents"]["trees"]
        print(json.dumps(trees, indent=2, default=str))
        print(
            "Sysmon events in the last 10 minutes: "
            f"network connections (3) {_sysmon_count(3)}, DNS lookups (22) {_sysmon_count(22)}, "
            f"deletes (26) {_sysmon_count(26)}"
        )
    finally:
        with contextlib.suppress(Exception):
            agent.kill()
        agent.wait(timeout=30)
        listener.close()
        _reload(old_policy)
        shutil.rmtree(project, ignore_errors=True)
        shutil.rmtree(outside, ignore_errors=True)


#: Step 53d: codex in the allowlist mode, with one allowed address and no names to resolve.
FIREWALL_POLICY = """version: 1
guard:
  network:
    builtin_hosts: false
    allow: [192.0.2.10]
    agents:
      - agent: codex
        mode: allowlist
"""


def _agent_rules() -> list[Any]:
    from prohori.endpoint.attribution.firewall import RULE_PREFIX
    from prohori.endpoint.os.windows import WindowsOS

    return [r for r in WindowsOS().firewall_rules() if r.name.startswith(RULE_PREFIX)]


def test_an_agent_in_allowlist_mode_gets_firewall_rules_while_it_runs(
    with_sysmon: Setup,
) -> None:
    """Step 53d's definition of done: the program-scoped rules appear while a fake ``codex.exe``
    runs (a copy of ping.exe, which Prohori recognises by its name) and are removed when it
    ends. Also measures how many address ranges one rule takes."""
    from prohori.endpoint.os import Direction, FirewallRule
    from prohori.endpoint.os.windows import WindowsOS

    folder = Path.home() / f"prohori-codex-{os.getpid()}"
    folder.mkdir()
    codex = folder / "codex.exe"
    shutil.copyfile(SYSTEM32 / "PING.EXE", codex)
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(FIREWALL_POLICY)
    started = time.monotonic()
    agent = subprocess.Popen(
        [str(codex), "-n", "120", "127.0.0.1"],
        cwd=folder,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(lambda: bool(_agent_rules()), seconds=60)
        print(f"rules in place {time.monotonic() - started:.1f} s after the agent started")
        rules = _agent_rules()
        for rule in rules:
            print(f"{rule.name}: {rule.direction} {rule.program} expires {rule.expires}")
            print(f"  {rule.remote_address}")
        assert len(rules) == 1
        rule = rules[0]
        assert rule.direction is Direction.OUTBOUND
        assert (rule.program or "").casefold() == str(codex).casefold()
        blocked = (rule.remote_address or "").split(",")
        assert "192.0.2.11-255.255.255.255" in blocked or any(
            b.startswith("192.0.2.11-") for b in blocked
        )
        firewall = _status()["agents"]["firewall"]
        print(json.dumps(firewall, indent=2))
        assert firewall["limited"][0]["agent"] == "codex"
        agent.kill()
        agent.wait(timeout=30)
        ended = time.monotonic()
        _wait_for(lambda: not _agent_rules(), seconds=60)
        print(f"rules removed {time.monotonic() - ended:.1f} s after the agent ended")
    finally:
        with contextlib.suppress(Exception):
            agent.kill()
        agent.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(folder, ignore_errors=True)

    # How many address ranges one rule takes, through the same PowerShell call.
    machine = WindowsOS()
    for count in (200, 500, 1000):
        ranges = ",".join(f"198.51.{n // 250}.{n % 250 + 1}" for n in range(count))
        name = f"Prohori agent-net measure {count}"
        began = time.monotonic()
        try:
            machine.add_firewall_rule(
                FirewallRule(
                    name,
                    Direction.OUTBOUND,
                    machine.now() + timedelta(minutes=5),
                    program=str(codex),
                    remote_address=ranges,
                )
            )
            listed = next(r for r in machine.firewall_rules() if r.name == name)
            kept = len((listed.remote_address or "").split(","))
            print(f"{count} addresses: kept {kept}, {time.monotonic() - began:.1f} s")
        except Exception as error:
            print(f"{count} addresses: refused ({type(error).__name__}: {str(error)[:200]})")
        finally:
            machine.remove_firewall_rule(name)


ASK_POLICY = """version: 1
messages: {per_hour: 60}
mode: enforce
playbooks:
  - id: suspend-and-ask
    when: {rule: [PRH-EXEC-006, PRH-EXEC-009]}
    do: [suspend_process]
    mode: enforce
"""
SCRIPT_LOGGING = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"


def test_the_drills_for_this_pc_are_alerted_in_time(with_sysmon: Setup) -> None:
    """Step 75a: `prohori drill pc` as a user runs it, against the installed service, twice: the
    second time shows that a drill is told again and leaves nothing behind."""
    from prohori.endpoint import pcdrill

    client = pipe.PipeClient()

    def ask(cmd: str, **args: object) -> object:
        answer = client.send(cmd, **args)
        return answer.result if answer.ok else None

    for _ in range(2):
        found = [pcdrill.run(drill, ask) for drill in pcdrill.DRILLS]
        for result in found:
            print(result.drill.id, result.alerted, result.actions, result.error)
        assert all(result.ok for result in found)


def test_the_ready_made_policy_protects_as_written(with_sysmon: Setup) -> None:
    """Step 81a: ``policy init --level protect`` and nothing else, then the same drills."""
    from prohori.endpoint import pcdrill

    client = pipe.PipeClient()

    def ask(cmd: str, **args: object) -> object:
        answer = client.send(cmd, **args)
        return answer.result if answer.ok else None

    answer = client.send("policy_level", level="protect")
    assert answer.ok, answer.message
    assert not answer.result["problems"], answer.result
    try:
        assert _status()["level"] == "protect"
        found = {drill.id: pcdrill.run(drill, ask) for drill in pcdrill.DRILLS}
        for result in found.values():
            print(result.drill.id, result.alerted, result.actions, result.error)
        assert all(result.ok for result in found.values())
        # Another rule may have frozen the same program a moment earlier; then this one need not.
        shown = [r["data"] for r in _records("alert")][-12:]
        print("alerts:", [(a["rule"], a["entities"].get("process.pid"), a["id"]) for a in shown])
        done = [r["data"] for r in _records("action")][-12:]
        print("actions:", [(a.get("rule"), a.get("phase"), a.get("target")) for a in done])
        if any(a["rule"] == "PRH-EXEC-008" for a in shown):
            print(_script_blocks())  # nothing here fetches and runs a script: whose was it?
        held = [a["entities"].get("process.pid") for a in shown if a["rule"] == "PRH-EXEC-006"][-1]
        frozen = [a for a in done if a.get("action") == "suspend_process"]
        assert any(f"(pid {held})" in str(a.get("target")) for a in frozen), _script_blocks()
        # The program with the microphone was cut off as well, whatever name its folder has.
        cut = [a for a in done if a.get("action") == "block_process_network"]
        ended = {a["id"]: a for a in done if a.get("phase") in {"done", "failed"}}
        assert cut
        assert all(ended[a["id"]]["phase"] == "done" for a in cut), ended
        answer = client.send("release_all")
        assert answer.ok, answer.message
        print(answer.result)
    finally:
        _reload(None)
        for kept in DEFAULT_LAYOUT.data_dir.glob("policy.before-*.yml"):
            kept.unlink()


def _script_blocks() -> str:
    """What PowerShell wrote down lately on this runner, to explain a failure."""
    show = "$_.TimeCreated.ToString('o') + ' pid ' + $_.ProcessId + ' ' + $_.Properties[2].Value"
    log = "Microsoft-Windows-PowerShell/Operational"
    command = f"Get-WinEvent -LogName {log} -MaxEvents 200 | Where-Object Id -eq 4104 | "
    done = _run(POWERSHELL, "-NoProfile", "-Command", command + f"ForEach-Object {{ {show} }}")
    return "\n".join(line[:300] for line in done.stdout.splitlines() if " pid " in line)[:6000]


def _starts_of(pid: int) -> str:
    """Every program Sysmon saw starting with this number, when, and who started it."""
    found = "(?s)ProcessId: (\\d+).*?Image: ([^\\r\\n]+).*?ParentImage: ([^\\r\\n]+)"
    command = (
        "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} | "
        f"ForEach-Object {{ if ($_.Message -match '{found}' -and $Matches[1] -eq '{pid}') "
        "{ $_.TimeCreated.ToString('o') + ' ' + $Matches[2] + ' by ' + $Matches[3] } }"
    )
    return _run(POWERSHELL, "-NoProfile", "-Command", command).stdout[:2000]


def _close_all_messages() -> None:
    from tests_live import screen

    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        closed = screen.close_all()
        time.sleep(3)
        state = _status()["messages"]
        if not closed and (state["waiting"] == 0 or state["last"] == "nobody"):
            return


def _the_user_was_told(action: str) -> None:
    """Step 80a: the installed service opened a window about it, if somebody is at the screen."""
    from tests_live import screen

    print(screen.sessions())
    if _status()["messages"]["last"] == "nobody":
        assert _status()["messages"]["waiting"] >= 1  # kept until the user signs in
        return
    # One window at a time: those of the tests before are closed, and the next one opens.
    seen: list[str] = []

    def told() -> bool:
        for window in screen.windows():
            text = screen.text_of(window)
            seen.append(text)
            if f"respond undo {action}" in text:
                return True
            screen.close(window)
        return False

    try:
        _wait_for(told, seconds=30)
    finally:
        print(_status()["messages"], seen)
        screen.close_all()
    assert "froze a program" in seen[-1]


@pytest.mark.parametrize("way", ["hidden command", "script"])
def test_a_suspicious_powershell_is_frozen_until_it_is_let_go(
    with_sysmon: Setup, tmp_path: Path, way: str
) -> None:
    """Step 62's definition of done: a harmless helper that runs an encoded ``Write-Output`` is
    suspended by the installed service and runs on after the undo. The second helper runs a
    harmless disguised script from a file: only its script block (4104) gives it away, so the
    process is found through the id in the event's header."""
    import psutil

    done = tmp_path / "done.txt"
    # The helper writes its file 20 seconds later, so it must be frozen before that.
    work = f"Start-Sleep 20; Write-Output prohori | Out-File '{done}'; Start-Sleep 300"
    if way == "script":
        script = tmp_path / "helper.ps1"
        script.write_text(f"Wr`ite-Out`put te`st a`xy\n{work}\n", encoding="utf-8")
        arguments = ["-ExecutionPolicy", "Bypass", "-File", str(script)]
        rule = "PRH-EXEC-009"
    else:
        arguments = ["-WindowStyle", "Hidden", "-EncodedCommand", _encoded(work)]
        rule = "PRH-EXEC-006"
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(ASK_POLICY)
    key = winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, SCRIPT_LOGGING, 0, winreg.KEY_ALL_ACCESS)
    with key:  # on the disposable runner only
        winreg.SetValueEx(key, "EnableScriptBlockLogging", 0, winreg.REG_DWORD, 1)
    _close_all_messages()  # those of the tests before; a window names at most three things
    began = time.monotonic()
    helper = subprocess.Popen([str(POWERSHELL), "-NoProfile", *arguments])

    def holds() -> list[dict[str, Any]]:
        alerts = {
            r["data"]["id"]
            for r in _records("alert")
            if r["data"]["rule"] == rule
            and r["data"]["entities"].get("process.pid") == str(helper.pid)
        }
        return [r["data"] for r in _records("action") if r["data"].get("alert") in alerts]

    def frozen() -> bool:
        return bool(psutil.Process(helper.pid).status() == psutil.STATUS_STOPPED)

    try:
        try:
            _wait_for(frozen, seconds=60)
        except pytest.fail.Exception:
            print(f"helper {helper.pid};", _script_blocks())  # did Windows write it down at all?
            print("who had this number:", _starts_of(helper.pid))
            print({k: v for k, v in _status().items() if k in {"sensors", "events"}})
            raise
        drill = "disguised-script" if way == "script" else "hidden-powershell"
        measured(drill, time.monotonic() - began)
        _wait_for(lambda: bool(holds()), seconds=30)
        print(json.dumps(holds(), default=str)[:800])
        time.sleep(25)
        assert not done.exists(), "it ran on although it was frozen"
        _the_user_was_told(holds()[0]["id"])
        answer = pipe.PipeClient().send("undo", id=holds()[0]["id"])
        assert answer.ok, answer.message
        _wait_for(lambda: not frozen(), seconds=30)
        _wait_for(done.exists, seconds=60)
    finally:
        with contextlib.suppress(Exception):
            helper.kill()
        helper.wait(timeout=30)
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, SCRIPT_LOGGING)
        _reload(old_policy)


HOLD_POLICY = """version: 1
mode: enforce
playbooks:
  - id: downloads
    when: {rule: PRH-WIN-018}
    do: [suspend_process]
    mode: enforce
"""


def _program(sha256: str) -> dict[str, Any]:
    answer = pipe.PipeClient().send("downloads")
    assert answer.ok, answer.message
    found = (p for p in answer.result["programs"] if p["sha256"] == sha256)
    return dict(next(found, {}))


def test_a_downloaded_program_is_held_until_it_is_let_go(with_sysmon: Setup) -> None:
    """Step 59c's definition of done: a copy of ping.exe with a mark of the web (its signature is in
    Windows' catalogue, not in the file) is frozen at its first run, and released for good by
    the user's undo."""
    import psutil

    from prohori.endpoint.os import provenance

    folder = Path.home() / f"prohori-download-{os.getpid()}"
    folder.mkdir()
    program = folder / "tool.exe"
    shutil.copyfile(SYSTEM32 / "PING.EXE", program)
    with program.open("ab") as handle:
        handle.write(os.urandom(16))  # its own content, so nothing knows it yet
    mark = "[ZoneTransfer]\nZoneId=3\nHostUrl=https://files.example/tool.exe\n"
    Path(f"{program}:Zone.Identifier").write_text(mark, encoding="utf-8")
    digest = provenance.sha256_of(str(program))
    origin = provenance.origin(str(program))
    print(f"origin: {origin}")
    assert origin is not None
    assert origin.signature is not provenance.Signature.VALID
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(HOLD_POLICY)
    running: list[subprocess.Popen[bytes]] = []

    def start() -> subprocess.Popen[bytes]:
        done = subprocess.Popen(
            [str(program), "-n", "300", "127.0.0.1"],
            cwd=folder,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        running.append(done)
        return done

    def frozen(process: subprocess.Popen[bytes]) -> bool:
        return psutil.Process(process.pid).status() == psutil.STATUS_STOPPED

    try:
        began = time.monotonic()
        first = start()
        _wait_for(lambda: frozen(first), seconds=60)
        measured("downloaded-program", time.monotonic() - began)
        _wait_for(lambda: _program(digest).get("state") == "held", seconds=30)
        held = _program(digest)
        assert held["host"] == "files.example"
        answer = pipe.PipeClient().send("undo", id=held["action"])
        assert answer.ok, answer.message
        _wait_for(lambda: not frozen(first), seconds=30)
        assert _program(digest)["state"] == "allowed"
        second = start()
        time.sleep(15)
        assert not frozen(second), "held again although it was let go"
    finally:
        for process in running:
            with contextlib.suppress(Exception):
                process.kill()
            process.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(folder, ignore_errors=True)


def test_a_question_about_a_program_is_answered(with_sysmon: Setup) -> None:
    """Step 78: with `mode: ask` a downloaded program runs on until the question is answered."""
    import psutil

    folder = Path.home() / f"prohori-ask-{os.getpid()}"
    folder.mkdir()
    program = folder / "tool.exe"
    shutil.copyfile(SYSTEM32 / "PING.EXE", program)
    with program.open("ab") as handle:
        handle.write(os.urandom(16))
    mark = "[ZoneTransfer]\nZoneId=3\nHostUrl=https://files.example/tool.exe\n"
    Path(f"{program}:Zone.Identifier").write_text(mark, encoding="utf-8")
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    client = pipe.PipeClient()

    def questions() -> list[dict[str, Any]]:
        answer = client.send("proposals")
        assert answer.ok, answer.message
        return [q for q in answer.result if str(q["target"]).lower() == str(program).lower()]

    _reload(HOLD_POLICY.replace("enforce", "ask"))
    helper = subprocess.Popen(
        [str(program), "-n", "300", "127.0.0.1"],
        cwd=folder,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(lambda: bool(questions()), seconds=60)
        assert psutil.Process(helper.pid).status() != psutil.STATUS_STOPPED
        answer = client.send("approve", id=questions()[0]["id"])
        assert answer.ok, answer.message
        assert answer.result[0]["ok"], answer.result
        _wait_for(lambda: psutil.Process(helper.pid).status() == psutil.STATUS_STOPPED, seconds=30)
        assert questions() == []
        assert client.send("undo", id=answer.result[0]["id"]).ok
        _wait_for(lambda: psutil.Process(helper.pid).status() != psutil.STATUS_STOPPED, seconds=30)
    finally:
        with contextlib.suppress(Exception):
            helper.kill()
        helper.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(folder, ignore_errors=True)


UNTRUSTED_POLICY = HOLD_POLICY.replace("PRH-WIN-018", "PRH-WIN-019")


def test_an_unsigned_program_is_held_set_aside_and_put_back(with_sysmon: Setup) -> None:
    """Step 63's definition of done: an unsigned helper copied to a user folder (a changed copy of
    ping.exe, without a mark of the web) is judged untrusted, suspended and quarantined, then
    restored."""
    import psutil

    folder = Path.home() / f"prohori-untrusted-{os.getpid()}"
    folder.mkdir()
    program = folder / "helper.exe"
    shutil.copyfile(SYSTEM32 / "PING.EXE", program)
    with program.open("ab") as handle:
        handle.write(os.urandom(16))
    content = program.read_bytes()
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(UNTRUSTED_POLICY)
    began = time.monotonic()
    helper = subprocess.Popen(
        [str(program), "-n", "300", "127.0.0.1"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        process = psutil.Process(helper.pid)
        _wait_for(lambda: process.status() == psutil.STATUS_STOPPED, seconds=60)
        measured("unsigned-program", time.monotonic() - began)
        started = datetime.fromtimestamp(process.create_time(), UTC).isoformat()
        answer = pipe.PipeClient().send(
            "contain", what="set-aside", processes=[{"pid": helper.pid, "started": started}]
        )
        assert answer.ok, answer.message
        moved = [
            r["data"]["id"]
            for r in _records("action")
            if r["data"].get("action") == "quarantine_file"
            and str(r["data"].get("target", "")).casefold() == str(program).casefold()
        ]
        assert moved, answer.result
        assert not program.exists()
        helper.kill()
        helper.wait(timeout=30)
        answer = pipe.PipeClient().send("undo", id=moved[-1])
        assert answer.ok, answer.message
        assert program.read_bytes() == content
    finally:
        with contextlib.suppress(Exception):
            helper.kill()
        helper.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(folder, ignore_errors=True)


RANSOM_POLICY = HOLD_POLICY.replace("PRH-WIN-018", "PRH-RANSOM-002")
#: A harmless stand-in: it writes reversed copies of dummy files it finds in its own test folder and
#: deletes the originals, slowly, in the order of their names.
REWRITER = """
import pathlib, time
for path in sorted(pathlib.Path("files").iterdir()):
    path.with_name(path.name + ".rewritten").write_bytes(path.read_bytes()[::-1])
    path.unlink()
    time.sleep(0.05)
pathlib.Path("done.txt").write_text("all", encoding="utf-8")
"""


def test_a_program_that_rewrites_a_folder_is_frozen_at_the_decoy(with_sysmon: Setup) -> None:
    """Step 64b: a helper that rewrites dummy files is suspended soon after it touched a decoy."""
    import psutil

    from prohori.endpoint import decoys

    # The name must not hold the decoys' marker, or creating the folder is an alert itself.
    folder = Path.home() / f"prohori-rewrite-live-{os.getpid()}"
    files = folder / "files"
    files.mkdir(parents=True)
    (folder / "rewrite.py").write_text(REWRITER, encoding="utf-8")
    for number in range(300):
        (files / f"file-{number:03d}.txt").write_text("dummy", encoding="utf-8")

    def alerts() -> list[dict[str, Any]]:
        return [r["data"] for r in _records("alert") if r["data"]["rule"] == "PRH-RANSOM-002"]

    before = len(alerts())
    decoys.place(files)
    decoys.remove(files)
    decoys.place(files)
    time.sleep(5)
    assert len(alerts()) == before, "placing or removing the decoys raised an alert"
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(RANSOM_POLICY)
    began = time.monotonic()
    helper = subprocess.Popen([sys.executable, "rewrite.py"], cwd=folder)
    tree = [psutil.Process(helper.pid)]
    try:

        def frozen() -> bool:
            tree[1:] = tree[0].children(recursive=True)
            return any(p.status() == psutil.STATUS_STOPPED for p in tree)

        try:
            _wait_for(frozen, seconds=60)
        except (Exception, pytest.fail.Exception):  # seen once in a dozen runs, cause unknown
            print(
                f"not frozen; files rewritten: {len(list(files.glob('file-*.rewritten')))} of 300"
            )
            for kind in ("alert", "decision", "action", "breaker"):
                print(
                    kind, json.dumps([r["data"] for r in _records(kind)][-4:], default=str)[:3000]
                )
            print(json.dumps(_status()["sensors"]["channels"])[:3000])
            raise
        measured("decoy", time.monotonic() - began)
        time.sleep(3)
        lost = len(list(files.glob("file-*.rewritten")))
        lost_files("decoy", lost, 300)
        assert not (folder / "done.txt").exists()
        assert lost < 300
        assert decoys.state(files / decoys.NAMES[0]) is decoys.State.MISSING
    finally:
        for process in reversed(tree):
            with contextlib.suppress(psutil.Error):
                process.kill()
        helper.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(folder, ignore_errors=True)


#: Two more stand-ins: one changes the dummy files in place and never deletes, one renames first.
#: Each runs through a second process, as real ones do.
IN_PLACE = """
import pathlib, sys, time
for path in sorted(p for p in pathlib.Path(sys.argv[1]).iterdir() if p.is_file()):
    with open(path, "r+b") as file:
        data = file.read()
        file.seek(0)
        file.write(data[::-1])
    time.sleep(0.05)
"""
RENAME = """
import pathlib, sys, time
for path in sorted(p for p in pathlib.Path(sys.argv[1]).iterdir() if p.is_file()):
    new = path.rename(path.with_name(path.name + ".renamed"))
    with open(new, "r+b") as file:
        file.write(b"changed")
    time.sleep(0.05)
"""
#: One file in nearly a second, so that nothing is a flood.
SLOW = IN_PLACE.replace("time.sleep(0.05)", "time.sleep(0.8)")
#: Leaves random files in the place of the dummy ones, in a folder without decoys.
REPLACE = """
import os, pathlib, sys, time
for path in sorted(p for p in pathlib.Path(sys.argv[1]).iterdir() if p.is_file()):
    path.with_name(path.name + ".new").write_bytes(os.urandom(6000))
    path.unlink()
    time.sleep(0.05)
"""
WAYS = {"in place": (IN_PLACE, "in-place"), "renames": (RENAME, "renamed"), "slow": (SLOW, "slow")}
STARTER = "import subprocess, sys; subprocess.run(sys.argv[1:])"


def _own_programs(folder: Path) -> tuple[Path, dict[str, str]]:
    """Python under another name in a folder of its own, and the environment it needs. Prohori
    freezes a program with those from the same folder that started it, and leaves other parents
    alone; from the tests' own Python the tests themselves would stand still."""
    home = Path(sys.base_prefix)
    folder.mkdir()
    for library in [*home.glob("python3*.dll"), *home.glob("vcruntime*.dll")]:
        shutil.copy2(library, folder / library.name)
    program = folder / "worker.exe"
    shutil.copy2(home / "python.exe", program)
    return program, {**os.environ, "PYTHONHOME": str(home)}


def test_a_program_that_leaves_random_files_is_frozen_without_any_decoy(
    with_sysmon: Setup, tmp_path: Path
) -> None:
    """Step 83b: a dozen documents gone, and what lies in their place is random."""
    import psutil

    folder = Path.home() / f"prohori-replace-live-{os.getpid()}"
    folder.mkdir()
    mine = [folder / f"letter-{number:03d}.docx" for number in range(300)]
    for path in mine:
        path.write_text("dummy" * 900, encoding="utf-8")
    script, starter = tmp_path / "work.py", tmp_path / "start.py"
    script.write_text(REPLACE, encoding="utf-8")
    starter.write_text(STARTER, encoding="utf-8")
    program, needs = _own_programs(tmp_path / "work")
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    policy = RANSOM_POLICY.replace("PRH-RANSOM-002", "PRH-RANSOM-005")
    _reload(policy.replace("[suspend_process]", "[suspend_process_tree]"))
    tree: list[psutil.Process] = []
    helper: subprocess.Popen[bytes] | None = None
    try:
        time.sleep(3)
        began = time.monotonic()
        helper = subprocess.Popen([program, starter, program, script, str(folder)], env=needs)
        tree = [psutil.Process(helper.pid)]

        def still() -> bool:
            tree[1:] = tree[0].children(recursive=True)
            return len(tree) > 1 and all(p.status() == psutil.STATUS_STOPPED for p in tree)

        try:
            _wait_for(still, seconds=60)
        except BaseException:
            print("tree:", [(p.pid, p.name(), p.status()) for p in tree if p.is_running()])
            for kind in ("alert", "action"):
                rows = [r["data"] for r in _records(kind)][-3:]
                print(kind, json.dumps(rows, default=str)[:2500])
            raise
        measured("replaced", time.monotonic() - began)
        time.sleep(2)
        lost = sum(not p.exists() for p in mine)
        lost_files("replaced", lost, 300)
        assert lost < 300
    finally:
        for process in reversed(tree):
            with contextlib.suppress(psutil.Error):
                process.kill()
        if helper is not None:
            helper.wait(timeout=30)
        _reload(old_policy)
        shutil.rmtree(folder, ignore_errors=True)


ORDINARY = """
import compileall, os, pathlib, shutil, subprocess, sys, time, zipfile, zlib
root = pathlib.Path(sys.argv[1])
end = time.monotonic() + float(sys.argv[2])
turn = 0
while time.monotonic() < end:
    turn += 1
    work = root / f"turn-{turn}"
    work.mkdir()
    # A photo program: every picture is written anew and the old one deleted.
    for n in range(40):
        (work / f"photo-{n}.jpg").write_bytes(b"\\xff\\xd8\\xff\\xe0" + os.urandom(20000))
    for n in range(40):
        (work / f"photo-{n}-small.jpg").write_bytes(b"\\xff\\xd8\\xff\\xe0" + os.urandom(5000))
        (work / f"photo-{n}.jpg").unlink()
    # An archive program that takes the originals away.
    for n in range(60):
        (work / f"note-{n}.txt").write_text("an ordinary note " * 200)
    with zipfile.ZipFile(work / "notes.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(work.glob("note-*.txt")):
            archive.write(path, path.name)
            path.unlink()
    # A build: sources are copied, compiled and thrown away.
    shutil.copytree(pathlib.Path(zipfile.__file__).parent, work / "src")
    compileall.compile_dir(work / "src", quiet=2)
    shutil.rmtree(work / "src")
    shutil.rmtree(work, ignore_errors=True)
print(turn)
"""


def test_ordinary_work_is_left_alone(with_sysmon: Setup, tmp_path: Path) -> None:
    """Step 83b: photos written anew, archives, builds and clean-ups, for two minutes."""
    folder = Path.home() / f"prohori-ordinary-live-{os.getpid()}"
    folder.mkdir()
    script = tmp_path / "ordinary.py"
    script.write_text(ORDINARY, encoding="utf-8")

    def told() -> list[dict[str, Any]]:
        return [r["data"] for r in _records("alert") if "-RANSOM-" in r["data"]["rule"]]

    before = len(told())
    try:
        done = subprocess.run(
            [sys.executable, str(script), str(folder), "120"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        print("turns of ordinary work:", done.stdout, done.stderr[-500:])
        assert int(done.stdout) > 3
        time.sleep(5)
        # Whoever deletes a hundred pictures in a minute is told, as before (PRH-RANSOM-003).
        new = [a for a in told()[before:] if a["rule"] != "PRH-RANSOM-003"]
        assert new == []
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@pytest.mark.parametrize("way", list(WAYS))
def test_changes_in_place_are_noticed_and_the_whole_tree_is_frozen(
    with_sysmon: Setup, tmp_path: Path, way: str
) -> None:
    """Step 83a: decoys in the user's own folder, marked for Windows' file auditing by the service.
    Sysmon sees nothing of a change in place."""
    import psutil

    from prohori.endpoint import decoys

    (documents,) = [f for f in decoys.user_folders() if f.name == "Documents"]
    documents.mkdir(exist_ok=True)
    mine = [documents / f"live-{number:03d}.txt" for number in range(200)]
    for path in mine:
        path.write_text("dummy" * 20, encoding="utf-8")
    decoys.place(documents)
    lures = decoys.place_lures(decoys.lures(Path.home(), documents))
    script, starter = tmp_path / "work.py", tmp_path / "start.py"
    script.write_text(WAYS[way][0], encoding="utf-8")
    starter.write_text(STARTER, encoding="utf-8")
    program, needs = _own_programs(tmp_path / "work")
    _fix(decoys.FIX_ID)
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    # The test before deleted its decoys; heard of late, that would freeze the tests themselves.
    time.sleep(8)
    _reload(RANSOM_POLICY.replace("[suspend_process]", "[suspend_process_tree]"))
    tree: list[psutil.Process] = []
    helper: subprocess.Popen[bytes] | None = None
    try:
        _wait_for(lambda: (_status()["decoys"] or {}).get("decoy", 0) >= 3, seconds=60)
        began = time.monotonic()
        helper = subprocess.Popen([program, starter, program, script, str(documents)], env=needs)
        tree = [psutil.Process(helper.pid)]

        def still() -> bool:
            tree[1:] = tree[0].children(recursive=True)
            return len(tree) > 1 and all(p.status() == psutil.STATUS_STOPPED for p in tree)

        try:
            _wait_for(still, seconds=60)
        except BaseException:
            print("tree:", [(p.pid, p.name(), p.status()) for p in tree if p.is_running()])
            for kind in ("alert", "action"):
                rows = [r["data"] for r in _records(kind)][-3:]
                print(kind, json.dumps(rows, default=str)[:2500])
            raise
        took = time.monotonic() - began
        measured(WAYS[way][1], took)
        time.sleep(2)

        def is_changed(path: Path) -> bool:
            try:
                return not path.exists() or path.read_text()[:5] != "dummy"
            except PermissionError:  # the frozen program still holds the one it was deleting
                return True

        changed = [p for p in mine if is_changed(p)]
        print(f"{way}: {took:.1f} s, {len(tree)} processes, {len(changed)} of 200 files changed")
        lost_files(WAYS[way][1], len(changed), 200)
        assert len(changed) < 200
    finally:
        for process in reversed(tree):
            with contextlib.suppress(psutil.Error):
                process.kill()
        if helper is not None:
            helper.wait(timeout=30)
        _reload(old_policy)
        _fix(decoys.FIX_ID, undo=True)
        decoys.remove(documents)
        for path in [*lures, *documents.glob("*.renamed"), *documents.glob("*prohori*"), *mine]:
            path.unlink(missing_ok=True)


def test_whoever_opens_the_false_passwords_is_told(with_sysmon: Setup) -> None:
    from prohori.endpoint import decoys

    (documents,) = [f for f in decoys.user_folders() if f.name == "Documents"]
    documents.mkdir(exist_ok=True)
    (lure, *_rest) = decoys.place_lures(decoys.lures(Path.home(), documents))
    _fix(decoys.FIX_ID)
    try:
        _wait_for(lambda: (_status()["decoys"] or {}).get("lure", 0) >= 1, seconds=60)
        reader = f"print(len(open(r'{lure}', 'rb').read()))"
        began = time.monotonic()
        done = subprocess.run([sys.executable, "-c", reader], capture_output=True, text=True)
        assert int(done.stdout) > 0

        def told() -> bool:
            return "PRH-SPY-005" in [r["data"]["rule"] for r in _records("alert")]

        _wait_for(told, seconds=30)
        measured("false-passwords", time.monotonic() - began)
    finally:
        _fix(decoys.FIX_ID, undo=True)
        decoys.remove_lures(decoys.lures(Path.home(), documents))


def _fix(name: str, *, undo: bool = False) -> None:
    """Have the service make a fix (or take it back) and wait for it."""
    client = pipe.PipeClient()
    answer = client.send("checkup_fix", id=name, undo=undo)
    assert answer.ok, answer.message

    def last() -> dict[str, Any]:
        return dict(client.send("checkup_fixes").result["jobs"][-1])

    _wait_for(lambda: last().get("result") is not None, seconds=60)
    print(json.dumps(last(), default=str)[:600])
    assert last()["result"]["outcome"] in {"done", "already", "undone"}, last()


def test_the_vault_keeps_what_a_user_program_cannot_reach(with_sysmon: Setup) -> None:
    """Step 64c: the installed service's vault folder is closed to users, and dummy files that were
    rewritten come back from it byte for byte. The copying is done here with the service's own
    code, since the service itself starts 10 minutes after its start."""
    from datetime import UTC

    from prohori.endpoint.vault import Settings, Vault

    folder = Path.home() / f"prohori-vault-live-{os.getpid()}"
    folder.mkdir()
    out = folder.with_name(folder.name + "-out")
    contents = {f"file-{n}.bin": os.urandom(2000) for n in range(60)}
    for name, data in contents.items():
        (folder / name).write_bytes(data)
    rights = _run("icacls", str(DEFAULT_LAYOUT.vault_dir)).stdout
    print(rights)
    assert "SYSTEM" in rights
    assert "BUILTIN\\Users" not in rights
    assert "Everyone" not in rights
    vault = Vault(DEFAULT_LAYOUT.vault_dir, lambda: datetime.now(UTC))
    settings = Settings(folders=(str(folder),))
    try:
        good = vault.back_up(settings)
        assert len(good.files) == 60, good.summary()
        for name in contents:
            (folder / name).write_bytes(os.urandom(2001))
        assert vault.back_up(settings).mass_change
        assert vault.restore(good.id, out) == (60, [])
        back = {p.name: p.read_bytes() for p in out.rglob("*.bin")}
        assert back == contents
        answer = pipe.PipeClient().send("vault")
        assert answer.ok, answer.message
        print(answer.result)
        assert answer.result["folders"] == 0  # the policy names none: the service copied nothing
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        shutil.rmtree(out, ignore_errors=True)


SWEEP_POLICY = HOLD_POLICY.replace("PRH-WIN-018", "PRH-SPREAD-002")
#: Connects to the ports given on the command line, all of this very machine, then waits.
SWEEPER = """
import socket, sys, time
for port in map(int, sys.argv[2:]):
    try:
        socket.create_connection((sys.argv[1], port), timeout=1).close()
    except OSError:
        pass
time.sleep(300)
"""


def test_a_port_sweep_is_frozen_and_released(with_sysmon: Setup, tmp_path: Path) -> None:
    """Step 66: a helper that sweeps local ports is suspended and let go again. It also measures
    whether Sysmon tells of connections that nobody answers."""
    import psutil

    script = tmp_path / "sweep.py"
    script.write_text(SWEEPER, encoding="utf-8")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))  # sends nothing; tells the machine's own address
        own = str(probe.getsockname()[0])
    servers = [socket.create_server((own, 0)) for _ in range(40)]
    open_ports = [str(s.getsockname()[1]) for s in servers]
    spare = [socket.create_server((own, 0)) for _ in range(20)]
    closed_ports = [str(s.getsockname()[1]) for s in spare]
    for server in spare:
        server.close()

    def told(pid: int) -> int:
        query = "/q:*[System[(EventID=3) and TimeCreated[timediff(@SystemTime) <= 120000]]]"
        text = _run(SYSTEM32 / "wevtutil.exe", "qe", SYSMON_CHANNEL, query, "/f:xml").stdout
        return text.count(f"<Data Name='ProcessId'>{pid}</Data>")

    python = getattr(sys, "_base_executable", sys.executable)
    closed = subprocess.Popen([python, str(script), own, *closed_ports])
    time.sleep(25)
    print(f"connections nobody answers: Sysmon told {told(closed.pid)} of {len(closed_ports)}")
    closed.kill()
    closed.wait(timeout=30)
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(SWEEP_POLICY)
    began = time.monotonic()
    helper = subprocess.Popen([python, str(script), own, *open_ports])
    try:
        process = psutil.Process(helper.pid)
        _wait_for(lambda: process.status() == psutil.STATUS_STOPPED, seconds=60)
        measured("port-sweep", time.monotonic() - began)
        held = [
            r["data"]["id"]
            for r in _records("action")
            if r["data"].get("rule") == "PRH-SPREAD-002" and r["data"].get("phase") == "intent"
        ]
        answer = pipe.PipeClient().send("undo", id=held[-1])
        assert answer.ok, answer.message
        _wait_for(lambda: process.status() != psutil.STATUS_STOPPED, seconds=30)
    finally:
        with contextlib.suppress(Exception):
            helper.kill()
        helper.wait(timeout=30)
        _reload(old_policy)
        for server in servers:
            server.close()


#: A runner has 4 processors, so one busy one is 25 percent.
QUOTA_POLICY = """version: 1
mode: enforce
quotas:
  - {id: slow-down, process: 'prohori-burner.exe', cpu_percent: 15, for: 15s, do: [lower_priority]}
  - {id: stop, process: 'prohori-burner.exe', cpu_percent: 15, for: 40s, do: [suspend_process]}
"""


def test_a_burning_program_is_slowed_down_then_frozen(with_sysmon: Setup, tmp_path: Path) -> None:
    """Step 68's definition of done: a helper that keeps one processor busy is lowered, then
    suspended, by the installed service and the policy's quotas."""
    import psutil

    python = Path(getattr(sys, "_base_executable", sys.executable))
    burner = python.with_name("prohori-burner.exe")  # beside its libraries, under its own name
    shutil.copyfile(python, burner)
    old_policy = (
        DEFAULT_LAYOUT.policy_file.read_text(encoding="utf-8")
        if DEFAULT_LAYOUT.policy_file.exists()
        else None
    )
    _reload(QUOTA_POLICY)
    began = time.monotonic()
    helper = subprocess.Popen([str(burner), "-c", "while True: pass"], cwd=tmp_path)
    try:
        process = psutil.Process(helper.pid)
        seen: dict[str, float] = {}

        def slowed() -> bool:
            seen.setdefault(json.dumps(_status()["quotas"]), time.monotonic() - began)
            return process.nice() == psutil.IDLE_PRIORITY_CLASS

        try:
            _wait_for(slowed, seconds=150)
        finally:
            if time.monotonic() - began > 45:  # once it took 141 s: what did the service see?
                print("\n".join(f"{at:.0f} s: {told}" for told, at in seen.items()))
        measured("cpu-slowed", time.monotonic() - began)
        assert process.status() != psutil.STATUS_STOPPED
        _wait_for(lambda: process.status() == psutil.STATUS_STOPPED, seconds=150)
        measured("cpu-frozen", time.monotonic() - began)
        used = process.cpu_times().user
        time.sleep(3)
        assert process.cpu_times().user - used < 0.1
        print(json.dumps(_status()["quotas"]))
    finally:
        with contextlib.suppress(Exception):
            helper.kill()
        helper.wait(timeout=30)
        _reload(old_policy)
        burner.unlink(missing_ok=True)


# ---------------------------------------------------------------------- step 85a


def _new_alerts(rule: str, field: str, value: str) -> list[dict[str, Any]]:
    return [
        r["data"]
        for r in _records("alert")
        if r["data"]["rule"] == rule
        and str(r["data"]["entities"].get(field, "")).casefold() == value.casefold()
    ]


def test_a_library_put_under_a_program_is_alerted(with_sysmon: Setup) -> None:
    """A library of Windows, copied into a user's folder and changed in its first lines (which
    say only "This program cannot be run in DOS mode"), so that its signature is gone."""
    folder = Path.home() / f"prohori-side-{os.getpid()}"
    folder.mkdir()
    library = folder / "version.dll"
    data = bytearray((SYSTEM32 / "version.dll").read_bytes())
    data[data.index(b"This program") + 5] ^= 0x20
    library.write_bytes(data)
    load = f"import ctypes, time; ctypes.WinDLL({str(library)!r}); time.sleep(8)"
    began = time.monotonic()
    helper = subprocess.Popen([sys.executable, "-c", load])
    try:
        _wait_for(lambda: _by_a(helper, "PRH-INJ-002"), seconds=30)
        measured("side-loaded", time.monotonic() - began)
    finally:
        helper.kill()
        helper.wait(timeout=30)
        shutil.rmtree(folder, ignore_errors=True)


def _by_a(helper: subprocess.Popen[bytes], rule: str) -> bool:
    """An alert about the helper, or about the program its launcher started."""
    import psutil

    with contextlib.suppress(psutil.Error):
        family = [helper.pid, *(p.pid for p in psutil.Process(helper.pid).children())]
        return any(_new_alerts(rule, "process.pid", str(pid)) for pid in family)
    return False


def test_whoever_may_read_a_browser_is_alerted_and_lists_are_not(with_sysmon: Setup) -> None:
    """A copy of ``ping`` named like a browser stands for it. It is only opened with the right to
    read; nothing is read."""
    import psutil

    folder = Path.home() / f"prohori-browser-{os.getpid()}"
    folder.mkdir()
    browser = folder / "chrome.exe"
    shutil.copy2(SYSTEM32 / "PING.EXE", browser)
    stand_in = subprocess.Popen([browser, "-n", "90", "127.0.0.1"], stdout=subprocess.DEVNULL)
    helper = None
    try:
        for process in psutil.process_iter():  # what every list of processes does
            with contextlib.suppress(psutil.Error):
                process.cmdline(), process.memory_info(), process.cwd()
        time.sleep(5)
        assert not _new_alerts("PRH-SPY-006", "process.pid", str(os.getpid()))
        ask = "import ctypes, sys, time; ctypes.WinDLL('kernel32').OpenProcess(0x1fffff, 0, "
        began = time.monotonic()
        helper = subprocess.Popen([sys.executable, "-c", f"{ask}{stand_in.pid}); time.sleep(8)"])
        _wait_for(lambda: _by_a(helper, "PRH-SPY-006"), seconds=30)
        measured("browser-memory", time.monotonic() - began)
    finally:
        for started in (helper, stand_in):
            if started is not None:
                started.kill()
                started.wait(timeout=30)
        shutil.rmtree(folder, ignore_errors=True)


#: Writes random data over each dummy file and gives it another ending. Nothing is deleted.
STRANGE = """
import os, pathlib, sys, time
for path in sorted(p for p in pathlib.Path(sys.argv[1]).iterdir() if p.is_file()):
    with open(path, "r+b") as file:
        file.write(os.urandom(6000))
    path.rename(path.with_name(path.name + ".k7q"))
    time.sleep(0.05)
time.sleep(5)
"""


def test_documents_with_strange_endings_are_alerted(with_sysmon: Setup, tmp_path: Path) -> None:
    """Step 85b: the drive's journal tells the service of the renames, which Sysmon does not."""
    folder = Path.home() / f"prohori-strange-{os.getpid()}"
    folder.mkdir()
    for number in range(150):
        (folder / f"letter-{number:03d}.docx").write_text("dummy" * 1200, encoding="utf-8")
    script = tmp_path / "strange.py"
    script.write_text(STRANGE, encoding="utf-8")

    def told() -> list[dict[str, Any]]:
        return [r["data"] for r in _records("alert") if r["data"]["rule"] == "PRH-RANSOM-007"]

    before = len(told())
    began = time.monotonic()
    helper = subprocess.Popen([sys.executable, script, folder])
    try:
        _wait_for(lambda: len(told()) > before, seconds=30)
        measured("strange-endings", time.monotonic() - began)
        print(told()[-1])
        assert folder.name in str(told()[-1]["entities"])
    finally:
        helper.kill()
        helper.wait(timeout=30)
        shutil.rmtree(folder, ignore_errors=True)


def test_a_program_on_a_disk_image_is_alerted(with_sysmon: Setup, tmp_path: Path) -> None:
    """Step 85b. This machine has no stick; a mounted image goes the same way. The program is a
    copy of ``whoami`` whose signature is gone, since its first lines were changed."""
    image, steps = tmp_path / "letter.vhd", tmp_path / "steps.txt"
    data = bytearray((SYSTEM32 / "whoami.exe").read_bytes())
    data[data.index(b"This program") + 5] ^= 0x20

    def disk(*lines: str) -> str:
        steps.write_text("\n".join([f'select vdisk file="{image}"', *lines]), encoding="utf-8")
        return _run(SYSTEM32 / "diskpart.exe", "/s", steps).stdout

    make = f'create vdisk file="{image}" maximum=64 type=expandable\n'
    steps.write_text(
        make + "attach vdisk\ncreate partition primary\nformat fs=fat32 quick\nassign letter=V",
        encoding="utf-8",
    )
    # A program first, so that the service knows the drives that were there before.
    _run(SYSTEM32 / "cmd.exe", "/d", "/c", "exit 0")
    time.sleep(2)
    print(_run(SYSTEM32 / "diskpart.exe", "/s", steps).stdout[-600:])
    try:
        program = Path("V:\\") / "letter.exe"
        program.write_bytes(data)
        began = time.monotonic()
        _run(program, check=False)
        name = str(program)
        _wait_for(lambda: _new_alerts("PRH-SPREAD-006", "process.executable", name), seconds=30)
        measured("from-image", time.monotonic() - began)
    finally:
        print(disk("detach vdisk")[-300:])


def _unsigned_program(folder: Path) -> tuple[Path, dict[str, str]]:
    """Python under another name without a valid signature: its first lines were changed."""
    program, needs = _own_programs(folder)
    data = bytearray(program.read_bytes())
    data[data.index(b"This program") + 5] ^= 0x20
    program.write_bytes(data)
    return program, needs


#: Goes to one address again and again, or looks names up; nothing is sent.
VISITOR = """
import socket, sys, time
what, *rest = sys.argv[1:]
if what == "names":
    for name in rest:
        try:
            socket.getaddrinfo(name, 80)
        except OSError:
            pass
        time.sleep(0.5)
else:
    for _ in range(int(what)):
        socket.create_connection((rest[0], int(rest[1])), timeout=5).close()
        time.sleep(6)
time.sleep(20)
"""


def test_a_program_that_takes_orders_is_told(with_sysmon: Setup, tmp_path: Path) -> None:
    """Steps 67 and 86a: a listed address, made-up names and a rhythm, by an unsigned program. The
    address is GitHub's own, put on a list made here for the test."""
    from prohori.intel.formats import ListType, ParsedList
    from prohori.intel.store import IntelStore

    folder = Path.home() / f"prohori-orders-{os.getpid()}"
    program, needs = _unsigned_program(folder)
    script = tmp_path / "visitor.py"
    script.write_text(VISITOR, encoding="utf-8")
    address = socket.gethostbyname("github.com")
    store = IntelStore(Path(os.environ["LOCALAPPDATA"]) / "prohori" / "intel")
    store.save(
        "live-test",
        ParsedList(entries=(address,)),
        list_type=ListType.IP,
        origin="import",
        title="made for the live test",
        category="a made-up controller",
        sources=("live test",),
        retrieved_at=datetime.now(UTC),
    )
    name = str(program)

    def told(rule: str) -> bool:
        return bool(_new_alerts(rule, "process.executable", name))

    running: list[subprocess.Popen[bytes]] = []
    try:
        _wait_for(lambda: (_status()["blocklists"] or {}).get("lists"), seconds=90)
        print(_status()["blocklists"])
        began = time.monotonic()
        running.append(subprocess.Popen([program, script, "1", address, "443"], env=needs))
        _wait_for(lambda: told("PRH-C2-005"), seconds=30)
        measured("blocklisted", time.monotonic() - began)
        made_up = [
            f"{part}qwrtzpvbxk.example" for part in ("kjh", "xcv", "bnm", "plk", "gfd", "wrt")
        ]
        began = time.monotonic()
        running.append(subprocess.Popen([program, script, "names", *made_up], env=needs))
        _wait_for(lambda: told("PRH-C2-007"), seconds=60)
        measured("made-up-names", time.monotonic() - began)
        with socket.create_server((_own_address(), 0)) as server:
            port = str(server.getsockname()[1])
            began = time.monotonic()
            visits: list[str | Path] = [program, script, "14", _own_address(), port]
            running.append(subprocess.Popen(visits, env=needs))
            _wait_for(lambda: told("PRH-C2-001"), seconds=150)
            measured("rhythm", time.monotonic() - began)
    finally:
        store.remove("live-test")
        for helper in running:
            helper.kill()
            helper.wait(timeout=30)
        shutil.rmtree(folder, ignore_errors=True)


def test_a_program_that_waits_for_calls_is_told(with_sysmon: Setup) -> None:
    """Step 86b, through the installed service, and what ``prohori connections`` says of it."""
    folder = Path.home() / f"prohori-waits-{os.getpid()}"
    program, needs = _unsigned_program(folder)
    time.sleep(25)  # the baseline
    wait = "import socket, time; s = socket.create_server(('0.0.0.0', 47811)); time.sleep(90)"
    began = time.monotonic()
    helper = subprocess.Popen([program, "-c", wait], env=needs)
    try:
        _wait_for(
            lambda: _new_alerts("PRH-NET-004", "process.executable", str(program)), seconds=60
        )
        measured("waits", time.monotonic() - began)
        prohori = Path(sys.executable).with_name("prohori.exe")
        rows = json.loads(_run(prohori, "connections", "-f", "json").stdout)
        (mine,) = [r for r in rows if r["program"].casefold() == str(program).casefold()]
        assert (mine["open_ports"], mine["signature"]) == ([47811], "broken signature")
    finally:
        helper.kill()
        helper.wait(timeout=30)
        shutil.rmtree(folder, ignore_errors=True)


def _apply(setup: Setup, text: str, folder: Path) -> None:
    file = folder / "settings.xml"
    file.write_text(text, encoding="utf-8")
    assert setup.binary is not None
    done = _run(setup.binary, "-c", file, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    time.sleep(5)


def _events_since(began: datetime, holding: str = "") -> dict[str, int]:
    """How many events Sysmon wrote since then, by number."""
    ago = int((datetime.now(UTC) - began).total_seconds() * 1000)
    query = f"/q:*[System[TimeCreated[timediff(@SystemTime) <= {ago}]]]"
    text = _run(SYSTEM32 / "wevtutil.exe", "qe", SYSMON_CHANNEL, query, "/f:xml").stdout
    events = [e for e in text.split("</Event>") if holding in e]
    found = Counter(m[1] for e in events if (m := re.search(r"<EventID>(\d+)</EventID>", e)))
    return dict(sorted(found.items(), key=lambda pair: int(pair[0])))


def _processor_seconds() -> dict[str, float]:
    import psutil

    used = {"sysmon": 0.0, "prohori": 0.0}
    for process in psutil.process_iter(["name"]):
        name = (process.info["name"] or "").lower()
        key = "sysmon" if name.startswith("sysmon") else "prohori"
        if key == "sysmon" or name == "prohori-service.exe":
            with contextlib.suppress(psutil.Error):
                times = process.cpu_times()
                used[key] += times.user + times.system
    return used


def _ordinary_minute(folder: Path) -> None:
    """The same work each time: programs, files, a browser, lists of processes."""
    import psutil

    page = folder / "page.html"
    page.write_text("<h1>nothing</h1>", encoding="utf-8")
    edge = Path(os.environ["PROGRAMFILES(X86)"]) / "Microsoft" / "Edge" / "Application"
    for turn in range(3):
        for _ in range(20):
            _run(SYSTEM32 / "cmd.exe", "/d", "/c", "exit 0")
        for number in range(100):
            file = folder / f"document {number}.txt"
            file.write_text("text " * 200, encoding="utf-8")
            file.unlink()
        _run(sys.executable, "-c", "import json, sqlite3, ssl, ctypes, asyncio")
        if (edge / "msedge.exe").exists():
            profile = f"--user-data-dir={folder / f'profile{turn}'}"
            _run(
                edge / "msedge.exe",
                *("--headless", "--disable-gpu", profile, "--dump-dom", page.as_uri()),
                check=False,
            )
        for process in psutil.process_iter():
            with contextlib.suppress(psutil.Error):
                process.cmdline(), process.memory_info()


def test_what_the_settings_cost_and_what_sysmon_shows_of_renames(
    with_sysmon: Setup, tmp_path: Path
) -> None:
    """The same work under the settings before step 85, under today's and with every library
    logged, which Prohori does not do. Last in this module: it changes the settings."""
    config = config_in(_executable().parent)
    assert config is not None
    now = config.read_text(encoding="utf-8")
    before, cut = re.subn(
        r'<Rule name="a browser\'s memory".*?</Rule>', "", now, count=1, flags=re.DOTALL
    )
    unsigned = r"<ImageLoad onmatch=\"include\">.*?</ImageLoad>"
    libraries, wide = re.subn(unsigned, '<ImageLoad onmatch="exclude" />', now, flags=re.DOTALL)
    assert (cut, wide) == (1, 1)
    result: dict[str, Any] = {"runner": "windows-latest", "sysmon": with_sysmon.path}
    dropped = _channel(SYSMON_CHANNEL)["dropped"]
    try:
        for name, text in (("before", before), ("now", now), ("every_library", libraries)):
            _apply(with_sysmon, text, tmp_path)
            work = Path.home() / f"prohori-work-{name}-{os.getpid()}"
            work.mkdir()
            used, moment, began = _processor_seconds(), datetime.now(UTC), time.monotonic()
            _ordinary_minute(work)
            took = time.monotonic() - began
            time.sleep(5)  # until the last events are written and read
            after = _processor_seconds()
            result[name] = {
                "seconds": round(took, 1),
                "events": _events_since(moment),
                "processor_seconds": {k: round(after[k] - used[k], 2) for k in used},
            }
            shutil.rmtree(work, ignore_errors=True)
        assert _channel(SYSMON_CHANNEL)["dropped"] == dropped
        every_file = re.sub(
            r"<FileCreate onmatch=\"include\">.*?</FileCreate>",
            '<FileCreate onmatch="exclude" />',
            now,
            flags=re.DOTALL,
        ).replace('<FileCreateTime onmatch="include" />', '<FileCreateTime onmatch="exclude" />')
        _apply(with_sysmon, every_file, tmp_path)
        folder = Path.home() / f"prohori-renamed-{os.getpid()}"
        folder.mkdir()
        for number in range(30):
            (folder / f"{number}.txt").write_text("text", encoding="utf-8")
        time.sleep(5)
        moment = datetime.now(UTC)
        for number in range(30):
            (folder / f"{number}.txt").rename(folder / f"{number}.txt.locked")
        time.sleep(5)
        result["renames"] = {"made": 30, "events": _events_since(moment, folder.name)}
        shutil.rmtree(folder, ignore_errors=True)
    finally:
        _apply(with_sysmon, now, tmp_path)
        print("LOAD", json.dumps(result))
    target = os.environ.get("PROHORI_MEASURED")
    if target:
        text = json.dumps(result, indent=2) + "\n"
        Path(target).with_name("sysmon-load.json").write_text(text, encoding="utf-8")
