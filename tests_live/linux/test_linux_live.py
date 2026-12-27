# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The response engine on a real Linux (a disposable GitHub machine only; see ``conftest.py``).
Every test acts only on helper processes, files and a network namespace it made itself."""

import json
import shutil
import socket
import stat
import statistics
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from prohori.endpoint.audit import AuditLog, FileKeyStore
from prohori.endpoint.os import Direction, FirewallRule, NotPermittedError
from prohori.endpoint.os import linux as backend
from prohori.endpoint.os.linux import LinuxOS
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Policy, decide, parse_policy
from prohori.endpoint.response import NOT_LOOPBACK, ResponseEngine, Status, UndoReason
from prohori.schema import Alert, Severity
from tests_live.linux.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Linux tests run only on GitHub machines", allow_module_level=True)

NAMESPACE, NEAR, FAR = "prohori-test", "198.51.100.1", "198.51.100.2"
P95_LIMIT = 0.5
HEARTBEAT = """
import pathlib, sys, time
beat, n = pathlib.Path(sys.argv[1]), 0
while True:
    n += 1
    beat.write_text(str(n))
    time.sleep(0.02)
"""


def _policy(*do: str) -> Policy:
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": "enforce",
            "playbooks": [{"id": "live", "when": {"rule": "*"}, "do": list(do), "mode": "enforce"}],
        }
    )
    assert policy is not None, errors
    return policy


def _run(*args: str) -> None:
    subprocess.run(args, check=True, capture_output=True, timeout=30)


@pytest.fixture
def machine() -> Iterator[LinuxOS]:
    real = LinuxOS()
    assert real.firewall_rules() == []
    yield real
    left = [r.name for r in real.firewall_rules()]
    for name in left:
        real.remove_firewall_rule(name)
    assert left == [], f"firewall rules were left behind: {left}"
    tables = subprocess.run([backend.NFT, "list", "tables"], capture_output=True, text=True)
    assert "prohori" not in tables.stdout


@pytest.fixture
def helper(tmp_path: Path) -> Iterator[tuple[subprocess.Popen[bytes], Path]]:
    script, beat = tmp_path / "heartbeat.py", tmp_path / "beat.txt"
    script.write_text(HEARTBEAT, encoding="utf-8")
    process = subprocess.Popen([sys.executable, str(script), str(beat)])
    deadline = time.monotonic() + 10
    while not _count(beat):
        assert time.monotonic() < deadline, "the helper did not start"
        time.sleep(0.05)
    yield process, beat
    process.kill()
    process.wait(timeout=10)


def _count(beat: Path) -> int:
    try:
        return int(beat.read_text() or 0)
    except (OSError, ValueError):
        return 0


def _running(beat: Path, within: float = 1.0) -> bool:
    first, deadline = _count(beat), time.monotonic() + within
    while time.monotonic() < deadline:
        time.sleep(0.05)
        if _count(beat) > first:
            return True
    return False


def _alert(machine: LinuxOS, **entities: str) -> Alert:
    return Alert(
        detector_id="PRH-LIVE-001",
        title="live test",
        severity=Severity.HIGH,
        event_ids=("evt-live",),
        entities=entities,
        first_seen=machine.now(),
        last_seen=machine.now(),
    )


def _engine(machine: LinuxOS, log: AuditLog, policy: Policy, top: Path) -> ResponseEngine:
    return ResponseEngine(
        machine, log, policy, quarantine_dir=str(top / "q"), snapshot_dir=str(top / "s")
    )


def _log(machine: LinuxOS, top: Path) -> AuditLog:
    return AuditLog(top / "audit", clock=machine.now, keys=FileKeyStore(top / "key"))


def test_a_program_is_frozen_and_goes_on(
    machine: LinuxOS, helper: tuple[subprocess.Popen[bytes], Path], tmp_path: Path
) -> None:
    process, beat = helper
    entry = machine.process(process.pid)
    assert entry is not None
    assert entry.executable is not None
    alert = _alert(
        machine, **{"process.pid": str(entry.pid), "process.executable": entry.executable}
    )
    policy = _policy("suspend_process")
    took = []
    with _log(machine, tmp_path) as log:
        engine = _engine(machine, log, policy, tmp_path)
        engine.breaker.limit = 100
        for _ in range(20):
            start = time.perf_counter()
            result = engine.handle(Response(alert, decide(alert, policy))).results[0]
            took.append(time.perf_counter() - start)
            assert result.status is Status.DONE, result
            assert not _running(beat, within=0.2)
            frozen = machine.process(process.pid)
            assert frozen is not None
            assert frozen.suspended
            # As if its time were up: what the user lets go is asked about the next time.
            assert engine.undo(result.id, UndoReason.EXPIRED).ok
            assert _running(beat)
    # "inclusive": never beyond the slowest one measured, whatever the disk did once.
    p95 = statistics.quantiles(took, n=20, method="inclusive")[-1]
    print(
        f"alert to frozen: median {statistics.median(took):.4f} s, p95 {p95:.4f} s, n {len(took)}"
    )
    assert p95 < P95_LIMIT
    assert statistics.median(took) < P95_LIMIT / 2


def test_linux_itself_is_refused(machine: LinuxOS) -> None:
    kernel = [p for p in machine.processes() if p.parent_pid == 2]
    first = machine.process(1)
    assert kernel
    assert first is not None
    for entry in (first, kernel[0]):
        with pytest.raises(NotPermittedError):
            machine.suspend_process(entry.ref)


@pytest.fixture
def far_server(tmp_path: Path) -> Iterator[int]:
    """A web server behind a cable of our own: another network namespace."""
    try:
        _run("ip", "netns", "add", NAMESPACE)
        _run("ip", "link", "add", "prohori0", "type", "veth", "peer", "name", "prohori1")
        _run("ip", "link", "set", "prohori1", "netns", NAMESPACE)
        _run("ip", "addr", "add", f"{NEAR}/24", "dev", "prohori0")
        _run("ip", "link", "set", "prohori0", "up")
        _run("ip", "-n", NAMESPACE, "addr", "add", f"{FAR}/24", "dev", "prohori1")
        _run("ip", "-n", NAMESPACE, "link", "set", "prohori1", "up")
        server = subprocess.Popen(
            ["ip", "netns", "exec", NAMESPACE, sys.executable, "-m", "http.server", "8099"],
            cwd=tmp_path,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 15
            while not _reaches(FAR, 8099):
                assert time.monotonic() < deadline, "the far server did not start"
                time.sleep(0.2)
            yield 8099
        finally:
            server.kill()
            server.wait(timeout=10)
    finally:
        subprocess.run(["ip", "netns", "del", NAMESPACE], check=False)
        subprocess.run(["ip", "link", "del", "prohori0"], check=False, capture_output=True)


def _reaches(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=1.5):
            return True
    except OSError:
        return False


def test_an_address_is_really_blocked(machine: LinuxOS, far_server: int, tmp_path: Path) -> None:
    alert = _alert(machine, **{"destination.ip": FAR})
    policy = _policy("block_address")
    with _log(machine, tmp_path) as log:
        engine = _engine(machine, log, policy, tmp_path)
        result = engine.handle(Response(alert, decide(alert, policy))).results[0]
        assert result.status is Status.DONE, result
        assert not _reaches(FAR, far_server)
        rules = machine.firewall_rules()
        assert [r.direction for r in rules] == [Direction.INBOUND, Direction.OUTBOUND]
        assert {r.remote_address for r in rules} == {FAR}
        assert engine.undo(result.id).ok
    assert _reaches(FAR, far_server)


#: Tries to connect ten times a second, and writes down whether it could.
KNOCK = """
import socket, sys, time
while True:
    try:
        socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.3).close()
        said = "yes"
    except OSError:
        said = "no"
    with open(sys.argv[3], "a") as file:
        file.write(said + "\\n")
    time.sleep(0.1)
"""


def test_one_program_is_really_cut_off_and_no_other(
    machine: LinuxOS, far_server: int, tmp_path: Path
) -> None:
    """Step 92b. Two copies of Python under names of their own; only one of them is blocked."""
    said = {name: tmp_path / f"{name}.txt" for name in ("blocked", "free")}
    running: dict[str, subprocess.Popen[bytes]] = {}

    def start(name: str) -> None:
        program = tmp_path / name
        if not program.exists():
            shutil.copy("/usr/bin/python3", program)
        running[name] = subprocess.Popen(
            [str(program), "-c", KNOCK, FAR, str(far_server), str(said[name])]
        )

    def lately(name: str) -> set[str]:
        time.sleep(0.5)  # a knock from before the change waits up to 0.3 s for its answer
        said[name].write_text("")
        time.sleep(1.5)
        return set(said[name].read_text().split())

    alert = _alert(machine, **{"process.executable": str(tmp_path / "blocked")})
    policy = _policy("block_process_network")
    try:
        start("blocked")
        start("free")
        assert lately("blocked") == {"yes"}
        with _log(machine, tmp_path) as log:
            engine = _engine(machine, log, policy, tmp_path)
            result = engine.handle(Response(alert, decide(alert, policy))).results[0]
            assert result.status is Status.DONE, result
            print(subprocess.run([backend.NFT, "list", "ruleset"], capture_output=True).stdout)
            assert lately("blocked") == {"no"}
            assert lately("free") == {"yes"}
            # A new start of it is caught as the service does, right after the kernel tells of it.
            running["blocked"].kill()
            running["blocked"].wait(timeout=10)
            start("blocked")
            time.sleep(0.2)
            assert machine.cages.hold(running["blocked"].pid, str(tmp_path / "blocked"))
            assert lately("blocked") == {"no"}
            assert engine.undo(result.id).ok
            assert lately("blocked") == {"yes"}
            assert machine.cages.cages() == []
    finally:
        for process in running.values():
            process.kill()
            process.wait(timeout=10)


def test_nftables_accepts_the_isolation(machine: LinuxOS) -> None:
    """Only checked (``-c``), not carried out: the machine would lose GitHub."""
    for direction in Direction:
        rule = FirewallRule("n", direction, machine.now().replace(year=2099), None, NOT_LOOPBACK)
        stdin = json.dumps({"nftables": backend.rule_commands(rule)})
        done = backend.run_command([backend.NFT, "-j", "-c", "-f", "-"], stdin=stdin)
        assert done.returncode == 0, done.stderr


def test_the_router_is_known(machine: LinuxOS) -> None:
    essentials = machine.network_essentials()
    print(f"{len(essentials)} routers and DNS servers")
    assert essentials


def test_a_file_goes_and_comes_back_but_not_through_a_link(
    machine: LinuxOS, tmp_path: Path
) -> None:
    folder, elsewhere = tmp_path / "docs", tmp_path / "elsewhere"
    folder.mkdir()
    elsewhere.mkdir()
    tool = folder / "tool.sh"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    alert, policy = _alert(machine, **{"file.path": str(tool)}), _policy("quarantine_file")
    with _log(machine, tmp_path) as log:
        engine = _engine(machine, log, policy, tmp_path)
        result = engine.handle(Response(alert, decide(alert, policy))).results[0]
        assert result.status is Status.DONE, result
        stored = Path(str((engine.actions[result.id].undo or {})["quarantined"]))
        assert stat.S_IMODE(stored.stat().st_mode) == 0o644
        folder.rmdir()
        folder.symlink_to(elsewhere)
        undone = engine.undo(result.id)
        print(undone.detail)
        assert not undone.ok
        assert list(elsewhere.iterdir()) == []
        folder.unlink()
        assert engine.undo(result.id).ok
    assert tool.read_text() == "#!/bin/sh\n"
    assert stat.S_IMODE(tool.stat().st_mode) == 0o755
