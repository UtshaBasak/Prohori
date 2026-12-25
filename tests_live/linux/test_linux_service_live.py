# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Prohori service under a real systemd (a disposable GitHub machine only; see ``conftest.py``):
installed from an environment of root that the workflow made, asked, killed and removed again. The
tests build on each other and run in order."""

import contextlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.os.linux import LinuxOS
from prohori.endpoint.service.layout import LINUX_LAYOUT
from prohori.endpoint.service.linux import SOCKET_FILE, UNIT, UNIT_FILE, SocketClient, query
from tests_live.linux.conftest import LIVE
from tests_live.webhook import Receiver

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Linux tests run only on GitHub machines", allow_module_level=True)

#: The command in the environment that belongs to root.
PROHORI = os.environ.get("PROHORI_ROOT_COMMAND", "")
USER = os.environ.get("SUDO_USER", "")
P95_LIMIT = 1.5
POLICY = """version: 1
mode: enforce
playbooks:
  - id: freeze-miners
    when: {rule: PRH-C2-002}
    do: [suspend_process]
    mode: enforce
"""


def _run(*args: str, ok: bool = True) -> str:
    # The installed command must not see this test's source folder: it belongs to a user.
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH" or args[0] == sys.executable}
    done = subprocess.run(args, capture_output=True, text=True, timeout=45, check=False, env=env)
    print("$", " ".join(args), "->", done.returncode, done.stdout, done.stderr)
    assert (done.returncode == 0) is ok, done.stdout + done.stderr
    return done.stdout + done.stderr


def _wait(done: Callable[[], bool], what: str, within: float = 30) -> None:
    deadline = time.monotonic() + within
    while not done():
        assert time.monotonic() < deadline, what
        time.sleep(0.05)


def _answers() -> bool:
    try:
        return SocketClient().send("ping").ok
    except Exception:
        return False


@pytest.fixture(scope="module", autouse=True)
def service() -> Iterator[None]:
    assert PROHORI, "the workflow names the command"
    assert not UNIT_FILE.exists()
    yield
    journal = subprocess.run(
        ["journalctl", "-u", UNIT, "--no-pager", "-n", "40"], capture_output=True, text=True
    )
    print(journal.stdout)
    if UNIT_FILE.exists():  # a test failed on the way
        subprocess.run([PROHORI, "service", "uninstall", "--yes", "--remove-data"])


def test_code_a_user_can_change_is_refused() -> None:
    said = _run(sys.executable, "-m", "prohori", "service", "install", "--yes", ok=False)
    assert "its code must be root's" in said
    assert not UNIT_FILE.exists()


def test_it_is_installed_and_answers_root_and_the_user_only() -> None:
    _run(PROHORI, "service", "install", "--yes")
    assert "installed" in _run(PROHORI, "service", "install", "--yes", ok=False)
    status = json.loads(_run(PROHORI, "service", "status", "-f", "json"))
    assert status["mode"] == "observe"
    states = {c["name"]: c["state"] for c in status["sensors"]["channels"]}
    assert states["process starts"] in {"reading", "starting"}
    assert "running" in _run("sudo", "-u", USER, PROHORI, "service", "status")
    assert "answers root" in _run("sudo", "-u", "nobody", PROHORI, "service", "status", ok=False)
    assert "needs root" in _run("sudo", "-u", USER, PROHORI, "service", "stop", "--yes", ok=False)


def test_the_folders_are_closed_to_users() -> None:
    _run("sudo", "-u", USER, "ls", str(LINUX_LAYOUT.audit_dir), ok=False)
    _run("sudo", "-u", USER, "cat", str(LINUX_LAYOUT.key_file), ok=False)


@contextlib.contextmanager
def _harmless_match() -> "Iterator[subprocess.Popen[bytes]]":
    """A sleeping shell whose command line looks to PRH-C2-002 like a miner's. It is killed in any
    case: nobody could wait for a frozen program to end."""
    process = subprocess.Popen(["/bin/sh", "-c", "sleep 60; : miner --algo=kawpow"])
    try:
        yield process
    finally:
        process.kill()
        process.wait(timeout=10)


def _actions() -> list[dict[str, Any]]:
    answer = SocketClient().send("actions")
    assert answer.ok, answer.message
    return list(answer.result or [])


def test_the_checkup_reads_this_machine() -> None:
    answers = {}
    for how, ids in (
        ("the service", _run(PROHORI, "checkup", "-f", "json")),
        ("a user", _run("sudo", "-u", USER, PROHORI, "checkup", "--local", "-f", "json")),
    ):
        data = json.loads(ids[ids.index("{") :])
        answers[how] = {r["id"]: r["status"] for r in data["results"]}
        assert data["system"]["kind"] == "linux"
        assert "Ubuntu" in data["system"]["name"]
    print(_run(PROHORI, "checkup"))
    assert len(answers["the service"]) == 18
    assert "needs_admin" not in answers["the service"].values()
    assert answers["a user"]["linux-empty-passwords"] == "needs_admin"
    assert answers["the service"]["linux-memory-layout"] == "ok"
    unknown = [name for name, status in answers["the service"].items() if status == "unknown"]
    assert len(unknown) <= 2, unknown


def test_the_drills_of_a_user_are_alerted_in_time() -> None:
    said = _run("sudo", "-u", USER, PROHORI, "drill", "pc")
    assert "3 of 3 were alerted in time" in said
    assert not list(Path("/dev/shm").glob("prohori-drill-*"))  # noqa: S108  # NOSONAR - only looked at


def test_the_ready_made_policy_protects_as_written() -> None:
    """Step 81a: one command, then the same drills; what looks like a miner is stopped."""
    _run("sudo", "-u", USER, PROHORI, "policy", "init", "--level", "protect", "--yes", ok=False)
    _run(PROHORI, "policy", "init", "--level", "protect", "--yes")
    try:
        assert "Level protect." in _run("sudo", "-u", USER, PROHORI, "policy", "show")
        said = _run("sudo", "-u", USER, PROHORI, "drill", "pc")
        assert "Under the level protect" in said
        assert "suspend_process" in said
        _run(PROHORI, "respond", "release", "--all")
    finally:
        LINUX_LAYOUT.policy_file.unlink()
        _run(PROHORI, "policy", "reload")


def test_a_changed_decoy_is_told_with_the_program() -> None:
    """Step 91b: the user places decoys, a helper of this test writes into one of them, and taking
    them away is no alarm. Only files that Prohori made here are touched."""
    import pwd

    folder = Path(pwd.getpwnam(USER).pw_dir) / "Documents"  # type: ignore[attr-defined,unused-ignore]
    made = not folder.exists()
    _run("sudo", "-u", USER, "mkdir", "-p", str(folder))
    helper: subprocess.Popen[bytes] | None = None
    try:
        _run("sudo", "-u", USER, "-H", PROHORI, "decoys", "place", "--no-watch")
        _run("systemctl", "restart", UNIT)
        _wait(_answers, "the service did not come back")

        def status() -> dict[str, Any]:
            return dict(SocketClient().send("status").result)

        def channel() -> dict[str, Any]:
            found = status()["sensors"]["channels"]
            return dict(next(c for c in found if c["name"] == "documents"))

        _wait(lambda: channel()["state"] == "reading", f"documents are not watched: {channel()}")
        _wait(lambda: (status()["decoys"] or {}).get("decoy", 0) >= 3, "the decoys are not known")
        before = len(SocketClient().send("alerts").result)
        decoy = folder / "zz-prohori-decoy.jpg"
        begun = time.monotonic()
        code = (
            "import sys, time; f = open(sys.argv[1], 'r+'); f.write('x'); f.close(); time.sleep(30)"
        )
        helper = subprocess.Popen([sys.executable, "-c", code, str(decoy)])

        def told() -> list[dict[str, Any]]:
            return list(SocketClient().send("alerts").result)[before:]

        _wait(lambda: any(a["rule"] == "PRH-RANSOM-002" for a in told()), "no alert", within=10)
        print(f"change to alert: {time.monotonic() - begun:.2f} s", told(), channel())
        helper.kill()
        helper.wait(timeout=10)

        def of_decoys() -> int:  # this test's own `sudo` may raise others
            return sum(a["rule"].startswith("PRH-RANSOM") for a in told())

        count = of_decoys()
        _run("sudo", "-u", USER, "-H", PROHORI, "decoys", "remove", "--yes")
        time.sleep(2)
        assert of_decoys() == count
    finally:
        if helper is not None and helper.poll() is None:
            helper.kill()
            helper.wait(timeout=10)
        # What was changed is kept by `decoys remove`; here it is only this test's.
        for name in ("zz-prohori-decoy.jpg", ".hidden"):
            (folder / name).unlink(missing_ok=True)
        if made:
            folder.rmdir()


#: Tries many ports of one address, then visits another at regular times. Both addresses are kept
#: for documentation (RFC 5737): nobody has them, and only the first packet is ever sent.
VISITOR = """
import socket, sys, time
def knock(address, port):
    with socket.socket() as probe:
        probe.setblocking(False)
        try:
            probe.connect((address, port))
        except OSError:
            pass
for port in range(1, 16):
    knock("192.0.2.77", port)
for _ in range(int(sys.argv[1])):
    knock("198.51.100.77", 443)
    time.sleep(5.2)
"""


def test_connections_are_told_with_the_program(tmp_path: Path) -> None:
    """Step 92a: many ports of one computer, and a program that reports at regular times."""

    def channels() -> dict[str, dict[str, Any]]:
        found = SocketClient().send("status").result["sensors"]["channels"]
        return {c["name"]: dict(c) for c in found}

    _wait(lambda: channels()["connections"]["state"] == "reading", str(channels()), within=20)
    print(channels()["connections"], channels()["names"])
    before = len(_alerts())
    # In a temporary folder nobody vouches for a program, as for one that somebody dropped there.
    program = tmp_path / "visitor"
    shutil.copy("/usr/bin/python3", program)
    begun = time.monotonic()
    helper = subprocess.Popen([str(program), "-c", VISITOR, "11"])
    try:
        told: set[str] = set()

        def seen(rule: str) -> bool:
            told.update(a["rule"] for a in _alerts()[before:])
            return rule in told

        _wait(lambda: seen("PRH-SPREAD-002"), "the ports were not told", within=10)
        print(f"start to alert about the ports: {time.monotonic() - begun:.2f} s")
        _wait(lambda: seen("PRH-C2-001"), f"the regular visits were not told: {told}", within=70)
        print(f"start to alert about the visits: {time.monotonic() - begun:.2f} s")
        alert = next(a for a in _alerts()[before:] if a["rule"] == "PRH-C2-001")
        assert str(helper.pid) in json.dumps(alert), alert
    finally:
        helper.kill()
        helper.wait(timeout=10)
    print(channels()["connections"])
    assert channels()["connections"]["dropped"] == 0


def _alerts() -> list[dict[str, Any]]:
    return list(SocketClient().send("alerts").result)


def test_a_program_is_frozen_under_a_policy_and_let_go() -> None:
    LINUX_LAYOUT.policy_file.write_text(POLICY, encoding="utf-8")
    _run("systemctl", "restart", UNIT)
    _wait(_answers, "the service did not come back")
    _wait(
        lambda: "reading" in str(SocketClient().send("status").result["sensors"]["channels"][0]),
        "program starts are not read",
    )
    time.sleep(1)
    machine, took = LinuxOS(), []
    for _ in range(5):
        begun = time.monotonic()
        with _harmless_match() as process:
            pid = process.pid

            def frozen(pid: int = pid) -> bool:
                entry = machine.process(pid)
                return entry is not None and entry.suspended

            _wait(frozen, "the program was not frozen", within=10)
            took.append(time.monotonic() - begun)
            _wait(lambda: len(_actions()) == 1, "the action is not listed")
            action = _actions()[0]["id"]
            _run("sudo", "-u", USER, PROHORI, "respond", "undo", action, ok=False)
            assert frozen()
            _run(PROHORI, "respond", "undo", action)
            assert not frozen()
    print(f"start to frozen: median {statistics.median(took):.3f} s, max {max(took):.3f} s, n 5")
    assert max(took) < P95_LIMIT


def _bus() -> Path:
    import pwd

    return Path(f"/run/user/{pwd.getpwnam(USER).pw_uid}/bus")  # type: ignore[attr-defined,unused-ignore]


def test_the_user_is_told_on_the_desktop() -> None:
    """The service runs as root; the message arrives on the user's own bus, sent as the user."""
    _run("loginctl", "enable-linger", USER)  # a session without a screen, removed below
    _wait(lambda: _bus().is_socket(), "the user has no message bus")
    desktop = subprocess.Popen(
        [
            *("sudo", "-u", USER, "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path={_bus()}"),
            *("/usr/bin/python3", str(Path(__file__).with_name("desktop.py"))),
        ],
        stdout=subprocess.PIPE,
        encoding="utf-8",
    )
    told: list[str] = []
    stream = desktop.stdout
    assert stream is not None
    reader = threading.Thread(target=lambda: told.extend(iter(stream.readline, "")), daemon=True)
    try:
        assert stream.readline() == "ready\n"
        reader.start()
        with _harmless_match():
            begun = time.monotonic()
            _wait(lambda: "respond undo act-" in "".join(told), "no message came")
            print(f"start to message: {time.monotonic() - begun:.2f} s")
            assert "Prohori froze a program: " in "".join(told)
            _wait(lambda: SocketClient().send("status").result["messages"]["shown"] >= 1, "count")
            _run(PROHORI, "respond", "undo", _actions()[0]["id"])
    finally:
        desktop.terminate()
        desktop.wait(timeout=10)
        if reader.is_alive():
            reader.join(timeout=10)
        stream.close()
        _run("loginctl", "disable-linger", USER)


def test_a_signed_message_reaches_a_webhook(tmp_path: Path) -> None:
    receiver = Receiver(tmp_path)
    LINUX_LAYOUT.notify_file.write_text(receiver.settings, encoding="utf-8")
    try:
        _run(PROHORI, "policy", "reload")
        _run("sudo", "-u", USER, "cat", str(LINUX_LAYOUT.notify_file), ok=False)
        _run("sudo", "-u", USER, PROHORI, "service", "test-message", ok=False)
        _run(PROHORI, "service", "test-message")
        _wait(lambda: bool(receiver.documents), "nothing arrived")
        with _harmless_match():
            _wait(lambda: len(receiver.documents) > 1, "nothing arrived about the frozen program")
            _wait(lambda: len(_actions()) == 1, "the action is not listed")
            _run(PROHORI, "respond", "undo", _actions()[0]["id"])
        print(receiver.documents)
        assert receiver.documents[0]["messages"][0]["kind"] == "test"
        assert receiver.documents[0]["label"] == "live test"
        frozen = [m for d in receiver.documents[1:] for m in d["messages"]]
        assert any(m["kind"] == "done" and m["rule"] == "PRH-C2-002" for m in frozen)
        assert "Messages by webhook" in _run(PROHORI, "service", "status")
    finally:
        LINUX_LAYOUT.notify_file.unlink()
        _run(PROHORI, "policy", "reload")
        receiver.close()


def test_a_question_is_answered_by_root_only() -> None:
    machine = LinuxOS()
    LINUX_LAYOUT.policy_file.write_text(POLICY.replace("enforce", "ask"), encoding="utf-8")
    _run(PROHORI, "policy", "reload")

    def waiting() -> list[dict[str, Any]]:
        said = _run("sudo", "-u", USER, PROHORI, "respond", "waiting", "-f", "json")
        return list(json.loads(said[said.index("[") :]))

    try:
        with _harmless_match() as process:
            _wait(lambda: len(waiting()) == 1, "nothing was asked")
            question = waiting()[0]["id"]
            entry = machine.process(process.pid)
            assert entry is not None
            assert not entry.suspended  # asked, not done
            _run("sudo", "-u", USER, PROHORI, "respond", "approve", question, ok=False)
            _run(PROHORI, "respond", "approve", question)
            entry = machine.process(process.pid)
            assert entry is not None
            assert entry.suspended
            _run(PROHORI, "respond", "undo", _actions()[0]["id"])
        with _harmless_match() as process:
            _wait(lambda: len(waiting()) == 1, "nothing was asked the second time")
            _run(PROHORI, "respond", "decline", waiting()[0]["id"])
            entry = machine.process(process.pid)
            assert entry is not None
            assert not entry.suspended
            assert waiting() == []
    finally:
        LINUX_LAYOUT.policy_file.write_text(POLICY, encoding="utf-8")
        _run(PROHORI, "policy", "reload")


def test_it_comes_back_after_being_killed() -> None:
    before = str(query().pid)
    _run("kill", "-9", before)
    _wait(lambda: query().pid not in {0, int(before)}, "systemd did not start it again")
    _wait(_answers, "the service did not come back")
    rules = [a["rule"] for a in SocketClient().send("alerts").result]
    assert "PRH-SELF-005" in rules, rules  # ended while the PC ran on


def test_uninstall_lets_go_of_what_it_holds_and_keeps_the_log() -> None:
    machine = LinuxOS()
    time.sleep(1)
    with _harmless_match() as process:
        _wait(lambda: len(_actions()) == 1, "the program was not frozen")
        _run(PROHORI, "service", "uninstall", "--yes")
        entry = machine.process(process.pid)
        assert entry is not None
        assert not entry.suspended
    assert not UNIT_FILE.exists()
    assert not SOCKET_FILE.exists()
    assert LINUX_LAYOUT.audit_dir.is_dir()
    _run(PROHORI, "audit", "verify", "--dir", str(LINUX_LAYOUT.audit_dir))


def test_uninstall_with_the_data() -> None:
    _run(PROHORI, "service", "install", "--yes", "--no-start")
    _run(PROHORI, "service", "uninstall", "--yes", "--remove-data")
    assert not LINUX_LAYOUT.data_dir.exists()
