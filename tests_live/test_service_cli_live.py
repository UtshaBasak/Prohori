# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori service install|stop|start|uninstall`` for real, on a disposable GitHub runner (R8).

Never on anyone's PC (R12). The runner's prompt is already elevated, so the command would run
the administrator step itself; ``PROHORI_ALWAYS_PROMPT=1`` makes it take the same path as from
an ordinary prompt: ``ShellExecuteEx`` with ``runas`` on ``prohori-service.exe --admin ...``. So
uninstall runs from the installed executable, which removes its own folder, and a reinstall right
after must work. This module runs before ``test_service_live.py`` and leaves nothing behind.
"""

import json
import os
import subprocess
import sys
import time
import winreg
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from tests_live.conftest import LIVE
from tests_live.webhook import Receiver

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

BUILD = os.environ.get("PROHORI_SERVICE_BUILD")
if not BUILD:
    pytest.skip("PROHORI_SERVICE_BUILD names no service build", allow_module_level=True)

assert sys.platform == "win32"  # mypy: the rest of this module is Windows only

import contextlib

from prohori.cli import app
from prohori.endpoint.service import installer, pipe
from prohori.endpoint.service.layout import DEFAULT_LAYOUT

LAYOUT = DEFAULT_LAYOUT
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
SESSION_MANAGER = "SYSTEM\\CurrentControlSet\\Control\\Session Manager"


def _prompt_is_silent() -> bool:
    """On the runner an administrator prompt must not wait for a click, or the job would hang."""
    path = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
        values = {}
        for name in ("EnableLUA", "ConsentPromptBehaviorAdmin"):
            try:
                values[name] = winreg.QueryValueEx(key, name)[0]
            except OSError:
                values[name] = None
    print(f"UAC on the runner: {values}")
    return bool(values["EnableLUA"] == 0 or values["ConsentPromptBehaviorAdmin"] == 0)


def _pending_deletes() -> list[str]:
    found: list[str] = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SESSION_MANAGER) as key:
        for name in ("PendingFileRenameOperations", "PendingFileRenameOperations2"):
            with contextlib.suppress(OSError):
                found += [str(v) for v in winreg.QueryValueEx(key, name)[0] if v]
    return found


@pytest.fixture(scope="module", autouse=True)
def always_prompt() -> Iterator[None]:
    assert not installer.query().installed, "the runner already has a Prohori service"
    assert not LAYOUT.data_dir.exists(), "the runner already has a Prohori data folder"
    if _prompt_is_silent():
        os.environ["PROHORI_ALWAYS_PROMPT"] = "1"
    else:
        print("the prompt would wait for a click here, so the step runs in-process instead")
    try:
        yield
    finally:
        os.environ.pop("PROHORI_ALWAYS_PROMPT", None)
        installer.uninstall(keep_data=False)


def _invoke(*args: str) -> str:
    result = runner.invoke(app, ["service", *args])
    print(result.output)
    assert result.exit_code == 0, result.output
    return result.output


def test_install_through_the_prompt_and_check() -> None:
    text = _invoke("install", "--from", str(BUILD), "--yes")
    assert "It is running." in text
    state = installer.query()
    assert state.state == "running"
    status = _invoke("status")
    assert "The Prohori service is running." in status
    assert "observe" in status


def test_stop_and_start_through_the_prompt() -> None:
    _invoke("stop", "--yes")
    assert installer.query().state == "stopped"
    stopped = runner.invoke(app, ["service", "status"])
    assert "It is installed (stopped)" in stopped.output
    _invoke("start")
    assert installer.query().state == "running"


def test_the_pages_in_the_browser_show_the_service(tmp_path: Path) -> None:
    """``prohori ui`` as a user starts it: it asks the installed service and finds its audit log."""
    command = [sys.executable, "-m", "prohori", "ui", "--port", "0", "--no-open"]
    environment = {**os.environ, "PYTHONUNBUFFERED": "1", "LOCALAPPDATA": str(tmp_path)}
    running = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, env=environment)
    try:
        assert running.stdout is not None
        link = running.stdout.readline().split("link: ")[1].split(" ")[0]
        with httpx.Client(trust_env=False, timeout=60, follow_redirects=True) as client:
            client.get(link).raise_for_status()
            base = link.partition("/open")[0]
            shown = {
                name: client.get(f"{base}/pc{name}").raise_for_status().text
                for name in ("", "/stories", "/actions", "/checkup", "/audit")
            }
    finally:
        running.kill()
        running.communicate(timeout=30)
    assert "Prohori has been watching this PC since" in shown[""]
    assert "Whole" in shown["/audit"]
    for name, text in shown.items():
        assert "is not watching this PC" not in text, name
        assert "does not answer" not in text, name
        print(f"/pc{name}: {len(text)} characters")


def test_the_policy_is_reloaded_through_the_prompt() -> None:
    LAYOUT.policy_file.write_text("version: 1\nmode: ask\n", encoding="utf-8")
    try:
        for command in (["policy", "reload"], ["respond", "waiting"], ["respond", "reset-limit"]):
            done = runner.invoke(app, command)
            print(done.output)
            assert done.exit_code == 0, done.output
        assert json.loads(_invoke("status", "-f", "json"))["mode"] == "ask"
        LAYOUT.policy_file.write_text("version: nonsense\n", encoding="utf-8")
        assert runner.invoke(app, ["policy", "reload"]).exit_code != 0
        assert (
            json.loads(_invoke("status", "-f", "json"))["mode"] == "ask"
        )  # the old policy stays in force
    finally:
        LAYOUT.policy_file.unlink()
        assert runner.invoke(app, ["policy", "reload"]).exit_code == 0


def test_a_signed_message_reaches_a_webhook(tmp_path: Path) -> None:
    """The frozen service sends with its own copy of the certificates and an authority of ours."""
    receiver = Receiver(tmp_path)
    LAYOUT.notify_file.write_text(receiver.settings, encoding="utf-8")
    try:
        assert runner.invoke(app, ["policy", "reload"]).exit_code == 0
        _invoke("test-message")
        deadline = time.monotonic() + 60
        while not receiver.documents and time.monotonic() < deadline:
            time.sleep(0.2)
        print(receiver.documents)
        status = _invoke("status")
        assert receiver.documents, "nothing arrived"
        assert receiver.documents[0]["messages"][0]["kind"] == "test"
        assert "Messages by webhook: 1 sent" in status
    finally:
        LAYOUT.notify_file.unlink()
        assert runner.invoke(app, ["policy", "reload"]).exit_code == 0
        receiver.close()


OLD: dict[str, Path] = {}


def test_uninstall_leaves_nothing_a_reinstall_could_lose() -> None:
    # The installed executable itself, as the prompt would start it (the runner is elevated),
    # so what it prints is seen here; the command's own path is used for the second uninstall.
    executable = LAYOUT.installed(installer.query().command_line)
    assert executable is not None
    OLD["folder"] = executable.parent
    done = subprocess.run(
        [str(executable), "--admin", "uninstall"],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    print(done.returncode, done.stdout, done.stderr)
    assert done.returncode == 0
    assert not installer.query().installed
    assert not pipe.service_available()
    assert LAYOUT.audit_dir.is_dir()  # the audit log is kept
    left = (
        sorted(str(p) for p in LAYOUT.install_dir.rglob("*")) if LAYOUT.install_dir.exists() else []
    )
    print(f"in use, deleted at the next restart: {len(left)} item(s)")
    old = str(OLD["folder"]).lower()
    root = str(LAYOUT.install_dir).lower()
    assert all(p.lower().startswith(old) for p in left)  # only the old install's own folder
    pending = [p[4:].lower() for p in _pending_deletes() if p.lower().startswith("\\??\\")]
    ours = [p for p in pending if p.startswith(root)]
    assert all(p.startswith(old) or p == root for p in ours), ours


def test_a_reinstall_right_after_works_and_removing_data_cleans_up() -> None:
    _invoke("install", "--from", str(BUILD), "--yes")
    executable = LAYOUT.installed(installer.query().command_line)
    assert executable is not None
    assert executable.parent != OLD["folder"]  # a folder of its own, untouched at a restart
    status = pipe.PipeClient().send("status")
    assert status.ok
    assert status.result["last_gap"] is None  # the kept log ended with a stop record
    _invoke("uninstall", "--remove-data", "--yes")
    assert not installer.query().installed
    assert not LAYOUT.data_dir.exists()
    # what the uninstaller still used stays only inside this install's own folder
    root = LAYOUT.install_dir
    left = [p for p in root.rglob("*") if p.is_file()] if root.exists() else []
    assert all(p.is_relative_to(executable.parent) for p in left)


def test_the_next_install_clears_what_an_uninstall_left() -> None:
    _invoke("install", "--from", str(BUILD), "--yes")
    executable = LAYOUT.installed(installer.query().command_line)
    assert executable is not None
    assert [p.name for p in LAYOUT.install_dir.iterdir()] == [executable.parent.name]
    installer.uninstall(keep_data=False)  # from this process: nothing of it is in use
    assert not LAYOUT.install_dir.exists()


def test_uninstalling_twice_says_so() -> None:
    result = runner.invoke(app, ["service", "uninstall", "--yes"])
    assert result.exit_code != 0
    assert "not installed" in result.output
