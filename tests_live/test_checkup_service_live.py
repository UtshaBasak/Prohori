# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The checkup run by the installed service on a disposable GitHub Windows runner (R8), never on
anyone's PC (R12). Run by the ``Service live`` job; skipped without ``PROHORI_SERVICE_BUILD``.

1. A run asked for over the pipe (``checkup_run``) reads as SYSTEM: elevated, so the checks an
   ordinary prompt cannot read (the TPM, the audit policy, optional features) have an answer.
2. The test itself turns script block logging on, asks for a run, then removes the value again
   and asks for another: the service must alert PRH-WIN-009 for it, once, and record why.
3. The service's own PowerShell probe (``-EncodedCommand``) must not raise PRH-PROC-001: its
   process starts are Prohori's own and are dropped.
4. ``prohori checkup`` shows the service's answer (step 47d), with every check read.
5. The service looks at the runner user's AI agent files as SYSTEM (step 49d): it finds the
   hook in a real ``~/.claude/settings.json``, does not enter a junction, and alerts PRH-WIN-011
   once when the test strips the hook (the runner's own files are put back afterwards).
"""

import contextlib
import json
import os
import shutil
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

BUILD = os.environ.get("PROHORI_SERVICE_BUILD")
if not BUILD:
    pytest.skip("PROHORI_SERVICE_BUILD names no service build", allow_module_level=True)

assert sys.platform == "win32"  # mypy: the rest of this module is Windows only

import winreg

from prohori.endpoint.audit import read_records
from prohori.endpoint.service import acl, installer, pipe
from prohori.endpoint.service.layout import DEFAULT_LAYOUT

SCRIPT_BLOCK_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
VALUE = "EnableScriptBlockLogging"


def _set_script_block(on: bool) -> None:
    if on:
        with winreg.CreateKeyEx(
            winreg.HKEY_LOCAL_MACHINE, SCRIPT_BLOCK_KEY, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, VALUE, 0, winreg.REG_DWORD, 1)
        return
    with (
        contextlib.suppress(FileNotFoundError),  # already gone: nothing to remove
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SCRIPT_BLOCK_KEY, 0, winreg.KEY_SET_VALUE) as key,
    ):
        winreg.DeleteValue(key, VALUE)


def _send(cmd: str) -> Any:
    answer = pipe.PipeClient().send(cmd)
    assert answer.ok, answer.message
    return answer.result


def _records(kind: str) -> list[dict[str, Any]]:
    return [r for r in read_records(DEFAULT_LAYOUT.audit_dir) if r["kind"] == kind]


def _alerts(rule: str) -> list[dict[str, Any]]:
    return [r for r in _records("alert") if r["data"]["rule"] == rule]


def _run() -> dict[str, Any]:
    """Ask for a run (waiting while another runs or one just finished) and wait for its end."""
    before = len(_records("checkup"))
    deadline = time.monotonic() + 240
    while True:
        answer = pipe.PipeClient().send("checkup_run")
        if answer.ok:
            break
        assert "running" in answer.message or "ago" in answer.message, answer.message
        assert time.monotonic() < deadline, "no run could be started"
        time.sleep(5)
    while _send("checkup")["running"] is not None or len(_records("checkup")) <= before:
        assert time.monotonic() < deadline, "the run did not finish"
        time.sleep(2)
    latest = _send("checkup")["latest"]
    print(
        f"run {latest['trigger']} at {latest['time']}: elevated {latest['elevated']}, "
        f"error {latest['error']}, alerted {latest['alerted']}, skipped {latest['skipped']}, "
        f"audit {latest['audit']}"
    )
    return dict(latest)


@pytest.fixture(scope="module")
def service() -> Iterator[None]:
    assert not installer.query().installed, "the runner already has a Prohori service"
    acl.enable_privileges()
    installer.install(Path(BUILD or ""), pipe.current_user_sid())
    installer.start()
    deadline = time.monotonic() + 120
    while not pipe.service_available() and time.monotonic() < deadline:
        time.sleep(1)
    try:
        yield
    finally:
        installer.uninstall(keep_data=False)
        _set_script_block(on=False)  # the runner's baseline: no value


def test_the_service_reads_the_checkup_as_system(service: None) -> None:
    latest = _run()
    assert latest["error"] is None
    assert latest["elevated"] is True
    results = {r["id"]: r for r in latest["results"]}
    needs_admin = [k for k, r in results.items() if r["status"] == "needs_admin"]
    print(f"windows: {latest['windows']}; needing an administrator: {needs_admin}")
    assert needs_admin == []
    assert latest["audit"]["ok"] is True
    assert _send("status")["checkup"]["last_run"] is not None


def test_logging_switched_off_is_alerted_once(service: None) -> None:
    probe_alerts = len(_alerts("PRH-PROC-001"))
    _set_script_block(on=True)
    on = _run()
    assert {r["id"]: r["status"] for r in on["results"]}["script-block-logging"] == "ok"
    before = len(_alerts("PRH-WIN-009"))
    _set_script_block(on=False)
    off = _run()
    # The runner may switch Defender off meanwhile by itself: an alert of its own, not tested here.
    alerted = [a["check"] for a in off["alerted"]]
    assert [a for a in alerted if a != "defender-realtime"] == ["script-block-logging"]
    expected = before + len(alerted)
    deadline = time.monotonic() + 30
    while len(_alerts("PRH-WIN-009")) < expected and time.monotonic() < deadline:
        time.sleep(1)
    assert len(_alerts("PRH-WIN-009")) == expected
    again = _run()
    # Still off: not alerted again.
    assert "script-block-logging" not in [a["check"] for a in again["alerted"]]
    assert len(_alerts("PRH-PROC-001")) == probe_alerts  # the probe is Prohori's own


def test_prohori_checkup_shows_the_services_answer(service: None) -> None:
    from typer.testing import CliRunner

    from prohori.cli import app

    done = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"}).invoke(app, ["checkup", "-f", "json"])
    assert done.exit_code == 0, done.output
    shown = json.loads(done.stdout)
    print(f"prohori checkup: source {shown['source']}, checked at {shown['checked_at']}")
    assert shown["source"] == "service"
    assert shown["elevated"] is True
    assert not [r["id"] for r in shown["results"] if r["status"] == "needs_admin"]


def _look() -> dict[str, Any]:
    """Ask the service to look at the agent files and wait for that look's result."""
    before = _send("agent_files")["last_look"]
    deadline = time.monotonic() + 120
    while True:
        answer = pipe.PipeClient().send("agent_files_run")
        if answer.ok:
            break
        assert "running" in answer.message or "ago" in answer.message, answer.message
        assert time.monotonic() < deadline, "no look could be started"
        time.sleep(3)
    while True:
        shown = _send("agent_files")
        if shown["running"] is None and shown["last_look"] != before:
            break
        assert time.monotonic() < deadline, "the look did not finish"
        time.sleep(1)
    latest = shown["latest"]
    print(
        f"look at {latest.get('time')}: {len(latest.get('files') or [])} files, changes "
        f"{latest.get('changes')}, alerted {latest.get('alerted')}, refused {latest.get('refused')}"
    )
    return dict(latest)


def test_the_service_looks_at_the_agent_files(service: None) -> None:
    import _winapi

    from prohori.endpoint.guard.agentfiles import HOOK_MODULE

    claude = Path.home() / ".claude"
    settings = claude / "settings.json"
    linked = claude / "projects" / "prohori-live-linked"
    kept = settings.read_bytes() if settings.exists() else None
    hooked = {
        "hooks": {
            "PreToolUse": [
                {"matcher": "*", "hooks": [{"type": "command", "command": f"py -m {HOOK_MODULE}"}]}
            ]
        }
    }
    try:
        claude.mkdir(exist_ok=True)
        settings.write_text(json.dumps(hooked), encoding="utf-8")
        linked.parent.mkdir(parents=True, exist_ok=True)
        _winapi.CreateJunction(os.environ["WINDIR"], str(linked))
        first = _look()
        files = {f["path"]: f for f in first["files"]}
        assert files[str(settings)]["hook"] is True
        assert str(linked) in first["refused"]
        assert not any("Windows" in p for p in files)
        before = len(_alerts("PRH-WIN-011"))
        settings.write_text(json.dumps({"hooks": {}}), encoding="utf-8")
        stripped = _look()
        assert stripped["alerted"] == [
            {"path": str(settings), "why": "Prohori's hook removed from settings"}
        ]
        deadline = time.monotonic() + 30
        while len(_alerts("PRH-WIN-011")) == before and time.monotonic() < deadline:
            time.sleep(1)
        assert len(_alerts("PRH-WIN-011")) == before + 1
        assert _look()["alerted"] == []  # alerted once
        assert _send("status")["agent_files"]["last_look"] is not None
    finally:
        if os.path.lexists(linked):
            linked.rmdir()
        if kept is None:
            settings.unlink(missing_ok=True)
        else:
            settings.write_bytes(kept)


def _extension_look() -> dict[str, Any]:
    before = _send("extensions")["last_look"]
    deadline = time.monotonic() + 120
    while not (answer := pipe.PipeClient().send("extensions_run")).ok:
        assert "running" in answer.message or "ago" in answer.message, answer.message
        assert time.monotonic() < deadline, "no look could be started"
        time.sleep(3)
    while True:
        shown = _send("extensions")
        if shown["running"] is None and shown["last_look"] != before:
            print(f"extensions: {shown}")
            return dict(shown["latest"])
        assert time.monotonic() < deadline, "the look did not finish"
        time.sleep(1)


def test_the_service_looks_at_the_browser_extensions(service: None) -> None:
    """A made-up Chrome profile whose extension gets an update that asks for more; and a stated
    folder outside the profile, which the service (SYSTEM) must not read."""
    data = Path(os.environ["LOCALAPPDATA"]) / "Google" / "Chrome" / "User Data"
    profile = data / "Profile 97"
    assert not profile.exists()
    ours, outside = "b" * 32, "c" * 32
    away = Path(os.environ["WINDIR"]) / "Temp"
    states = {
        ours: {"location": 1, "from_webstore": True, "state": 1},
        outside: {"location": 4, "path": str(away)},
    }
    store = "https://clients2.google.com/service/update2/crx"

    def update(version: str, permissions: list[str]) -> None:
        folder = profile / "Extensions" / ours / f"{version}_0"
        folder.mkdir(parents=True)
        manifest = {"name": "Notes", "version": version, "update_url": store}
        text = json.dumps({**manifest, "permissions": permissions})
        (folder / "manifest.json").write_text(text, encoding="utf-8")

    try:
        update("1.0", ["storage"])
        listed = json.dumps({"extensions": {"settings": states}})
        (profile / "Preferences").write_text(listed, encoding="utf-8")
        first = _extension_look()
        assert f"Chrome/Profile 97/{ours}" in first["changed"]
        assert any(str(away) in text for text in first["outside"])
        assert first["skipped"] == []
        before = len(_alerts("PRH-WIN-017"))
        update("1.1", ["storage", "debugger"])
        (alerted,) = _extension_look()["alerted"]
        assert alerted["key"] == f"Chrome/Profile 97/{ours}"
        assert "control every tab" in alerted["why"]
        deadline = time.monotonic() + 30
        while len(_alerts("PRH-WIN-017")) == before and time.monotonic() < deadline:
            time.sleep(1)
        assert len(_alerts("PRH-WIN-017")) == before + 1
        assert _extension_look()["alerted"] == []  # alerted once
    finally:
        shutil.rmtree(profile, ignore_errors=True)


def test_the_service_keeps_what_was_approved_for_an_mcp_server(service: dict[str, Any]) -> None:
    """Step 90a: a fingerprint is taken once and only repeated afterwards, through the real pipe."""
    client, server = pipe.PipeClient(), "a" * 64
    given = {"server": server, "tools": "1" * 64, "instructions": ""}
    first = client.send("mcp_seal", **given)
    assert first.ok, first.message
    assert first.result["tools"] == given["tools"]
    again = client.send("mcp_seal", **{**given, "tools": "2" * 64}).result
    assert again == first.result
    wanted = {**given, "tools": "2" * 64, "user": first.result["user"]}
    assert client.send("mcp_seal_replace", **wanted).ok  # the runner is an administrator
    assert client.send("mcp_seal", **given).result["tools"] == "2" * 64
