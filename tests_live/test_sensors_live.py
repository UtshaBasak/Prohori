# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live Windows event channels on a disposable GitHub Windows runner (R8), never on anyone's PC
(R12). Run by the ``Service live`` job after the service tests; skipped without
``PROHORI_SERVICE_BUILD``.

1. Windows accepts every channel's query.
2. A reader gets a new System event (a throwaway service is created) and, subscribed again after
   its bookmark, only the events after it.
3. With process creation auditing and command lines turned on (on the runner only), the
   installed service alerts on ``powershell -EncodedCommand`` started by someone else; the time
   from the event to the alert is measured, and no channel counts a late event.
"""

import base64
import contextlib
import json
import os
import secrets
import statistics
import subprocess
import sys
import time
import winreg
from collections.abc import Iterator
from datetime import datetime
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

from prohori.endpoint.audit import read_records
from prohori.endpoint.sensors import (
    CHANNELS,
    SECURITY_CHANNEL,
    SYSMON_CHANNEL,
    Channel,
    SubscribeError,
    winevent,
)
from prohori.endpoint.sensors.channels import event_query
from prohori.endpoint.service import acl, installer, pipe
from prohori.endpoint.service.layout import DEFAULT_LAYOUT

SYSTEM32 = Path(os.environ.get("SYSTEMROOT", "C:\\Windows")) / "System32"
POWERSHELL = SYSTEM32 / "WindowsPowerShell" / "v1.0" / "powershell.exe"
PROCESS_CREATION = "{0CCE922B-69AE-11D9-BED3-505054503030}"
AUDIT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
COMMAND_LINES = "ProcessCreationIncludeCmdLine_Enabled"
#: Of 20 starts two slow ones decide the 95th percentile, and single ones of a second have always
#: happened on the runner; 60 measure the service rather than the runner.
STARTS = 60


def _run(*args: str | Path) -> None:
    subprocess.run([str(a) for a in args], check=True, capture_output=True)


def _exists(channel: Channel) -> bool:
    try:
        winevent.channel_enabled(channel.name)
    except SubscribeError:
        return False
    return True


def test_windows_accepts_every_channel_query() -> None:
    checked = []
    for channel in CHANNELS:
        if channel.name == SYSMON_CHANNEL or not _exists(channel):
            print(f"{channel.name}: not on this runner")
            continue
        assert winevent.query_works(channel), channel.name
        checked.append(channel.name)
    assert SECURITY_CHANNEL in checked
    assert "System" in checked


def _new_service() -> str:
    name = f"prohori-test-{secrets.token_hex(3)}"
    _run(SYSTEM32 / "sc.exe", "create", name, "binPath=", f"{SYSTEM32 / 'cmd.exe'} /c exit")
    return name


def _delete_service(name: str) -> None:
    with contextlib.suppress(subprocess.CalledProcessError):
        _run(SYSTEM32 / "sc.exe", "delete", name)


def _events_naming(subscription: winevent.WinSubscription, name: str) -> list[int]:
    deadline = time.monotonic() + 15
    found: list[int] = []
    while time.monotonic() < deadline and not found:
        found = [e.record_id for e in subscription.wait(0.5) if name in e.xml]
    return found


def test_a_reader_gets_new_events_and_resumes_after_its_bookmark() -> None:
    system = Channel("System", event_query([7045]), "new services")
    source = winevent.WinEventSource()
    first = second = ""
    try:
        subscription, note = source.subscribe(system, None)
        assert note is None
        first = _new_service()
        records = _events_naming(subscription, first)
        subscription.close()
        assert records, "no 7045 event for the new service"
        second = _new_service()  # written while nobody is subscribed
        again, note = source.subscribe(system, records[-1])
        assert note is None
        deadline = time.monotonic() + 15
        seen: list[str] = []
        while time.monotonic() < deadline and not any(second in x for x in seen):
            seen += [e.xml for e in again.wait(0.5)]
        again.close()
        assert any(second in x for x in seen), "the event written in between was not read"
        assert not any(first in x for x in seen), "the bookmarked event was read again"
    finally:
        for name in (first, second):
            if name:
                _delete_service(name)


@pytest.fixture(scope="module")
def watched() -> Iterator[None]:
    """Process creation auditing with command lines (on the runner), and the service running."""
    assert not installer.query().installed, "the runner already has a Prohori service"
    _run(SYSTEM32 / "auditpol.exe", "/set", f"/subcategory:{PROCESS_CREATION}", "/success:enable")
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, AUDIT_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, COMMAND_LINES, 0, winreg.REG_DWORD, 1)
    acl.enable_privileges()
    try:
        installer.install(Path(BUILD or ""), pipe.current_user_sid())
        installer.start()
        _wait_for(pipe.service_available)
        _wait_for(lambda: _channel(SECURITY_CHANNEL).get("state") == "reading")
        yield
    finally:
        installer.uninstall(keep_data=False)
        _run(
            SYSTEM32 / "auditpol.exe",
            "/set",
            f"/subcategory:{PROCESS_CREATION}",
            "/success:disable",
        )
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, AUDIT_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, COMMAND_LINES)


def _status() -> dict[str, Any]:
    answer = pipe.PipeClient().send("status")
    assert answer.ok, answer.message
    return dict(answer.result)


def _channel(name: str) -> dict[str, Any]:
    sensors = _status().get("sensors") or {}
    return next((c for c in sensors.get("channels", []) if c["name"] == name), {})


def _wait_for(check: Any, seconds: float = 60) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            pytest.fail("timed out")
        time.sleep(0.25)


def test_the_status_lists_channels_and_what_is_missing(watched: None) -> None:
    sensors = _status()["sensors"]
    print(json.dumps(sensors, indent=2))
    states = {c["name"]: c["state"] for c in sensors["channels"]}
    assert states[SECURITY_CHANNEL] == "reading"
    assert states["System"] == "reading"
    assert states[SYSMON_CHANNEL] == "missing"  # Sysmon comes with step 46b
    assert any(g.startswith("Sysmon is not installed") for g in sensors["gaps"])
    assert not any("command lines" in g for g in sensors["gaps"])  # turned on above


def _encoded(text: str) -> str:
    return base64.b64encode(text.encode("utf-16-le")).decode("ascii")


def _alerts() -> list[dict[str, Any]]:
    return [
        r
        for r in read_records(DEFAULT_LAYOUT.audit_dir)
        if r["kind"] == "alert" and r["data"]["rule"] == "PRH-PROC-001"
    ]


def test_an_encoded_powershell_start_is_alerted_within_a_second(watched: None) -> None:
    before = len(_alerts())
    for number in range(STARTS):
        _run(POWERSHELL, "-NoProfile", "-EncodedCommand", _encoded(f"exit 0 # {number}"))
        time.sleep(0.2)
    _wait_for(lambda: len(_alerts()) >= before + STARTS)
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
                "source": "Security 4688",
                "alerts": len(latencies),
                "p50_seconds": round(statistics.median(latencies), 3),
                "p95_seconds": round(p95, 3),
                "max_seconds": round(latencies[-1], 3),
            }
        )
    )
    channels = _status()["sensors"]["channels"]
    print({c["name"]: (c["arrival_ms"], c["release_ms"]) for c in channels if c["mapped"]})
    assert p95 < 1.0
    late = {c["name"]: c["late"] for c in channels}
    print("late:", late)  # another channel may write late (Defender took a second); that is counted
    assert late["Security"] == 0, late
