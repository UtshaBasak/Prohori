# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Prohori service under a real launchd (a disposable GitHub Mac only; see ``conftest.py``):
installed from an environment of root that the workflow made, asked, and removed again."""

import json
import os
import subprocess
import time
from collections.abc import Callable
from typing import Any

import pytest

from prohori.endpoint.sensors.macos import CHANNEL
from prohori.endpoint.service.layout import MACOS_LAYOUT
from prohori.endpoint.service.macos import LOG_FILE, PLIST, SOCKET_FILE, client
from tests_live.macos.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live macOS tests run only on GitHub machines", allow_module_level=True)

PROHORI = os.environ.get("PROHORI_ROOT_COMMAND", "")
USER = os.environ.get("SUDO_USER", "")


def _run(*args: str, ok: bool = True) -> str:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    done = subprocess.run(args, capture_output=True, text=True, timeout=90, check=False, env=env)
    print("$", " ".join(args), "->", done.returncode, done.stdout, done.stderr)
    assert (done.returncode == 0) is ok, done.stdout + done.stderr
    return done.stdout + done.stderr


def _wait(done: Callable[[], bool], what: str, within: float = 40) -> None:
    deadline = time.monotonic() + within
    while not done():
        assert time.monotonic() < deadline, what
        time.sleep(0.2)


def _channels() -> dict[str, dict[str, Any]]:
    found = client().send("status").result["sensors"]["channels"]
    return {c["name"]: dict(c) for c in found}


def test_the_service_from_beginning_to_end() -> None:
    assert not PLIST.exists()
    try:
        _run(PROHORI, "service", "install", "--yes")
        assert "running" in _run("sudo", "-u", USER, PROHORI, "service", "status")
        assert "answers root" in _run(
            "sudo", "-u", "nobody", PROHORI, "service", "status", ok=False
        )
        # eslogger needs a permission that only a person can give. Where this Mac has it, events
        # are live; where not, the processes are listed.
        _wait(lambda: _channels()[CHANNEL]["state"] not in {"starting"}, "the channel hangs")
        time.sleep(3)
        print(json.dumps(_channels(), indent=1))
        live = _channels()[CHANNEL]["state"] == "reading"
        # A sleeping shell whose command line looks to PRH-C2-002 like a miner's.
        helper = subprocess.Popen(["/bin/sh", "-c", "sleep 60; : miner --algo=kawpow"])
        try:
            begun = time.monotonic()

            def told() -> bool:
                return "PRH-C2-002" in {a["rule"] for a in client().send("alerts").result}

            _wait(told, f"no alert; channels: {_channels()}", within=20)
            print(f"live: {live}; start to alert: {time.monotonic() - begun:.2f} s")
        finally:
            helper.kill()
            helper.wait(timeout=10)
        rows = {r["what"]: r["started"] for r in client().send("look_now").result}
        assert rows["what starts by itself"], rows
        _wait(lambda: bool(client().send("startup").result.get("time")), "no look", within=120)
        answer = client().send("startup").result
        assert "error" not in answer, answer
        print(f"{len(answer['startup'])} entries:", [e["name"] for e in answer["startup"]][:40])
        assert any(e["place"] == "an administrator of this PC" for e in answer["startup"])
    finally:
        if LOG_FILE.exists():
            print(LOG_FILE.read_text(encoding="utf-8", errors="replace")[-4000:])
        if PLIST.exists():
            _run(PROHORI, "service", "uninstall", "--yes", "--remove-data")
    assert not PLIST.exists()
    assert not SOCKET_FILE.exists()
    assert not MACOS_LAYOUT.data_dir.exists()
