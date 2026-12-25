# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori policy init`` and ``policy show`` (step 81a) against a service on ``FakeOS``."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.endpoint.service.admin import AdminExit, parse

USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


class Rig:
    def __init__(self, folder: Path) -> None:
        self.file = folder / "policy.yml"
        machine = FakeOS()
        self.machine = machine
        self.log = AuditLog(
            folder / "audit", clock=machine.now, keys=MemoryKeyStore(b"p" * 32), fsync=False
        )
        self.core = ServiceCore(machine, self.log, builtin(), policy_file=self.file)
        self.core.start()
        self.prompts = 0

    def prompt(self, _executable: Path, arguments: list[str]) -> int:
        """What the elevated side would ask the service."""
        self.prompts += 1
        asked = parse(arguments[1:])
        client = LoopbackClient(self.core.handle, ADMIN)
        answer = client.send("policy_level", level=asked.level, replace=asked.replace)
        return AdminExit.NOT_CONTAINED if answer.result.get("problems") else AdminExit.OK


@pytest.fixture
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Rig]:
    made = Rig(tmp_path)
    client = LoopbackClient(made.core.handle, USER)
    monkeypatch.setattr(service_cli, "connect_service", lambda: client)
    monkeypatch.setattr(service_cli, "installed_executable", lambda: Path("prohori-service.exe"))
    monkeypatch.setattr(service_cli, "run_admin", made.prompt)
    yield made
    made.log.close()


def _run(*words: str, said: str = "") -> Result:
    return runner.invoke(app, ["policy", *words], input=said)


def test_a_level_is_put_into_force_and_the_one_before_is_kept(rig: Rig) -> None:
    assert "no policy file yet" in _run("show").output
    done = _run("init", "--level", "ask", "--yes")
    assert done.exit_code == 0, done.output
    assert rig.core.status()["level"] == "ask"
    assert rig.core.status()["mode"] == "ask"
    rig.machine.advance(5)
    assert _run("init", "--level", "protect", "--yes").exit_code == 0
    shown = _run("show").output
    assert "Level protect." in shown
    (kept,) = rig.file.parent.glob("policy.before-*.yml")
    assert "--level ask" in kept.read_text(encoding="utf-8")
    assert json.loads(_run("show", "-f", "json").output)["level"] == "protect"


def test_going_down_is_told_as_a_policy_that_lets_more_through(rig: Rig) -> None:
    _run("init", "--level", "protect", "--yes")
    rig.machine.advance(60)
    _run("init", "--level", "watch", "--yes")
    assert "PRH-SELF-004" in [alert["rule"] for alert in rig.core.recent]


def test_a_no_changes_nothing(rig: Rig) -> None:
    said = _run("init", "--level", "protect", said="n\n")
    assert "Nothing was changed." in said.output
    assert rig.prompts == 0
    assert not rig.file.exists()


def test_a_policy_written_by_hand_is_not_lost(rig: Rig) -> None:
    rig.file.write_text("version: 1\nmode: ask\n", encoding="utf-8")
    rig.core.reload_policy()
    refused = _run("init", "--level", "watch", "--yes")
    assert refused.exit_code == 2
    assert "written by hand" in refused.output
    assert rig.prompts == 0
    client = LoopbackClient(rig.core.handle, ADMIN)  # and the service itself refuses, too
    assert client.send("policy_level", level="watch").result["problems"]
    assert _run("init", "--level", "watch", "--yes", "--replace").exit_code == 0
    (kept,) = rig.file.parent.glob("policy.before-*.yml")
    assert kept.read_text(encoding="utf-8") == "version: 1\nmode: ask\n"


def test_a_file_that_cannot_be_read_counts_as_written_by_hand(rig: Rig) -> None:
    rig.file.write_text("version: nonsense\n", encoding="utf-8")
    client = LoopbackClient(rig.core.handle, ADMIN)
    assert client.send("policy_level", level="ask").result["problems"]
    assert not client.send("policy_level", level="loud").ok


def test_only_a_file(tmp_path: Path) -> None:
    file = tmp_path / "mine.yml"
    assert _run("init", "--level", "protect", "-o", str(file)).exit_code == 0
    assert _run("init", "--level", "protect", "-o", str(file)).exit_code == 2
    assert _run("validate", str(file)).exit_code == 0
    assert "Level protect." in _run("show", str(file)).output


def test_without_a_service(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    assert _run("show").exit_code == 1
    assert _run("init", "--level", "watch", "--yes").exit_code == 1
