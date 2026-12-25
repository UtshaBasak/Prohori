# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The second folder for the audit log's state, and looking now (step 81b)."""

import sys
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.audit.log import HEAD, write_new
from prohori.endpoint.checkup.collect import parse_wslconfig
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy import parse_policy
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore

USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine, self.folder = FakeOS(), folder
        self.stick = folder / "stick"
        self.file = folder / "policy.yml"
        self.file.write_text("version: 1\n", encoding="utf-8")
        self.log = AuditLog(
            folder / "audit",
            clock=self.machine.now,
            keys=MemoryKeyStore(b"c" * 32),
            checkpoint_interval=timedelta(hours=1),
            fsync=False,
        )
        self.core = ServiceCore(self.machine, self.log, [], policy_file=self.file)
        self.core.start()

    def use(self, monkeypatch: pytest.MonkeyPatch) -> None:
        policy, errors = parse_policy({"version": 1, "audit": {"copy_to": "C:\\copy"}})
        assert policy is not None, errors
        monkeypatch.setattr(self.core, "_read_policy", lambda: policy)
        self.core.reload_policy()
        self.log.second_copy = self.stick  # a real folder in the place of C:\copy


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


def test_the_copy_is_written_and_compared(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    assert rig.core.status()["audit_copy"] is None
    rig.use(monkeypatch)
    rig.log.copy_second()
    assert rig.core.status()["audit_copy"]["state"] == "the folder is not there"
    rig.stick.mkdir()
    rig.log.checkpoint()
    assert rig.core.status()["audit_copy"]["state"] == "written"
    assert [p.name for p in rig.stick.iterdir()] == [HEAD]
    assert rig.core._verify_audit().ok
    # The log is cut back together with its own head; only the stick remembers.
    remembered = (rig.stick / HEAD).read_bytes()
    current = rig.folder / "audit" / "audit.jsonl"
    kept = (current.read_bytes(), (rig.folder / "audit" / HEAD).read_bytes())
    rig.log.append("note", {"event": "an attack"})
    rig.log.checkpoint()
    assert (rig.stick / HEAD).read_bytes() != remembered
    current.write_bytes(kept[0])
    (rig.folder / "audit" / HEAD).write_bytes(kept[1])
    report = rig.core._verify_audit()
    assert not report.ok
    assert "records were removed" in report.problems[0].message


def test_a_link_on_the_way_is_refused(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.use(monkeypatch)
    rig.stick.mkdir()
    monkeypatch.setattr(rig.machine, "crosses_link", lambda _root, _path: True)
    rig.log.copy_second()
    assert rig.log.second_state == "a link leads to the folder"
    assert list(rig.stick.iterdir()) == []


@pytest.mark.skipif(sys.platform == "win32", reason="making a link needs rights on Windows")
def test_a_link_left_in_the_folder_is_replaced_not_followed(tmp_path: Path) -> None:
    precious = tmp_path / "precious"
    precious.write_text("keep")
    (tmp_path / HEAD).symlink_to(precious)
    write_new(tmp_path / HEAD, b"new")
    assert precious.read_text() == "keep"
    assert (tmp_path / HEAD).read_bytes() == b"new"


def test_a_failed_copy_ends_nothing(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.use(monkeypatch)
    rig.stick.mkdir()

    def full(*_args: object) -> None:
        raise OSError(28, "no space")

    monkeypatch.setattr("prohori.endpoint.audit.log.write_new", full)
    rig.log.checkpoint()
    assert rig.log.second_state == "not written: OSError"


@pytest.mark.parametrize(
    ("folder", "good"),
    [
        ("E:\\Prohori-copy", True),
        ("/mnt/stick/prohori", True),
        ("Prohori-copy", False),
        ("%USERPROFILE%\\copy", False),
        ("/mnt/../etc", False),
        ("/", False),
    ],
)
def test_the_folder_is_a_whole_path(folder: str, good: bool) -> None:
    policy, _errors = parse_policy({"version": 1, "audit": {"copy_to": folder}})
    assert (policy is not None) is good


def test_look_now_starts_each_look_once(tmp_path: Path) -> None:
    from prohori.endpoint.service.startupwatch import Look

    machine = FakeOS()
    log = AuditLog(
        tmp_path / "audit", clock=machine.now, keys=MemoryKeyStore(b"c" * 32), fsync=False
    )
    core = ServiceCore(machine, log, [], startup=lambda: Look(), devices=lambda: None)
    core.start()
    try:
        client = LoopbackClient(core.handle, USER)
        first = client.send("look_now").result
        wanted = {"what starts by itself", "the devices", "the files you named"}
        assert {row["what"] for row in first} == wanted
        assert all(row["started"] for row in first)
        for runs in core._looks:
            runs.wait(10)
        again = client.send("look_now").result
        assert not any(row["started"] for row in again)
        assert "less than 30 s ago" in again[0]["detail"]
    finally:
        core.stop_checkups(10)
        log.close()


def test_the_limits_of_wsl() -> None:
    text = "[wsl2]\nMemory = 4GB  # half\nprocessors=2\nswap=0\n[other]\nmemory=1GB\n"
    assert parse_wslconfig(text) == {"memory": "4GB", "processors": "2"}
    assert parse_wslconfig("memory=4GB\n[wsl2]\nmemory=lots\nprocessors=0") == {}
    assert parse_wslconfig("") == {}
