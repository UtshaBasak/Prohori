# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the PC starts from (step 72a), on made-up states; no test reads this PC."""

from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.bootlog import BootLog
from prohori.endpoint.bootstate import BootState
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore


def h(letter: str) -> str:
    return letter * 64


WINDOWS, UPDATE, STRANGER = h("a"), h("b"), h("e")
MANAGER = "microsoft\\boot\\bootmgfw.efi"
LOG = BootLog(h("f"), (WINDOWS,), (h("c"),), {"SecureBoot": h("1"), "PK": h("2"), "db": h("3")})
PC = BootState(LOG, "1.0", {MANAGER: WINDOWS}, "X:\\EFI", frozenset({WINDOWS, UPDATE}))
ASK = """\
version: 1
mode: ask
playbooks:
  - id: boot-chain
    when: {rule: [PRH-BOOT-001, PRH-BOOT-002]}
    do: [isolate_host]
    mode: ask
    ttl: 1h
"""


class Rig:
    def __init__(self, folder: Path) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.state = PC
        self.signatures: dict[str, Signature] = {}
        self.asked: list[str] = []
        self.log: AuditLog | None = None
        (folder / "policy.yml").write_text(ASK, encoding="utf-8")
        self.core = self.start()

    def signature(self, path: str) -> Signature:
        self.asked.append(path)
        return self.signatures.get(path, Signature.NONE)

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        keys = MemoryKeyStore(b"b" * 32)
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.folder / "policy.yml",
            boot=lambda: self.state,
            startup_signature=self.signature,
        )
        self.core.start()
        return self.core

    def look(self, log: dict[str, Any] | None = None, **changes: Any) -> None:
        self.machine.advance(600)
        self.state = replace(self.state, **changes)
        if log is not None:
            assert self.state.log is not None
            self.state = replace(self.state, log=replace(self.state.log, **log))
        assert self.core.boot_watch is not None
        self.core.boot_watch.run("every")

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == kind]

    def alerts(self) -> list[str]:
        return [r["rule"] for r in self.records("alert")]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    made.look()
    yield made
    if made.log is not None:
        made.log.close()


def test_the_first_look_is_a_baseline_and_the_same_again_is_nothing(rig: Rig) -> None:
    rig.look()
    rig.start()
    rig.look()
    assert rig.alerts() == []
    assert len(rig.records("boot")) == 1


def test_an_update_of_windows_is_recorded_only(rig: Rig) -> None:
    rig.look({"loaders": (UPDATE,), "variables": {"db": h("4")}}, files={MANAGER: UPDATE})
    assert rig.alerts() == []
    assert rig.records("boot")[-1]["changes"] == [
        "Secure Boot: db",
        f"started by {UPDATE}",
        f"changed: {MANAGER}",
    ]
    assert rig.asked == []


def test_another_boot_program_is_alerted_once_and_the_network_offered(rig: Rig) -> None:
    rig.start()
    rig.look({"loaders": (STRANGER,)})
    rig.look()
    rig.look({"loaders": (WINDOWS,)})
    rig.look({"loaders": (STRANGER,)})
    assert rig.alerts() == ["PRH-BOOT-001"]
    assert rig.machine.firewall_rules() == []
    assert [p.action.value for p in rig.core.engine.proposals.values()] == ["isolate_host"]


def test_a_boot_program_nobody_vouches_for_is_alerted_before_it_runs(rig: Rig) -> None:
    signed, unsigned = "tool\\signed.efi", "boot\\evil.efi"
    rig.signatures[f"X:\\EFI\\{signed}"] = Signature.VALID
    files = {MANAGER: WINDOWS, signed: h("7"), unsigned: STRANGER, "copy.efi": WINDOWS}
    rig.look(files=files)
    assert rig.alerts() == ["PRH-BOOT-002"]
    assert sorted(rig.asked) == [f"X:\\EFI\\{unsigned}", f"X:\\EFI\\{signed}"]
    rig.look({"loaders": (h("7"),)})  # the signed one is told when it starts the PC
    assert rig.alerts() == ["PRH-BOOT-002", "PRH-BOOT-001"]
    rig.look(files={MANAGER: WINDOWS})
    assert rig.records("boot")[-1]["changes"] == [f"gone: {n}" for n in files if n != MANAGER]


def test_many_new_files_do_not_flood(rig: Rig) -> None:
    rig.look(files={f"{n}.efi": f"{n:064x}" for n in range(50)})
    assert rig.alerts() == ["PRH-BOOT-002"] * 10


@pytest.mark.parametrize(
    ("log", "changes", "rules"),
    [
        ({"firmware": h("9")}, {}, ["PRH-BOOT-003"]),
        ({"firmware": h("9")}, {"firmware_version": "1.1"}, ["PRH-BOOT-004"]),
        ({"variables": {"PK": h("9")}}, {}, ["PRH-BOOT-003"]),
        ({"cards": (h("c"), h("d"))}, {}, ["PRH-BOOT-004"]),
        ({"cards": ()}, {}, []),  # the dock was taken off
        ({"firmware": "9" * 40, "loaders": ("9" * 40,), "cards": ("9" * 40,)}, {}, []),
        ({"firmware": "", "variables": {}}, {}, []),
    ],
)
def test_each_part_is_judged_by_itself(
    rig: Rig, log: dict[str, Any], changes: dict[str, Any], rules: list[str]
) -> None:
    rig.look(log, **changes)
    rig.look()
    assert rig.alerts() == rules


def test_what_cannot_be_read_is_no_change(rig: Rig) -> None:
    rig.look(log=None, files=None)
    rig.state = replace(rig.state, log=None)
    rig.look()
    rig.state = PC
    rig.look()
    assert rig.alerts() == []
    assert len(rig.records("boot")) == 1


def test_a_partition_read_for_the_first_time_later_is_a_baseline(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.look(files=None)
    rig.look(files={"old.efi": STRANGER})
    rig.start()
    rig.look()
    assert rig.alerts() == []
    assert rig.log is not None
    rig.log.close()


def test_it_looks_again_soon_after_waking_up(rig: Rig) -> None:
    watch = rig.core.boot_watch
    assert watch is not None
    assert watch.due(rig.machine.now()) is None
    rig.core.on_power("sleep")
    rig.core.on_power("wake")
    assert watch.due(rig.machine.now()) is None
    rig.machine.advance(41)
    assert watch.due(rig.machine.now()) == "start"


def test_a_failed_look_is_no_change(rig: Rig) -> None:
    def broken() -> BootState:
        msg = "gone"
        raise OSError(msg)

    assert rig.core.boot_watch is not None
    rig.core.boot_watch.look = broken
    rig.core.boot_watch.run("every")
    assert "gone" in str(rig.core.boot_watch.status())
    assert rig.alerts() == []
