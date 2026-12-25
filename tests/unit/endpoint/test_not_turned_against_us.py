# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Nobody turns Prohori against its owner, and what it holds it can let go again (ADR-0190)."""

from datetime import timedelta
from pathlib import Path

import pytest

from prohori.endpoint import decoys
from prohori.endpoint.guard.destinations import host_of
from prohori.endpoint.guard.installs import installs
from prohori.endpoint.os import NotPermittedError, ProcessRef
from prohori.endpoint.os.cages import SHARED
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.policy import Action, never_touch_reason
from prohori.endpoint.response import engine as engine_module
from prohori.endpoint.response.engine import Status
from prohori.endpoint.service.decoywatch import DecoyWatch
from prohori.rules import builtin_rules_dir, load_rules
from prohori.rules.engine import RuleEngine
from prohori.schema import Event, Severity
from tests.unit.endpoint.test_no_harm import Rig, rig

__all__ = ["rig"]  # the fixture

MAIL = r"C:\Program Files\Mail\mail.exe"


def _written(path: Path, action: str = "file.created") -> Event:
    return Event.model_validate(
        {
            "timestamp": "2026-12-26T09:00:00Z",
            "log_source": "sysmon",
            "event": {"action": action, "category": "file", "outcome": "success"},
            "process": {"pid": 77, "name": "git.exe", "executable": r"C:\Git\git.exe"},
            "file": {"path": str(path), "name": path.name},
            "raw": "x",
        }
    )


def _alerts(watch: DecoyWatch, *events: Event) -> int:
    (rule,) = [
        r.rule
        for r in load_rules([builtin_rules_dir()])
        if r.rule and r.rule.id == "PRH-RANSOM-002"
    ]
    return len(list(RuleEngine([rule]).run(watch.feed(list(events)))))


def test_a_file_that_is_only_named_like_a_decoy_blames_nobody(tmp_path: Path) -> None:
    """Anybody can put such a name into an archive or a repository."""
    from datetime import UTC, datetime

    watch = DecoyWatch(dict, lambda: datetime.now(UTC))
    for name in decoys.NAMES:
        (tmp_path / name).write_text("not ours", encoding="utf-8")
    assert _alerts(watch, *(_written(tmp_path / n) for n in decoys.NAMES)) == 0
    for name in decoys.NAMES:
        (tmp_path / name).unlink()
    assert _alerts(watch, _written(tmp_path / decoys.NAMES[0], "file.deleted")) == 0


def test_real_decoys_count_in_a_folder_nobody_told_of(tmp_path: Path) -> None:
    from datetime import UTC, datetime

    watch = DecoyWatch(dict, lambda: datetime.now(UTC))
    placed = decoys.place(tmp_path)
    assert _alerts(watch, *(_written(p) for p in placed)) == 0  # placing them is no attack
    named = tmp_path / decoys.NAMES[0]
    named.unlink()
    assert _alerts(watch, _written(named, "file.deleted")) == 1
    decoys.remove(tmp_path)


def test_a_signed_program_is_asked_about_and_a_signed_interpreter_is_not(rig: Rig) -> None:
    rig.signatures[MAIL] = Signature.VALID
    results = rig.alert(rig.machine.start_process(MAIL), "PRH-SPY-005").results
    assert {r.status for r in results} == {Status.PROPOSED}
    python = r"C:\Program Files\Python313\python.exe"
    rig.signatures[python] = Signature.VALID
    held = rig.alert(rig.machine.start_process(python), "PRH-SPY-005").results
    assert held[0].status is Status.DONE
    # The few signs no honest program gives are enough against a signed one as well.
    sure = rig.alert(rig.machine.start_process(MAIL), "PRH-RANSOM-002").results
    assert sure[0].status is Status.DONE


def test_what_a_stranger_can_bring_about_does_little(rig: Rig) -> None:
    unsigned = rig.machine.start_process(r"C:\Tools\grep.exe")
    assert {r.status for r in rig.alert(unsigned, "PRH-C2-005").results} == {Status.PROPOSED}
    slowed = rig.alert(unsigned, "PRH-C2-002").results
    assert [r.action for r in slowed] == [Action.LOWER_PRIORITY]
    assert [r.action for r in rig.alert(unsigned, "PRH-SPY-007").results] == [
        Action.BLOCK_PROCESS_NETWORK  # frozen, it would make every key wait
    ]
    assert rig.frozen() == []


def test_programs_that_end_at_once_do_not_use_up_the_limit(rig: Rig) -> None:
    for _ in range(30):
        process = rig.machine.start_process(r"C:\Users\me\x.exe")
        rig.machine.kill_process(process.ref)
        assert rig.alert(process).results[0].status is Status.REFUSED
    assert not rig.engine.breaker.tripped
    real = rig.machine.start_process(r"C:\Users\me\y.exe")
    assert rig.alert(real).results[0].status is Status.DONE


def test_removing_prohori_lets_a_frozen_tree_go(rig: Rig) -> None:
    parent = rig.machine.start_process(r"C:\Users\me\a.exe")
    rig.machine.start_process(r"C:\Users\me\b.exe", parent=parent.pid)
    rig.alert(parent, "PRH-RANSOM-002")
    assert rig.frozen() == ["a.exe", "b.exe"]
    assert all(r.ok for r in rig.engine.release_containment())
    assert rig.frozen() == []
    assert rig.engine.in_effect() == []


def test_one_process_that_cannot_be_opened_does_not_keep_the_others(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = rig.machine.start_process(r"C:\Users\me\a.exe")
    stuck = rig.machine.start_process(r"C:\Users\me\b.exe", parent=parent.pid)
    rig.machine.start_process(r"C:\Users\me\c.exe", parent=parent.pid)
    done = rig.alert(parent, "PRH-RANSOM-002").results[0]
    real = rig.machine.resume_process

    def resume(ref: ProcessRef) -> None:
        if ref == stuck.ref:
            raise NotPermittedError("no")
        real(ref)

    monkeypatch.setattr(rig.machine, "resume_process", resume)
    assert rig.engine.undo(done.id).ok
    assert rig.frozen() == ["b.exe"]


def test_a_tree_ends_at_the_desktop(rig: Rig) -> None:
    parent = rig.machine.start_process(r"C:\Users\me\a.exe")
    shell = rig.machine.start_process(r"C:\Windows\explorer.exe", parent=parent.pid)
    rig.machine.start_process(r"C:\Program Files\Office\WINWORD.EXE", parent=shell.pid)
    rig.alert(parent, "PRH-RANSOM-002")
    assert rig.frozen() == ["a.exe"]


def test_a_program_held_twice_needs_one_undo(rig: Rig) -> None:
    process = rig.machine.start_process(r"C:\Users\me\a.exe")
    tree = rig.alert(process, "PRH-RANSOM-002").results[0]
    single = rig.alert(process, "PRH-EXEC-006").results[0]
    assert (tree.action, single.status) == (Action.SUSPEND_PROCESS_TREE, Status.SKIPPED)
    rig.machine.advance(timedelta(seconds=5).total_seconds())
    assert rig.engine.undo(tree.id).ok
    assert rig.frozen() == []


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("python", ["-I", "-m", "pip", "install", "reqeusts"]),
        ("py", ["-3", "-m", "pip", "install", "reqeusts"]),
        ("python3.12", ["-X", "utf8", "-mpip", "install", "reqeusts"]),
        ("pip3.12", ["install", "reqeusts"]),
    ],
)
def test_every_way_to_call_pip_is_read(name: str, args: list[str]) -> None:
    assert [i.name for i in installs(name, args)] == ["reqeusts"]


def test_corepack_and_other_modules() -> None:
    assert [i.name for i in installs("corepack", ["pnpm@9", "add", "left-pad"])] == ["left-pad"]
    assert installs("python", ["-m", "venv", "pip"]) == []
    assert installs("python", ["script.py", "-m", "pip", "install", "x"]) == []


def test_a_backslash_does_not_hide_the_host() -> None:
    assert host_of("https://collector.example\\@github.com/x") == "collector.example"
    assert host_of("https://github.com/x") == "github.com"


def test_many_small_questions_do_not_push_out_the_one_that_counts(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(engine_module, "MAX_PROPOSALS", 5)
    rig.signatures[MAIL] = Signature.VALID
    serious = rig.alert(rig.machine.start_process(MAIL), "PRH-SPY-005").results[0].id
    for number in range(20):
        small = rig.machine.start_process(rf"C:\Tools\{number}.exe")
        rig.alert(small, "PRH-EXEC-003", Severity.MEDIUM)
    assert serious in rig.engine.proposals
    assert len(rig.engine.proposals) == 5


@pytest.mark.parametrize("name", ["sysmon.exe", "WUDFHost.exe", "ctfmon.exe"])
def test_vital_parts_are_known_by_name_where_their_place_is_not(name: str) -> None:
    assert never_touch_reason({"process.name": name}) is not None


@pytest.mark.parametrize("program", ["/usr/sbin/dnsmasq", "/usr/bin/pihole-FTL"])
def test_what_looks_names_up_for_others_is_not_cut_off(program: str) -> None:
    assert SHARED.match(program)


def test_an_unsigned_ftp_client_is_only_cut_off(rig: Rig) -> None:
    client = rig.machine.start_process(r"C:\Tools\ftp-client.exe")
    results = rig.alert(client, "PRH-SPREAD-002").results
    assert [r.action for r in results] == [Action.BLOCK_PROCESS_NETWORK]
    assert rig.frozen() == []
