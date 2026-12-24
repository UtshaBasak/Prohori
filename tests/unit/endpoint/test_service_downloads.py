# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The first run of a downloaded program without a signature (step 59c): what is alerted, what the
policy holds, and that one answer is enough. FakeOS and made-up origins only; nothing is started."""

import hashlib
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.os import provenance as p
from prohori.endpoint.os.provenance import Mark, Origin, Signature
from prohori.endpoint.response.engine import PROPOSAL_LIFE
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore

KEY = MemoryKeyStore(b"d" * 32)
USER = Caller(user="S-1-5-21-1-1001", elevated=False, pid=4400)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
TOOL = "C:\\Users\\me\\Downloads\\tool.exe"
SITE = "https://files.example/tool.exe"
HOLD = """version: 1
mode: enforce
playbooks:
  - id: downloads
    when: {rule: PRH-WIN-018}
    do: [suspend_process]
    mode: enforce
"""
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def origin(content: str = "tool", signature: Signature = Signature.NONE) -> Origin:
    return Origin(Mark(3, SITE), signature, len(content))


class Rig:
    def __init__(self, folder: Path, policy: str = "version: 1\n") -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.policy = folder / "policy.yml"
        self.policy.write_text(policy, encoding="utf-8")
        self.contents: dict[str, str] = {TOOL: "tool"}
        self.signatures: dict[str, Signature] = {}
        self.hashed: list[str] = []
        self.unreadable = False
        self.looked: list[str] = []
        self.log: AuditLog | None = None
        self.core = self.start()

    def origin(self, path: str) -> Origin | None:
        self.looked.append(path)
        if path.endswith("broken.exe"):
            raise OSError("no")
        content = self.contents.get(path)
        signature = self.signatures.get(path, Signature.NONE)
        return None if content is None else origin(content, signature)

    def signature(self, path: str) -> Signature:
        return Signature.VALID  # judged in test_service_trust.py

    def digest(self, path: str) -> str:
        self.hashed.append(path)
        content = self.contents[path]
        return "" if self.unreadable else hashlib.sha256(content.encode()).hexdigest()

    def start(self) -> ServiceCore:
        if self.log is not None:
            self.log.close()
        self.log = AuditLog(self.folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.policy,
            programs=self,
        )
        self.core.start()
        return self.core

    def run(self, path: str = TOOL) -> ProcessEntry:
        self.machine.advance(200)
        started = self.machine.start_process(path)
        self.core.feed(self.machine.take_events())
        now = self.machine.process(started.pid)
        assert now is not None
        return now

    def alerts(self) -> list[dict[str, Any]]:
        found = [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"]
        return [a for a in found if a["rule"] == "PRH-WIN-018"]

    def programs(self) -> list[dict[str, Any]]:
        answer = LoopbackClient(self.core.handle, USER).send("downloads")
        assert answer.ok
        return list(answer.result["programs"])

    def close(self) -> None:
        if self.log is not None:
            self.log.close()


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.close()


@pytest.fixture
def holding(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path, HOLD)
    yield made
    made.close()


def test_a_first_run_is_alerted_once_and_not_held(rig: Rig) -> None:
    assert not rig.run().suspended
    assert len(rig.alerts()) == 1
    (program,) = rig.programs()
    assert (program["state"], program["host"], program["path"]) == ("seen", "files.example", TOOL)
    rig.run()
    rig.start()
    rig.run()
    assert len(rig.alerts()) == 1  # the same content, also after a restart
    rig.contents[TOOL] = "another version"
    rig.run()
    assert len(rig.alerts()) == 2


def test_definition_of_done_held_until_it_is_let_go(holding: Rig) -> None:
    first = holding.run()
    assert first.suspended
    (program,) = holding.programs()
    assert program["state"] == "held"
    denied = LoopbackClient(holding.core.handle, USER).send("undo", id=program["action"])
    assert not denied.ok
    holding.start()  # not let go: held again, also after a restart
    second = holding.run()
    assert second.suspended
    (program,) = holding.programs()
    done = LoopbackClient(holding.core.handle, ADMIN).send("undo", id=program["action"])
    assert done.ok
    released = holding.machine.process(second.pid)
    assert released is not None
    assert not released.suspended
    assert holding.programs()[0]["state"] == "allowed"
    assert not holding.run().suspended
    holding.start()
    assert not holding.run().suspended
    assert len(holding.alerts()) == 2


def test_a_program_that_ended_before_the_hold_is_asked_about_again(holding: Rig) -> None:
    quick = holding.machine.start_process(TOOL)
    holding.machine.kill_process(quick.ref)
    holding.core.feed(holding.machine.take_events())
    assert holding.programs()[0]["state"] == "missed"
    assert holding.run().suspended


def test_a_policy_that_asks_first_keeps_asking(tmp_path: Path) -> None:
    rig = Rig(tmp_path, HOLD.replace("enforce", "ask"))
    assert not rig.run().suspended
    assert rig.programs()[0]["state"] == "asked"
    rig.run()
    assert len(rig.alerts()) == 2
    rig.close()


def test_the_answer_to_a_question_is_remembered(tmp_path: Path) -> None:
    rig = Rig(tmp_path, HOLD.replace("enforce", "ask"))
    first = rig.run()
    client = LoopbackClient(rig.core.handle, ADMIN)
    (question,) = client.send("proposals").result
    assert (question["action"], question["target"]) == ("suspend_process", TOOL)
    (done,) = client.send("approve", id=question["id"]).result
    assert done["ok"]
    held = rig.machine.process(first.pid)
    assert held is not None
    assert held.suspended
    assert rig.programs()[0]["state"] == "held"
    assert client.send("undo", id=done["id"]).ok
    assert rig.programs()[0]["state"] == "allowed"
    assert not rig.run().suspended
    assert client.send("proposals").result == []  # answered once and for all
    rig.close()


def test_a_question_that_ended_is_not_shown_as_open(tmp_path: Path) -> None:
    rig = Rig(tmp_path, HOLD.replace("enforce", "ask"))
    rig.run()
    client = LoopbackClient(rig.core.handle, ADMIN)
    (first,) = client.send("proposals").result
    rig.run()  # another start of the same program, while the first runs: a question of its own
    assert len(client.send("proposals").result) == 2
    rig.machine.advance(PROPOSAL_LIFE.total_seconds())
    assert client.send("downloads").result["programs"][0]["state"] == "missed"
    assert not client.send("approve", id=first["id"]).ok
    rig.run()
    (again,) = client.send("proposals").result
    assert again["id"] != first["id"]
    assert client.send("downloads").result["programs"][0]["state"] == "asked"
    rig.core.engine.proposals.clear()  # as after a restart
    assert client.send("downloads").result["programs"][0]["state"] == "missed"
    rig.close()


def test_no_is_an_answer_too(tmp_path: Path) -> None:
    rig = Rig(tmp_path, HOLD.replace("enforce", "ask"))
    rig.run()
    client = LoopbackClient(rig.core.handle, ADMIN)
    (question,) = client.send("proposals").result
    (said,) = client.send("decline", id=question["id"]).result
    assert said["ok"]
    assert "may run from now on" in said["detail"]
    assert rig.programs()[0]["state"] == "allowed"
    rig.run()
    assert client.send("proposals").result == []
    rig.close()


def test_two_starts_at_once_are_two_holds(holding: Rig) -> None:
    refs = [holding.machine.start_process(TOOL).pid for _ in range(2)]
    holding.core.feed(holding.machine.take_events())
    assert len(holding.core.downloads.held if holding.core.downloads else {}) == 2
    client = LoopbackClient(holding.core.handle, ADMIN)
    for action in list(holding.core.downloads.held if holding.core.downloads else {}):
        assert client.send("undo", id=action).ok
    for pid in refs:
        process = holding.machine.process(pid)
        assert process is not None
        assert not process.suspended
    assert holding.programs()[0]["state"] == "allowed"
    assert not holding.run().suspended


def test_held_before_it_is_read(holding: Rig) -> None:
    """A padded program must not run on while it is hashed."""
    frozen: list[bool] = []
    real = holding.digest

    def digest(path: str) -> str:
        frozen.append(all(e.suspended for e in holding.machine.processes() if e.executable == path))
        return real(path)

    holding.digest = digest  # type: ignore[method-assign]
    holding.run()
    assert frozen == [True]


def test_a_held_program_that_cannot_be_read_is_listed(holding: Rig) -> None:
    holding.unreadable = True
    holding.run()
    (program,) = holding.programs()
    assert (program["state"], program["sha256"]) == ("held", "")
    client = LoopbackClient(holding.core.handle, ADMIN)
    assert client.send("undo", id=program["action"]).ok
    assert holding.programs()[0]["state"] == "released"
    held = holding.run()
    assert held.suspended  # nothing to know it by
    holding.unreadable = False
    assert client.send("undo", id=holding.programs()[0]["action"]).ok
    assert not holding.run().suspended


def test_other_rules_do_not_name_the_process(tmp_path: Path) -> None:
    """A playbook for the ordinary process rules must not begin to freeze downloaded programs."""
    rig = Rig(tmp_path, HOLD.replace("PRH-WIN-018", "'PRH-PROC-*'"))
    rig.machine.advance(200)
    word = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
    parent = rig.machine.start_process(word)
    shell = "C:\\Users\\me\\Downloads\\powershell.exe"
    rig.contents[shell] = "a shell"
    child = rig.machine.start_process(shell, parent=parent.pid)
    rig.core.feed(rig.machine.take_events())
    records = [r["data"] for r in read_records(tmp_path / "audit") if r["kind"] == "alert"]
    named = {a["rule"]: "process.pid" in a["entities"] for a in records}
    assert named["PRH-WIN-018"] is True
    assert named["PRH-PROC-002"] is False
    now = rig.machine.process(child.pid)
    assert now is not None
    assert not now.suspended
    rig.close()


def test_release_all_is_not_an_answer(holding: Rig) -> None:
    held = holding.run()
    assert LoopbackClient(holding.core.handle, ADMIN).send("release_all").ok
    now = holding.machine.process(held.pid)
    assert now is not None
    assert not now.suspended
    assert holding.run().suspended


def test_what_is_left_alone(rig: Rig) -> None:
    signed, broken = "C:\\Users\\me\\Downloads\\signed.exe", "C:\\Users\\me\\broken.exe"
    rig.contents[signed] = "signed"
    rig.signatures[signed] = Signature.VALID
    for path in (signed, broken, "C:\\Windows\\System32\\notepad.exe", "\\\\192.0.2.1\\s\\x.exe"):
        rig.run(path)
    assert rig.alerts() == []
    assert rig.programs() == []
    assert "\\\\192.0.2.1\\s\\x.exe" not in rig.looked


def test_a_path_through_a_link_is_not_looked_at(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rig.machine, "crosses_link", lambda _root, _path: True)
    rig.run()
    assert rig.looked == []


def test_a_broken_signature_counts_as_none(rig: Rig) -> None:
    rig.signatures[TOOL] = Signature.BROKEN
    rig.run()
    assert rig.programs()[0]["signature"] == "broken"


def test_one_start_told_twice_is_one(rig: Rig) -> None:
    rig.machine.start_process(TOOL)
    events = rig.machine.take_events()
    rig.core.feed(events)
    again = [e.model_copy(update={"id": f"{e.id[:-1]}0"}) for e in events]
    rig.core.feed(again)
    assert len(rig.looked) == 1


def test_a_service_without_the_look_says_so(tmp_path: Path) -> None:
    with AuditLog(tmp_path / "audit", clock=FakeOS().now, keys=KEY, fsync=False) as log:
        core = ServiceCore(FakeOS(), log, builtin())
        answer = LoopbackClient(core.handle, USER).send("downloads")
        assert "does not look at downloads" in answer.message


# ---------------------------------------------------------------- the mark and the signature


def test_the_mark_of_the_web() -> None:
    text = f"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://files.example/\r\nHostUrl={SITE}\r\n"
    mark = p.parse_mark(text)
    assert mark == Mark(3, SITE, "https://files.example/")
    assert mark.downloaded
    assert not Mark(2).downloaded
    for odd in ("", "ZoneId=", "ZoneId=three", "HostUrl=x", "ZoneId=9999"):
        assert p.parse_mark(odd) is None


def test_what_windows_answers_mean() -> None:
    assert p.meaning(0) is Signature.VALID
    assert p.meaning(-2146762496) is Signature.NONE  # TRUST_E_NOSIGNATURE
    assert p.meaning(-2146869232) is Signature.BROKEN  # TRUST_E_BAD_DIGEST
    assert p.meaning(-2146762487) is Signature.UNTRUSTED  # CERT_E_UNTRUSTEDROOT
    assert p.meaning(-2146885629) is Signature.UNKNOWN  # CRYPT_E_FILE_ERROR


def marked(folder: Path) -> Path:
    file = folder / "note.bin"
    file.write_bytes(b"not a program")
    stream = Path(f"{file}:Zone.Identifier")
    stream.write_text(f"[ZoneTransfer]\nZoneId=3\nHostUrl={SITE}\n", encoding="utf-8")
    return file


@pytest.mark.skipif(sys.platform != "win32", reason="marks are Windows file streams")
def test_a_real_file(tmp_path: Path) -> None:
    file = marked(tmp_path)
    found = p.origin(str(file))
    assert found is not None
    assert found.mark.address == SITE
    assert found.signature is not Signature.VALID
    files = p.Files()
    assert files.origin(str(file)) == found
    assert found.size == 13
    assert files.digest(str(file)) == hashlib.sha256(b"not a program").hexdigest()
    assert files.digest(str(tmp_path / "missing")) == ""
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"x")
    assert p.origin(str(plain)) is None
    assert p.read_mark("\\\\192.0.2.1\\share\\x.exe") is None
    assert p.read_mark(f"{file}:other") is None
    assert p.check_signature(str(tmp_path / "missing.exe")) is Signature.UNKNOWN


# ---------------------------------------------------------------- the commands


def test_check_a_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    file = tmp_path / "tool.bin"
    file.write_bytes(b"x")
    monkeypatch.setattr(p, "read_mark", lambda _path: Mark(3, SITE))
    monkeypatch.setattr(p, "check_signature", lambda _path: Signature.NONE)
    done = runner.invoke(app, ["downloads", "check", str(file)])
    assert done.exit_code == ExitCode.ALERTS_FOUND
    assert f"downloaded from {SITE}" in done.output
    assert "not signed" in done.output
    monkeypatch.setattr(p, "check_signature", lambda _path: Signature.VALID)
    shown = runner.invoke(app, ["downloads", "check", str(file), "-f", "json"])
    assert shown.exit_code == 0
    assert json.loads(shown.stdout)["files"][0]["signature"] == "valid"
    monkeypatch.setattr(p, "read_mark", lambda _path: None)
    assert "not marked" in runner.invoke(app, ["downloads", "check", str(file)]).output
    missing = runner.invoke(app, ["downloads", "check", str(tmp_path / "no.bin")])
    assert missing.exit_code == ExitCode.USAGE


def test_list_the_programs(holding: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    client = LoopbackClient(holding.core.handle, USER)
    monkeypatch.setattr(service_cli, "connect_service", lambda: client)
    assert "No downloaded program" in runner.invoke(app, ["downloads", "list"]).output
    holding.run()
    listed = runner.invoke(app, ["downloads", "list"])
    assert f"held: {TOOL} from files.example" in listed.output
    assert "prohori respond undo act-" in listed.output
    data = json.loads(runner.invoke(app, ["downloads", "list", "-f", "json"]).stdout)
    assert data["count"] == 1
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    down = runner.invoke(app, ["downloads", "list"])
    assert down.exit_code == ExitCode.SERVICE_DOWN


def test_a_held_program_is_noted_also_when_its_alert_completes_a_story(
    holding: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Step 74b: the alert about the story once came between holding the program and noting it."""
    from prohori.endpoint import stories

    monkeypatch.setattr(stories, "SIGNS_OF_ATTACK", 1)
    assert holding.run().suspended
    records = read_records(holding.folder / "audit")
    assert any(r["kind"] == "alert" and r["data"]["rule"] == "PRH-STORY-001" for r in records)
    assert [program["state"] for program in holding.programs()] == ["held"]
