# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Process attribution (step 52c): recognising agents, following their process trees, copying
their working folders, and the scenarios on FakeOS: an unhooked agent's child deletes 500 files
and the tree is frozen and the files put back, while the user's own programs are left alone."""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from prohori.endpoint.attribution import (
    AGENT_FIELD,
    ROOT_FIELD,
    Attribution,
    FolderSnapshots,
    identify,
    root_key,
)
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.pipeline import Response
from prohori.endpoint.policy import Action, Policy, can_restore, decide, parse_policy
from prohori.endpoint.response import ResponseEngine, Status
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.schema import Alert, Event, Severity

KEY = MemoryKeyStore(b"a" * 32)
SHOP = "C:\\Users\\me\\shop"
AIDER = "C:\\Users\\me\\.local\\bin\\aider.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
PYTHON = "C:\\Users\\me\\AppData\\Local\\Programs\\Python\\Python313\\python.exe"
NODE = "C:\\Program Files\\nodejs\\node.exe"
CODE = "C:\\Users\\me\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
EXPLORER = 4312
COPIES = "C:\\ProgramData\\Prohori\\snapshots\\agents"
ENFORCE = """version: 1
mode: enforce
playbooks:
  - id: agent-mass-delete
    when: {rule: PRH-WIN-013}
    do: [suspend_agent_tree, restore_agent_files]
    mode: enforce
"""


def _files(machine: FakeOS, folder: str, count: int) -> list[str]:
    paths = [f"{folder}\\src\\file-{n:03d}.txt" for n in range(count)]
    for path in paths:
        machine.write_file(path, by=EXPLORER, size=64)
    machine.take_events()  # written before the scenario starts
    return paths


class Rig:
    """FakeOS, an audit folder and a service core with attribution on."""

    def __init__(self, folder: Path, policy: str | None = ENFORCE) -> None:
        self.machine = FakeOS()
        self.folder = folder
        policy_file = folder / "policy.yml"
        if policy is not None:
            policy_file.write_text(policy, encoding="utf-8")
        self.log = AuditLog(folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        self.attribution = Attribution(self.machine)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=policy_file,
            heartbeat_interval=timedelta(minutes=1),
            attribution=self.attribution,
        )
        self.core.start()
        self.core.tick()  # the first tick finds the agents already running
        self.core.wait_for_processes(10)

    def feed(self) -> None:
        self.core.feed(self.machine.take_events())

    def records(self, kind: str) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == kind]

    def alerts(self) -> list[str]:
        return [a["rule"] for a in self.records("alert")]

    def suspended(self) -> set[int]:
        return {p.pid for p in self.machine.processes() if p.suspended}


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


def _agent_tree(rig: Rig) -> tuple[ProcessEntry, ProcessEntry, ProcessEntry]:
    agent = rig.machine.start_process(AIDER, folder=SHOP, command_line=f'"{AIDER}" --yes')
    rig.feed()
    shell = rig.machine.start_process(CMD, parent=agent.pid, command_line="cmd /c python clean.py")
    script = rig.machine.start_process(PYTHON, parent=shell.pid, command_line="python clean.py")
    rig.feed()
    return agent, shell, script


# ---------------------------------------------------------------------- recognising agents


@pytest.mark.parametrize(
    ("executable", "command_line", "agent"),
    [
        ("C:\\Users\\me\\.local\\bin\\claude.exe", None, "claude-code"),
        (NODE, "node C:\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js", "claude-code"),
        ("C:\\Users\\me\\AppData\\Roaming\\npm\\codex.exe", None, "codex"),
        (NODE, "node C:/npm/node_modules/@google/gemini-cli/dist/index.js", "gemini-cli"),
        (PYTHON, "python -m aider --model x", "aider"),
        ("C:\\Users\\me\\.local\\bin\\Cursor-Agent.EXE", None, "cursor-agent"),
        (NODE, "node C:\\npm\\node_modules\\@sourcegraph\\amp\\dist\\main.js", "amp"),
    ],
)
def test_agents_are_recognised_by_executable_or_script(
    executable: str, command_line: str | None, agent: str
) -> None:
    found = identify(executable, command_line)
    assert found is not None
    assert found.id == agent


@pytest.mark.parametrize(
    ("executable", "command_line"),
    [
        # Installing an agent is not running it.
        (NODE, "node npm-cli.js install -g @anthropic-ai/claude-code"),
        # The Claude desktop app is claude.exe too.
        ("C:\\Users\\me\\AppData\\Local\\AnthropicClaude\\app-1.0\\claude.exe", None),
        # An agent's package named by a program that is not a script runtime.
        (CODE, "Code.exe C:\\npm\\node_modules\\@openai\\codex\\bin\\codex.js"),
        (CODE, None),
        (PYTHON, "python -m pip install aider-chat"),
        (None, "codex"),
    ],
)
def test_other_programs_are_not_agents(executable: str | None, command_line: str | None) -> None:
    assert identify(executable, command_line) is None


# ---------------------------------------------------------------------- following trees


def _events(machine: FakeOS, attribution: Attribution) -> list[Event]:
    return attribution.feed(machine.take_events())


def test_an_agents_descendants_are_tagged_and_the_users_programs_are_not() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    agent = machine.start_process(AIDER, folder=SHOP)
    shell = machine.start_process(CMD, parent=agent.pid)
    script = machine.start_process(PYTHON, parent=shell.pid)
    own = machine.start_process(CMD)  # the user's own, from Explorer
    _events(machine, attribution)
    machine.delete_file(_files(machine, SHOP, 1)[0], by=script.pid)
    machine.write_file(f"{SHOP}\\mine.txt", by=own.pid)
    deleted, written = _events(machine, attribution)
    assert deleted.extra[AGENT_FIELD] == "aider"
    assert deleted.extra[ROOT_FIELD] == root_key(agent.ref)
    assert AGENT_FIELD not in written.extra
    assert ROOT_FIELD not in written.extra
    assert set(attribution.members) == {agent.pid, shell.pid, script.pid}


def test_the_tree_outlives_a_parent_that_exits() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    agent = machine.start_process(AIDER, folder=SHOP)
    helper = machine.start_process(CMD, parent=agent.pid)
    _events(machine, attribution)
    machine.end_process(agent.pid)  # the agent quits; its helper runs on
    grandchild = machine.start_process(PYTHON, parent=helper.pid)
    tagged = _events(machine, attribution)
    assert tagged[-1].extra[ROOT_FIELD] == root_key(agent.ref)
    # The agent's freed id went to the grandchild: the entry is the grandchild's now.
    assert grandchild.pid == agent.pid
    assert attribution.members[grandchild.pid].ref == grandchild.ref


def test_a_reused_process_id_does_not_pass_the_tag_on() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    agent = machine.start_process(AIDER, folder=SHOP)
    shell = machine.start_process(CMD, parent=agent.pid)
    _events(machine, attribution)
    machine.end_process(shell.pid)
    machine.take_events()  # the exit is never seen (Sysmon logs no process ends)
    machine.advance(5)
    notepad = machine.start_process("C:\\Windows\\notepad.exe")  # gets the shell's old id
    assert notepad.pid == shell.pid
    child = machine.start_process(PYTHON, parent=notepad.pid)
    events = _events(machine, attribution)
    assert all(ROOT_FIELD not in e.extra for e in events)
    assert child.pid not in attribution.members
    assert notepad.pid not in attribution.members


def test_a_parent_with_another_executable_is_not_the_tracked_one() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    agent = machine.start_process(AIDER, folder=SHOP)
    _events(machine, attribution)
    attribution.members[agent.pid] = attribution.members[agent.pid].__class__(
        agent.ref, agent.ref, "aider.exe", "C:\\elsewhere\\other.exe"
    )
    machine.start_process(PYTHON, parent=agent.pid)
    events = _events(machine, attribution)
    assert ROOT_FIELD not in events[0].extra


def test_a_log_line_cannot_claim_to_be_an_agents() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    machine.write_file(f"{SHOP}\\a.txt", by=EXPLORER)
    event = machine.take_events()[0]
    forged = event.model_copy(update={"extra": {AGENT_FIELD: "aider", ROOT_FIELD: "1@x"}})
    assert attribution.observe(forged).extra == {}


def test_agents_already_running_are_found_at_start_and_refresh_drops_the_gone() -> None:
    machine = FakeOS()
    agent = machine.start_process(AIDER, folder=SHOP)
    child = machine.start_process(PYTHON, parent=agent.pid)
    machine.take_events()
    attribution = Attribution(machine)
    attribution.seed()
    assert set(attribution.members) == {agent.pid, child.pid}
    machine.end_process(child.pid)
    machine.take_events()
    attribution.refresh()
    assert set(attribution.members) == {agent.pid}
    machine.end_process(agent.pid)
    machine.advance(2 * 3600)
    attribution.refresh()
    assert attribution.members == {}
    assert attribution.roots == {}


def test_an_editors_terminal_is_the_users_own() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    editor = machine.start_process(CODE)
    terminal = machine.start_process(POWERSHELL, parent=editor.pid)
    machine.start_process(NODE, parent=terminal.pid, command_line="node build.js")
    _events(machine, attribution)
    assert attribution.members == {}


def test_the_tree_includes_children_the_events_have_not_shown_yet() -> None:
    machine = FakeOS()
    attribution = Attribution(machine)
    agent = machine.start_process(AIDER, folder=SHOP)
    _events(machine, attribution)
    late = machine.start_process(CMD, parent=agent.pid)
    machine.start_process(CMD)  # the user's own
    [root] = attribution.roots.values()
    assert [e.pid for e in attribution.tree(root)] == [agent.pid, late.pid]


# ---------------------------------------------------------------------- copies of folders


def test_a_folder_copy_leaves_out_rebuildable_folders_and_links() -> None:
    machine = FakeOS()
    keep = _files(machine, SHOP, 3)
    machine.write_file(f"{SHOP}\\node_modules\\x\\index.js", by=EXPLORER)
    machine.write_file(f"{SHOP}\\linked\\secret.txt", by=EXPLORER)
    machine.make_link(f"{SHOP}\\linked")
    snapshot, note = FolderSnapshots(machine).take("s1", SHOP)
    assert snapshot is not None
    assert note == "3 files copied"
    assert sorted(c.path for c in snapshot.files.values()) == keep
    manifest = machine.file(f"{COPIES}\\s1\\manifest.json")
    assert manifest is not None
    assert b"prohori.agent-folder/1" in manifest.data


@pytest.mark.parametrize(
    ("folder", "why"),
    [("C:\\", "too broad"), ("C:\\Users\\me", "too broad"), (SHOP, "more than 2 files")],
)
def test_no_copy_of_a_folder_that_is_too_big(folder: str, why: str) -> None:
    machine = FakeOS()
    _files(machine, SHOP, 3)
    snapshot, note = FolderSnapshots(machine, max_files=2).take("s1", folder)
    assert snapshot is None
    assert why in note
    assert not [c for c in machine.actions() if c.name == "copy_file"]


def test_no_copy_over_the_byte_limit() -> None:
    machine = FakeOS()
    _files(machine, SHOP, 3)
    snapshot, note = FolderSnapshots(machine, max_bytes=100).take("s1", SHOP)
    assert snapshot is None
    assert "192 bytes, more than 100" in note


def test_only_the_newest_copies_are_kept() -> None:
    machine = FakeOS()
    _files(machine, SHOP, 1)
    copies = FolderSnapshots(machine, keep=2)
    for id_ in ("20261217T090000-1-a", "20261217T090100-2-a", "20261217T090200-3-a"):
        copies.take(id_, SHOP)
    assert copies.known() == ["20261217T090100-2-a", "20261217T090200-3-a"]
    assert machine.file(f"{COPIES}\\20261217T090000-1-a\\manifest.json") is None


def test_the_service_copies_folders_only_when_the_policy_can_restore() -> None:
    observe = ENFORCE.replace("mode: enforce", "mode: observe")
    assert can_restore(_policy(ENFORCE))
    assert not can_restore(_policy(observe))
    no_restore = ENFORCE.replace(", restore_agent_files", "")
    assert not can_restore(_policy(no_restore))


def _policy(text: str) -> Policy:
    policy, errors = parse_policy(yaml.safe_load(text))
    assert not errors
    assert policy is not None
    return policy


# ---------------------------------------------------------------------- the scenarios


def test_scenario_an_unhooked_agents_child_deletes_500_files(rig: Rig) -> None:
    """The step's definition of done: the tree is frozen and the 500 files are put back."""
    machine = rig.machine
    paths = _files(machine, SHOP, 500)
    before = {p: machine.file(p).sha256 for p in paths}  # type: ignore[union-attr]
    agent, shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    rig.feed()  # one burst, as the sensors deliver a fast delete

    assert rig.alerts() == ["PRH-WIN-013"] * 5
    assert rig.suspended() == {agent.pid, shell.pid, script.pid}
    assert {p: machine.file(p).sha256 for p in paths} == before  # type: ignore[union-attr]
    actions = [a for a in rig.records("action") if a.get("phase") == "intent"]
    assert [a["action"] for a in actions] == ["suspend_agent_tree", "restore_agent_files"]
    assert actions[0]["target"] == "aider: aider.exe (pid 1000) and 2 more"
    assert actions[1]["target"] == f"500 files back into {SHOP}"
    assert not rig.core.engine.breaker.tripped


def test_scenario_the_agent_is_stopped_part_way(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 500)
    agent, _shell, script = _agent_tree(rig)
    deleted = 0
    for batch in range(0, 500, 20):
        if machine.process(script.pid).suspended:  # type: ignore[union-attr]
            break  # a frozen process deletes nothing more
        for path in paths[batch : batch + 20]:
            machine.delete_file(path, by=script.pid)
            deleted += 1
        machine.advance(milliseconds=100)
        rig.feed()
    assert deleted == 100
    assert agent.pid in rig.suspended()
    assert all(machine.file_exists(p) for p in paths)


def test_scenario_the_users_own_programs_are_not_affected(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 500)
    elsewhere = "C:\\Users\\me\\other"
    _files(machine, elsewhere, 1)
    agent = machine.start_process(AIDER, folder=elsewhere)  # an agent runs meanwhile
    editor = machine.start_process(CODE)
    terminal = machine.start_process(POWERSHELL, parent=editor.pid)
    shell = machine.start_process(CMD, parent=EXPLORER)
    rig.feed()
    for number, path in enumerate(paths):
        machine.delete_file(path, by=terminal.pid if number % 2 else shell.pid)
    rig.feed()
    assert "PRH-WIN-013" not in rig.alerts()
    assert rig.suspended() == set()
    assert not any(machine.file_exists(p) for p in paths)
    acted = {c.name for c in machine.actions()}
    assert acted <= {"copy_file", "write_text"}  # only the copy of the agent's own folder
    assert agent.pid in rig.attribution.members


def test_undoing_the_freeze_resumes_the_whole_tree(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 100)
    agent, shell, script = _agent_tree(rig)
    machine.end_process(shell.pid)  # one of them ends while frozen
    machine.take_events()
    for path in paths:
        machine.delete_file(path, by=script.pid)
    rig.feed()
    [freeze] = [r for r in rig.core.engine.in_effect() if r.action == "suspend_agent_tree"]
    result = rig.core.engine.undo(freeze.id)
    assert result.ok
    assert result.detail == "resumed 2 of 2 processes (the others have ended)"
    assert rig.suspended() == set()
    assert agent.pid in {p.pid for p in machine.processes()}


def test_a_process_missing_from_the_first_list_is_frozen_too(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 100)
    agent, shell, script = _agent_tree(rig)
    listed = machine.processes

    def once_without_the_shell() -> list[ProcessEntry]:
        everything = listed()
        if any(p.pid == agent.pid and p.suspended for p in everything):
            return everything
        return [p for p in everything if p.pid != shell.pid]

    monkeypatch.setattr(machine, "processes", once_without_the_shell)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    rig.feed()
    assert rig.suspended() == {agent.pid, shell.pid, script.pid}
    [freeze] = [r for r in rig.core.engine.in_effect() if r.action == "suspend_agent_tree"]
    assert freeze.target.endswith("and 1 more")
    result = rig.core.engine.undo(freeze.id)
    assert result.detail == "resumed 3 of 3 processes (the others have ended)"
    assert rig.suspended() == set()


def test_undoing_the_restore_removes_only_unchanged_files(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 100)
    _agent, _shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    rig.feed()
    machine.write_file(paths[0], by=EXPLORER, data=b"edited since")
    [restore] = [r for r in rig.core.engine.in_effect() if r.action == "restore_agent_files"]
    result = rig.core.engine.undo(restore.id)
    assert result.detail == "removed 99 files put back; 1 changed since, left as they are"
    assert [p for p in paths if machine.file_exists(p)] == [paths[0]]


def test_files_are_not_put_back_through_a_link(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 100)
    _agent, _shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    machine.make_link(f"{SHOP}\\src")  # the folder became a junction to somewhere else
    rig.feed()
    restores = [a for a in rig.records("action") if a.get("action") == "restore_agent_files"]
    assert restores[0]["phase"] == "refused"
    assert not any(machine.file_exists(p) for p in paths)


def test_without_a_copy_the_restore_is_refused_and_says_why(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    try:
        machine = rig.machine
        paths = _files(machine, "C:\\Users\\me", 100)  # an agent started in the whole profile
        agent = machine.start_process(AIDER, folder="C:\\Users\\me")
        rig.feed()
        for path in paths:
            machine.delete_file(path, by=agent.pid)
        rig.feed()
        [refused] = [a for a in rig.records("action") if a.get("action") == "restore_agent_files"]
        assert "too broad to copy" in refused["error"]
        assert agent.pid in rig.suspended()
    finally:
        rig.log.close()


def test_the_default_policy_copies_nothing_and_acts_on_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path, policy=None)
    try:
        machine = rig.machine
        paths = _files(machine, SHOP, 200)
        _agent, _shell, script = _agent_tree(rig)
        for path in paths:
            machine.delete_file(path, by=script.pid)
        rig.feed()
        assert rig.alerts() == ["PRH-WIN-013", "PRH-WIN-013"]
        assert machine.actions() == []
        status = rig.core.status()["agents"]
        assert status["copies_folders"] is False
        assert status["trees"][0]["deleted"] == 200
        assert status["trees"][0]["processes"] == 3
    finally:
        rig.log.close()


def test_without_attribution_the_tree_actions_are_refused(tmp_path: Path) -> None:
    machine = FakeOS()
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=KEY, fsync=False) as log:
        policy = _policy(ENFORCE)
        now = machine.now()
        alert = Alert(
            detector_id="PRH-WIN-013",
            title="t",
            severity=Severity.HIGH,
            event_ids=["e"],
            entities={f"extra.{ROOT_FIELD}": "1000@2026-10-24T08:00:00+00:00"},
            first_seen=now,
            last_seen=now,
            explanation="x",
        )
        engine = ResponseEngine(machine, log, policy)
        handled = engine.handle(Response(alert, decide(alert, policy)))
        assert [r.status for r in handled.results] == [Status.REFUSED, Status.REFUSED]
        assert "attribution is off" in handled.results[0].detail
        assert Action.SUSPEND_AGENT_TREE in decide(alert, policy).actions


def test_in_ask_mode_a_burst_is_proposed_once(tmp_path: Path) -> None:
    rig = Rig(tmp_path, policy=ENFORCE.replace("mode: enforce", "mode: ask"))
    try:
        machine = rig.machine
        paths = _files(machine, SHOP, 500)
        _agent, _shell, script = _agent_tree(rig)
        for path in paths:
            machine.delete_file(path, by=script.pid)
        rig.feed()
        assert rig.alerts() == ["PRH-WIN-013"] * 5
        proposed = sorted(p.action.value for p in rig.core.engine.proposals.values())
        assert proposed == ["restore_agent_files", "suspend_agent_tree"]
        assert rig.suspended() == set()
    finally:
        rig.log.close()


def test_the_service_finds_running_agents_on_its_first_tick(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    try:
        agent = rig.machine.start_process(AIDER, folder=SHOP)
        rig.machine.take_events()  # started while the service was down
        rig.core.start()
        assert agent.pid not in rig.attribution.members
        rig.core.tick()
        rig.core.wait_for_processes(10)
        assert agent.pid in rig.attribution.members
    finally:
        rig.log.close()


def test_a_link_appearing_after_the_check_is_not_followed(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 100)
    _agent, _shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    machine.make_link(f"{SHOP}\\src")
    monkeypatch.setattr(machine, "crosses_link", lambda _root, _path: False)  # the check missed it
    rig.feed()
    restores = [a for a in rig.records("action") if a.get("action") == "restore_agent_files"]
    assert restores[0]["phase"] == "intent"
    assert not any(machine.file_exists(p) for p in paths)
    refused = [c for c in machine.calls if c.name == "copy_into"]
    assert len(refused) == 100


def test_deletes_reported_late_are_put_back_once_the_tree_is_frozen(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 160)
    agent, _shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    events = machine.take_events()
    rig.core.feed(events[:110])  # the first alert freezes the tree and restores 110 files
    assert agent.pid in rig.suspended()
    assert sum(machine.file_exists(p) for p in paths) == 110
    rig.core.feed(events[110:])  # 50 more, reported late: too few for another alert
    assert rig.alerts() == ["PRH-WIN-013"]
    assert all(machine.file_exists(p) for p in paths)
    restores = [
        a
        for a in rig.records("action")
        if a.get("action") == "restore_agent_files" and a.get("phase") == "intent"
    ]
    assert [r["target"] for r in restores] == [
        f"110 files back into {SHOP}",
        f"50 files back into {SHOP}",
    ]


def test_late_deletes_of_a_resumed_tree_wait_for_their_own_alert(rig: Rig) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 160)
    _agent, _shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    events = machine.take_events()
    rig.core.feed(events[:110])
    [freeze] = [r for r in rig.core.engine.in_effect() if r.action == "suspend_agent_tree"]
    rig.core.engine.undo(freeze.id)  # you let the agent go on
    rig.core.feed(events[110:])
    assert sum(machine.file_exists(p) for p in paths) == 110


def test_undoing_a_restore_leaves_files_behind_a_link(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine = rig.machine
    paths = _files(machine, SHOP, 100)
    _agent, _shell, script = _agent_tree(rig)
    for path in paths:
        machine.delete_file(path, by=script.pid)
    rig.feed()
    [restore] = [r for r in rig.core.engine.in_effect() if r.action == "restore_agent_files"]
    machine.make_link(f"{SHOP}\\src")
    # The first check misses the link; the removal, which checks again, refuses.
    monkeypatch.setattr(machine, "crosses_link", lambda _root, _path: False)
    result = rig.core.engine.undo(restore.id)
    assert result.detail == "removed 0 files put back; 100 now behind a link, left as they are"
    assert all(machine.file_exists(p) for p in paths)
