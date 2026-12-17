# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Agents' process trees outside their project and on the network (step 53c): the tags the
tracker adds, the project folder it works out, and the scenarios through the service on FakeOS:
an agent's script reaching a new host or deleting outside its folder raises one alert, the
user's own programs doing the same raise none, and a policy can freeze the tree.

Paths are made up (``C:\\Users\\me``); hosts are reserved example names and documentation
addresses.
"""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.attribution import Attribution, TreeState, TreeWatch
from prohori.endpoint.attribution.watch import answers, project_of
from prohori.endpoint.audit import AuditLog, read_records
from prohori.endpoint.audit.keys import MemoryKeyStore
from prohori.endpoint.guard.settings import GuardSettings, NetworkRule
from prohori.endpoint.os import FakeOS, ProcessEntry
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service.core import ServiceCore

KEY = MemoryKeyStore(b"a" * 32)
SHOP = "C:\\Users\\me\\shop"
AIDER = "C:\\Users\\me\\.local\\bin\\aider.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
PYTHON = "C:\\Users\\me\\AppData\\Local\\Programs\\Python\\Python313\\python.exe"
EXPLORER_EXE = "C:\\Windows\\explorer.exe"


class Rig:
    """FakeOS, an audit folder and a service core with attribution on."""

    def __init__(self, folder: Path, policy: str = "version: 1\n") -> None:
        self.machine = FakeOS()
        self.folder = folder
        policy_file = folder / "policy.yml"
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
        self.core.tick()
        self.core.wait_for_processes(10)

    def feed(self) -> None:
        self.core.feed(self.machine.take_events())

    def alerts(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "alert"]

    def rules(self) -> list[str]:
        return [a["rule"] for a in self.alerts()]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


def _tree(rig: Rig) -> tuple[ProcessEntry, ProcessEntry]:
    agent = rig.machine.start_process(AIDER, folder=SHOP, command_line=f'"{AIDER}" --yes')
    rig.feed()
    script = rig.machine.start_process(PYTHON, parent=agent.pid, command_line="python send.py")
    rig.feed()
    return agent, script


# ---------------------------------------------------------------- the network


def test_a_script_reaching_a_new_host_raises_one_alert(rig: Rig) -> None:
    _agent, script = _tree(rig)
    rig.machine.resolve("drop.example", by=script.pid, answers=("198.51.100.7",))
    rig.machine.connect("198.51.100.7", 443, by=script.pid)
    rig.machine.resolve("drop.example", by=script.pid, answers=("198.51.100.7",))
    rig.feed()
    alerts = [a for a in rig.alerts() if a["rule"] == "PRH-WIN-016"]
    assert len(alerts) == 1  # the connection is to the name already reported
    assert alerts[0]["entities"]["extra.agent_destination"] == "drop.example"
    assert alerts[0]["entities"]["extra.agent"] == "aider"


def test_listed_hosts_and_the_users_own_programs_raise_nothing(rig: Rig) -> None:
    _agent, script = _tree(rig)
    rig.machine.resolve("pypi.org", by=script.pid, answers=("::ffff:203.0.113.5",))
    rig.machine.connect("203.0.113.5", 443, by=script.pid)  # the address pypi.org gave
    rig.machine.connect("127.0.0.1", 8000, by=script.pid)
    rig.machine.connect("169.254.1.1", 80, by=script.pid)
    rig.machine.connect("224.0.0.251", 5353, by=script.pid)
    rig.machine.resolve("wpad", by=script.pid)
    rig.machine.resolve("1.113.0.203.in-addr.arpa", by=script.pid)
    explorer = rig.machine.start_process(EXPLORER_EXE)
    rig.machine.resolve("drop.example", by=explorer.pid)
    rig.machine.connect("198.51.100.9", 443, by=explorer.pid)
    rig.feed()
    assert "PRH-WIN-016" not in rig.rules()


def test_an_address_never_looked_up_is_judged_by_itself(rig: Rig) -> None:
    _agent, script = _tree(rig)
    rig.machine.connect("198.51.100.20", 4444, by=script.pid)
    rig.machine.connect("198.51.100.20", 4444, by=script.pid)
    rig.feed()
    alerts = [a for a in rig.alerts() if a["rule"] == "PRH-WIN-016"]
    assert [a["entities"]["extra.agent_destination"] for a in alerts] == ["198.51.100.20"]


def test_an_address_another_program_looked_up_takes_its_name(rig: Rig) -> None:
    explorer = rig.machine.start_process(EXPLORER_EXE)
    rig.machine.resolve("github.com", by=explorer.pid, answers=("203.0.113.40",))
    rig.feed()
    _agent, script = _tree(rig)
    rig.machine.connect("203.0.113.40", 443, by=script.pid)
    rig.feed()
    assert "PRH-WIN-016" not in rig.rules()


def test_open_mode_tags_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "version: 1\nguard:\n  network:\n    mode: open\n")
    try:
        _agent, script = _tree(rig)
        rig.machine.resolve("drop.example", by=script.pid)
        rig.feed()
        assert "PRH-WIN-016" not in rig.rules()
    finally:
        rig.log.close()


def test_a_policy_freezes_the_tree_on_a_new_host(tmp_path: Path) -> None:
    policy = """version: 1
mode: enforce
guard:
  network:
    allow: [docs.example]
playbooks:
  - id: agent-new-host
    when: {rule: PRH-WIN-016}
    do: [suspend_agent_tree]
    mode: enforce
"""
    rig = Rig(tmp_path, policy)
    try:
        agent, script = _tree(rig)
        rig.machine.resolve("docs.example", by=script.pid)
        rig.feed()
        assert not {p.pid for p in rig.machine.processes() if p.suspended}
        rig.machine.resolve("drop.example", by=script.pid)
        rig.feed()
        suspended = {p.pid for p in rig.machine.processes() if p.suspended}
        assert {agent.pid, script.pid} <= suspended
    finally:
        rig.log.close()


# ---------------------------------------------------------------- the project folder


def test_deleting_outside_the_project_raises_one_alert_per_folder(rig: Rig) -> None:
    explorer = rig.machine.start_process(EXPLORER_EXE)
    for path in (
        "C:\\Users\\me\\Documents\\a.docx",
        "C:\\Users\\me\\Documents\\b.docx",
        "C:\\Users\\me\\Pictures\\c.png",
        f"{SHOP}\\old.txt",
        "C:\\Users\\me\\AppData\\Local\\Temp\\t.tmp",
        "C:\\Users\\me\\.cache\\pip\\x",
    ):
        rig.machine.write_file(path, by=explorer.pid)
    rig.machine.take_events()
    _agent, script = _tree(rig)
    for path in (
        "C:\\Users\\me\\Documents\\a.docx",
        "C:\\Users\\me\\Documents\\b.docx",
        "C:\\Users\\me\\Pictures\\c.png",
        f"{SHOP}\\old.txt",
        "C:\\Users\\me\\AppData\\Local\\Temp\\t.tmp",
        "C:\\Users\\me\\.cache\\pip\\x",
    ):
        rig.machine.delete_file(path, by=script.pid)
    rig.feed()
    alerts = [a for a in rig.alerts() if a["rule"] == "PRH-WIN-015"]
    assert len(alerts) == 2  # Documents once, Pictures once; the project, temp and cache not
    assert {a["entities"]["extra.agent_outside"] for a in alerts} == {"c:\\users\\me\\shop"}


def test_the_users_own_deletes_raise_nothing(rig: Rig) -> None:
    explorer = rig.machine.start_process(EXPLORER_EXE)
    rig.machine.write_file("C:\\Users\\me\\Documents\\a.docx", by=explorer.pid)
    rig.machine.delete_file("C:\\Users\\me\\Documents\\a.docx", by=explorer.pid)
    rig.feed()
    assert "PRH-WIN-015" not in rig.rules()


def test_boundary_off_and_allow_paths(tmp_path: Path) -> None:
    (tmp_path / "off").mkdir()
    (tmp_path / "allowed").mkdir()
    off = Rig(tmp_path / "off", "version: 1\nguard:\n  boundary:\n    mode: off\n")
    allowed = Rig(
        tmp_path / "allowed",
        "version: 1\nguard:\n  boundary:\n    allow_paths: ['~\\Documents', 'D:\\builds']\n",
    )
    try:
        for rig in (off, allowed):
            explorer = rig.machine.start_process(EXPLORER_EXE)
            rig.machine.write_file("C:\\Users\\me\\Documents\\a.docx", by=explorer.pid)
            rig.machine.write_file("D:\\builds\\x.zip", by=explorer.pid)
            rig.machine.take_events()
            _agent, script = _tree(rig)
            rig.machine.delete_file("C:\\Users\\me\\Documents\\a.docx", by=script.pid)
            rig.machine.delete_file("D:\\builds\\x.zip", by=script.pid)
            rig.feed()
            assert "PRH-WIN-015" not in rig.rules()
    finally:
        off.log.close()
        allowed.log.close()


# ---------------------------------------------------------------- the pieces


def test_the_project_is_the_git_work_tree() -> None:
    marks = {"c:\\users\\me\\shop\\.git", "c:\\users\\me\\.git", "d:\\.git"}
    exists = marks.__contains__
    assert project_of("C:\\Users\\me\\shop\\src\\api", exists) == (
        "c:\\users\\me\\shop",
        "c:\\users\\me",
    )
    assert project_of("C:\\Users\\me\\loose\\x", exists) == (
        "c:\\users\\me\\loose\\x",
        "c:\\users\\me",
    )  # the home's .git (dotfiles) is not a project
    assert project_of("D:\\work", exists) == ("d:\\work", None)  # nor a drive's root
    assert project_of(None, exists) == (None, None)


def test_answers_in_query_results() -> None:
    text = "type:  5 edge.example;::ffff:192.0.2.1;2001:db8::1;bogus;;"
    assert answers(text) == ["192.0.2.1", "2001:db8::1"]


def test_per_agent_lists_and_limits() -> None:
    settings = GuardSettings(network_agents=(NetworkRule("aider", None, ("drop.example",)),))
    watch = TreeWatch(settings)
    state = TreeState(project="c:\\users\\me\\shop")
    from prohori.schema import Event

    def lookup(name: str) -> Event:
        return Event.model_validate(
            {
                "timestamp": "2026-12-18T09:00:00Z",
                "log_source": "endpoint",
                "raw": "{}",
                "event": {"action": "dns.query", "category": "dns"},
                "dns": {"question": name},
            }
        )

    assert watch.tags(lookup("drop.example"), "aider", state) == {}
    assert watch.tags(lookup("drop.example"), "codex", TreeState()) == {
        "agent_destination": "drop.example"
    }
    assert watch.tags(lookup("$(bad)"), "aider", state) == {}
    other = Event.model_validate(
        {
            "timestamp": "2026-12-18T09:00:00Z",
            "log_source": "endpoint",
            "raw": "{}",
            "event": {"action": "process.created", "category": "process"},
        }
    )
    assert watch.tags(other, "aider", state) == {}
    watch.lookup(other, state)  # not a lookup: nothing remembered
    assert watch.resolved == {}


def test_a_log_line_cannot_claim_the_tags(rig: Rig) -> None:
    explorer = rig.machine.start_process(EXPLORER_EXE)
    rig.feed()
    from prohori.schema import Event

    forged = Event.model_validate(
        {
            "timestamp": "2026-12-18T09:00:00Z",
            "log_source": "endpoint",
            "raw": "{}",
            "event": {"action": "dns.query", "category": "dns"},
            "process": {"pid": explorer.pid, "name": "explorer.exe"},
            "dns": {"question": "drop.example"},
            "extra": {"agent_destination": "drop.example", "agent_outside": "x"},
        }
    )
    tagged = rig.attribution.observe(forged)
    assert "agent_destination" not in tagged.extra
    assert "agent_outside" not in tagged.extra
