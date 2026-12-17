# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Firewall rules for agents in the ``allowlist`` network mode (step 53d): the address ranges,
the resolver, and the rules through the service on FakeOS: added while the agent runs, renewed,
removed when it ends, released, never for runtime-hosted agents.

Addresses are documentation ranges; nothing here resolves a real name.
"""

import sys
import threading
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.attribution import Attribution
from prohori.endpoint.attribution.firewall import (
    RANGES_PER_RULE,
    RULE_PREFIX,
    Resolver,
    complement,
    resolve_name,
)
from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import Direction, FakeOS, FirewallRule, OSActionError
from prohori.endpoint.response.actions import NOT_LOOPBACK
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient
from prohori.endpoint.service.core import ServiceCore

KEY = MemoryKeyStore(b"a" * 32)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True, pid=4401)
CODEX = "C:\\Users\\me\\AppData\\Roaming\\npm\\codex.exe"
NODE = "C:\\Program Files\\nodejs\\node.exe"
SHOP = "C:\\Users\\me\\shop"
ALLOWLIST = """version: 1
guard:
  network:
    builtin_hosts: false
    allow: [192.0.2.10]
    agents:
      - agent: codex
        mode: allowlist
        allow: [api.example]
"""
ANSWERS = {"api.example": ["198.51.100.20", "2001:db8::20"], "192.0.2.10": ["192.0.2.10"]}


class Rig:
    def __init__(self, folder: Path, policy: str = ALLOWLIST) -> None:
        self.machine = FakeOS()
        self.folder = folder
        self.policy_file = folder / "policy.yml"
        self.policy_file.write_text(policy, encoding="utf-8")
        self.log = AuditLog(folder / "audit", clock=self.machine.now, keys=KEY, fsync=False)
        self.answers = dict(ANSWERS)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.policy_file,
            heartbeat_interval=timedelta(minutes=1),
            attribution=Attribution(self.machine),
        )
        assert self.core.agent_firewall is not None
        self.firewall = self.core.agent_firewall
        self.firewall.inline = True
        self.firewall.resolver = Resolver(lambda h: list(self.answers.get(h, [])), inline=True)
        self.core.start()
        self.core.tick()
        self.core.wait_for_processes(10)

    def step(self, seconds: float = 6) -> None:
        self.core.feed(self.machine.take_events())
        self.machine.advance(seconds)
        self.core.tick()

    def rules(self) -> list[FirewallRule]:
        return [r for r in self.machine.firewall_rules() if r.name.startswith(RULE_PREFIX)]

    def records(self) -> list[dict[str, Any]]:
        return [
            r["data"] for r in read_records(self.folder / "audit") if r["kind"] == "agent_network"
        ]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path)
    yield made
    made.log.close()


# ---------------------------------------------------------------- ranges and names


def test_the_complement_of_nothing_is_everything_but_loopback() -> None:
    assert ",".join(complement([])) == NOT_LOOPBACK


def test_the_complement_leaves_out_the_addresses() -> None:
    ranges = complement(["192.0.2.10", "198.51.100.20", "2001:db8::20", "not an address"])
    assert ranges[:4] == [
        "0.0.0.0-126.255.255.255",
        "128.0.0.0-192.0.2.9",
        "192.0.2.11-198.51.100.19",
        "198.51.100.21-255.255.255.255",
    ]
    assert ranges[4:] == [
        "::",
        "::2-2001:db8::1f",
        "2001:db8::21-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    ]
    assert complement(["0.0.0.0", "255.255.255.255"])[:2] == [  # noqa: S104 - an address, not a bind
        "0.0.0.1-126.255.255.255",
        "128.0.0.0-255.255.255.254",
    ]
    assert "128.0.0.1" in complement(["128.0.0.0", "128.0.0.2"])


def test_names_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    assert resolve_name("192.0.2.1") == ["192.0.2.1"]

    def found(host: str, *_args: Any, **_kwargs: Any) -> list[Any]:
        if host == "bad.example":
            raise OSError("no such name")
        return [(2, 1, 6, "", ("198.51.100.1", 0)), (23, 1, 6, "", ("fe80::1%3", 0, 0, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", found)
    assert resolve_name("ok.example") == ["198.51.100.1", "fe80::1"]
    assert resolve_name("bad.example") == []


def test_the_resolver_works_in_the_background() -> None:
    release = threading.Event()

    def slow(host: str) -> list[str]:
        release.wait(5)
        return ["198.51.100.30"]

    from datetime import UTC, datetime

    now = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
    resolver = Resolver(slow)
    assert resolver.addresses(["slow.example", "*.wild.example"], now) is None
    assert resolver.addresses(["slow.example"], now) is None  # one worker at a time
    release.set()
    assert resolver._worker is not None
    resolver._worker.join(5)
    assert resolver.addresses(["slow.example", "*.wild.example"], now) == {
        "slow.example": ["198.51.100.30"]
    }


# ---------------------------------------------------------------- through the service


def test_an_agent_in_allowlist_mode_gets_rules_while_it_runs(rig: Rig) -> None:
    agent = rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    rules = rig.rules()
    assert len(rules) == 1
    rule = rules[0]
    assert rule.program == CODEX
    assert rule.direction is Direction.OUTBOUND
    blocked = (rule.remote_address or "").split(",")
    assert "192.0.2.11-198.51.100.19" in blocked  # the two allowed addresses are left out
    assert "198.51.100.21-255.255.255.255" in blocked
    added = rig.records()[-1]
    assert added["phase"] == "added"
    assert added["addresses"] == 3
    # a second session of the same program shares the rules
    second = rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    assert len(rig.rules()) == 1
    rig.machine.end_process(agent.pid)
    rig.machine.end_process(second.pid)
    rig.step()
    assert rig.rules() == []
    assert rig.records()[-1]["phase"] == "removed"


def test_rules_are_renewed_and_follow_new_addresses(rig: Rig) -> None:
    rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    first = rig.rules()[0]
    rig.step(21 * 60)  # within ten minutes of expiry
    renewed = rig.rules()[0]
    assert renewed.expires > first.expires
    assert rig.records()[-1]["phase"] == "renewed"
    rig.answers["api.example"] = ["198.51.100.99"]
    rig.step(11 * 60)  # resolved again
    assert "198.51.100.100-255.255.255.255" in (rig.rules()[0].remote_address or "")


def test_agents_under_a_runtime_get_no_rule_and_say_why(rig: Rig) -> None:
    rig.machine.start_process(
        NODE, folder=SHOP, command_line="node C:\\npm\\node_modules\\@openai\\codex\\bin\\codex.js"
    )
    rig.step()
    rig.step()
    assert rig.rules() == []
    reasons = [r for r in rig.records() if r["phase"] == "not_limited"]
    assert len(reasons) == 1  # said once
    assert "every node program" in reasons[0]["reason"]
    assert rig.firewall.status()["not_limited"][0]["agent"] == "codex"


def test_a_system_program_is_never_limited(rig: Rig) -> None:
    rig.machine.start_process("C:\\Windows\\System32\\codex.exe", folder=SHOP, command_line="x")
    rig.step()
    assert rig.rules() == []
    assert rig.records()[-1]["phase"] == "not_limited"


def test_other_modes_add_nothing(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "version: 1\n")
    try:
        rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
        rig.step()
        assert rig.rules() == []
        assert rig.records() == []
    finally:
        rig.log.close()


def test_release_pauses_the_rules_until_the_policy_is_loaded_again(rig: Rig) -> None:
    rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    assert rig.rules()
    client = LoopbackClient(rig.core.handle, ADMIN)
    assert client.send("release_all").ok
    assert rig.rules() == []
    rig.step()
    assert rig.rules() == []
    assert rig.firewall.status()["released"] is True
    assert client.send("reload_policy").ok
    rig.step()
    assert rig.rules()


def test_rules_go_when_the_service_stops_and_leftovers_at_start(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    try:
        rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
        rig.step()
        assert rig.rules()
        rig.core.on_stop("test")
        assert rig.rules() == []
        # a rule left behind by an earlier run is removed at the first sync
        leftover = FirewallRule(
            f"{RULE_PREFIX}codex 00000000 1",
            Direction.OUTBOUND,
            rig.machine.now() + timedelta(minutes=5),
            program=CODEX,
            remote_address="198.51.100.1",
        )
        rig.machine.add_firewall_rule(leftover)
        rig.firewall._swept = False
        rig.firewall.limits.clear()
        rig.step()
        assert leftover.name not in {r.name for r in rig.rules()}
    finally:
        rig.log.close()


def test_many_addresses_are_split_across_rules(tmp_path: Path) -> None:
    # every other address, so each leaves a gap of its own
    many = [f"192.0.2.{n}" for n in range(1, 255, 2)] + [
        f"198.51.100.{n}" for n in range(1, 255, 2)
    ]
    rig = Rig(
        tmp_path,
        ALLOWLIST.replace("allow: [api.example]", f"allow: [{', '.join(many)}]"),
    )
    rig.answers.update({address: [address] for address in many})
    try:
        rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
        rig.step()
        ranges = sum(len((r.remote_address or "").split(",")) for r in rig.rules())
        assert len(rig.rules()) == -(-ranges // RANGES_PER_RULE) >= 2
    finally:
        rig.log.close()


def test_a_failed_rule_is_recorded_and_nothing_half_done_stays(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(rule: FirewallRule) -> None:
        raise OSActionError("the firewall refused")

    monkeypatch.setattr(rig.machine, "add_firewall_rule", refuse)
    rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    assert rig.rules() == []
    assert rig.records()[-1]["phase"] == "failed"


def test_names_not_resolved_yet_wait(rig: Rig) -> None:
    rig.firewall.resolver = Resolver(lambda h: [], inline=False)
    rig.firewall.resolver._start = lambda hosts, now: None  # type: ignore[method-assign]
    rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    assert rig.rules() == []  # placed once every name is resolved


def test_the_status_lists_the_rules(rig: Rig) -> None:
    rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    client = LoopbackClient(rig.core.handle, ADMIN)
    answer = client.send("status")
    assert answer.ok
    firewall = answer.result["agents"]["firewall"]
    assert firewall["limited"][0]["program"] == CODEX
    assert firewall["limited"][0]["addresses"] == 3


# ---------------------------------------------------------------- review: cost, release, offline


def test_nothing_is_asked_of_the_firewall_without_an_allowlist_agent(tmp_path: Path) -> None:
    rig = Rig(tmp_path, "version: 1\n")
    try:
        rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
        rig.step()
        rig.step()
        rig.core.on_stop("test")
        names = {c.name for c in rig.machine.calls}
        assert not names & {"firewall_rules", "add_firewall_rule", "remove_firewall_rule"}
    finally:
        rig.log.close()


def test_a_release_says_nothing_about_other_agents_and_a_reload_forgets_old_reasons(
    rig: Rig,
) -> None:
    rig.machine.start_process(
        "C:\\Users\\me\\.local\\bin\\aider.exe", folder=SHOP, command_line="aider"
    )  # ask mode
    rig.machine.start_process(
        NODE, folder=SHOP, command_line="node C:\\npm\\node_modules\\@openai\\codex\\bin\\codex.js"
    )
    rig.step()
    client = LoopbackClient(rig.core.handle, ADMIN)
    assert client.send("release_all").ok
    rig.step()
    reasons = [r for r in rig.records() if r["phase"] == "not_limited"]
    assert [r["agent"] for r in reasons] == ["codex"]  # aider is not in the allowlist mode
    assert all("released" not in r["reason"] for r in reasons)
    assert client.send("reload_policy").ok
    assert rig.firewall.status()["not_limited"] == []
    rig.step()
    assert len(rig.firewall.status()["not_limited"]) == 1


def test_reasons_are_kept_per_agent_and_program(tmp_path: Path) -> None:
    policy = ALLOWLIST + "      - agent: gemini\n        mode: allowlist\n"
    rig = Rig(tmp_path, policy)
    try:
        for script in ("@openai\\codex\\bin\\codex.js", "@google\\gemini-cli\\dist\\index.js"):
            rig.machine.start_process(
                NODE, folder=SHOP, command_line=f"node C:\\npm\\node_modules\\{script}"
            )
        rig.step()
        agents = sorted(r["agent"] for r in rig.firewall.status()["not_limited"])
        assert agents == ["codex", "gemini-cli"]
    finally:
        rig.log.close()


def test_renewal_puts_the_new_rules_in_before_the_old_go(rig: Rig) -> None:
    rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
    rig.step()
    rig.machine.calls.clear()
    rig.step(21 * 60)
    changes = [c.name for c in rig.machine.calls if c.name.endswith("_firewall_rule")]
    assert changes == ["add_firewall_rule", "remove_firewall_rule"]
    assert " g2 " in rig.rules()[0].name


def test_the_work_runs_on_a_thread(tmp_path: Path) -> None:
    rig = Rig(tmp_path)
    rig.firewall.inline = False
    try:
        rig.machine.start_process(CODEX, folder=SHOP, command_line="codex")
        rig.step()
        rig.firewall.wait(5)
        assert len(rig.rules()) == 1
        rig.step()  # a second tick while nothing is due starts no second worker
        rig.firewall.wait(5)
    finally:
        rig.log.close()


def test_left_rules_are_removed_without_the_service() -> None:
    from prohori.endpoint.attribution.firewall import remove_left_rules

    machine = FakeOS()
    expires = machine.now() + timedelta(minutes=5)
    for name in (f"{RULE_PREFIX}codex 1 g1 1", f"{RULE_PREFIX}codex 1 g1 2", "Prohori act-1 out"):
        machine.add_firewall_rule(
            FirewallRule(name, Direction.OUTBOUND, expires, remote_address="198.51.100.1")
        )
    assert remove_left_rules(machine) == 2
    assert [r.name for r in machine.firewall_rules()] == ["Prohori act-1 out"]
    if sys.platform == "win32":
        from prohori.endpoint.service.installer import _agent_rules_removed

        assert _agent_rules_removed(machine) == []
        machine.add_firewall_rule(
            FirewallRule(
                f"{RULE_PREFIX}x", Direction.OUTBOUND, expires, remote_address="198.51.100.1"
            )
        )
        assert _agent_rules_removed(machine)[0]["detail"] == "removed 1 agent rules"


def test_the_built_in_wildcards_stand_for_known_names() -> None:
    from datetime import UTC, datetime

    asked: list[str] = []

    def answer(host: str) -> list[str]:
        asked.append(host)
        return ["198.51.100.1"]

    resolver = Resolver(answer, inline=True)
    now = datetime(2026, 12, 18, 9, 0, tzinfo=UTC)
    found = resolver.addresses(["*.github.com", "*.other.example"], now)
    assert found is not None
    assert set(found) == {"api.github.com", "codeload.github.com", "uploads.github.com"}
