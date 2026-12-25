# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Blocking one program on Linux (step 92b): made-up groups, processes and firewall."""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.os import Direction, FirewallRule, NotPermittedError, OSActionError
from prohori.endpoint.os import linux as x
from prohori.endpoint.os.cages import SHARED, Cages, cage_of, rule_text
from prohori.endpoint.os.local import Completed
from prohori.endpoint.sensors.linux import LinuxEventSource

LATER = datetime.now(UTC) + timedelta(hours=1)
FETCH, OTHER = "/opt/fetch", "/opt/other"
HOME = "/user.slice/app.scope"


@dataclass
class Kernel:
    """Groups that behave like the kernel's: a process written into one leaves the one before."""

    root: Path
    programs: dict[int, str] = field(default_factory=dict)
    ran: list[list[str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.groups = self.root / "sys/fs/cgroup"
        (self.groups / HOME.lstrip("/")).mkdir(parents=True)
        (self.groups / "cgroup.controllers").write_text("cpu io")

    def start(self, pid: int, program: str, group: str = HOME) -> None:
        self.programs[pid] = program
        folder = self.root / f"proc/{pid}"
        folder.mkdir(parents=True)
        (folder / "cgroup").write_text(f"1:name=x:/old\n0::{group}\n")

    def cages(self) -> Cages:
        made = Cages(
            self.ran.append,
            lambda: list(self.programs.items()),
            lambda pid: [("192.0.2.1", pid, "198.51.100.9", 443), ("2001:db8::1", 5, "::2", 6)],
            lambda: frozenset({99}),
            self.root,
        )
        made._write = self.write  # type: ignore[method-assign]
        return made

    def write(self, group: Path, pid: int) -> bool:
        if not group.is_dir() or pid not in self.programs:
            return False
        for file in self.groups.rglob("cgroup.procs"):
            left = [line for line in file.read_text().split() if line != str(pid)]
            file.write_text("\n".join(left))
            if not left:
                file.unlink()  # so that the made-up group can be taken away like a real one
        members = group / "cgroup.procs"
        text = members.read_text() if members.exists() else ""
        members.write_text(f"{text}\n{pid}")
        name = "/" + group.relative_to(self.groups).as_posix()
        (self.root / f"proc/{pid}/cgroup").write_text(f"0::{'/' if name == '/.' else name}\n")
        return True

    def group(self, pid: int) -> str:
        return (self.root / f"proc/{pid}/cgroup").read_text().rpartition("0::")[2].strip()


@pytest.fixture
def kernel(tmp_path: Path) -> Kernel:
    made = Kernel(tmp_path)
    made.start(10, FETCH)
    made.start(11, FETCH)
    made.start(12, OTHER)
    made.start(99, FETCH)  # Prohori itself, were it the same program
    return made


def test_a_program_goes_in_and_comes_back(kernel: Kernel) -> None:
    cages = kernel.cages()
    name = cages.make(FETCH)
    assert name == cage_of(FETCH) != cage_of(OTHER)
    assert cages.fill(FETCH) == 2
    assert [kernel.group(p) for p in (10, 11, 12, 99)] == [f"/{name}", f"/{name}", HOME, HOME]
    assert cages.cages() == [name]
    ended = [" ".join(args[-4:]) for args in kernel.ran]
    assert "src 192.0.2.1:10 dst 198.51.100.9:443" in ended
    assert "src [2001:db8::1]:5 dst [::2]:6" in ended
    cages.open(FETCH)
    assert [kernel.group(p) for p in (10, 11, 12)] == [HOME] * 3
    assert cages.cages() == []


def test_a_program_that_is_started_again_is_held(kernel: Kernel) -> None:
    kernel.cages().make(FETCH)
    kernel.start(13, FETCH)
    # Another run of the service, which remembers nothing.
    cages = kernel.cages()
    assert cages.hold(13, FETCH)
    assert not cages.hold(12, OTHER)
    assert not cages.hold(12, None)
    assert kernel.group(13) == f"/{cage_of(FETCH)}"
    # Where it came from is known to the first run only: it goes to the topmost group.
    kernel.cages().open(cage_of(FETCH))
    assert kernel.group(13) == "/"


def test_a_group_that_is_gone(kernel: Kernel) -> None:
    kernel.start(14, FETCH, "/user.slice/gone.scope")
    kernel.start(15, FETCH, "/../../etc")
    cages = kernel.cages()
    cages.make(FETCH)
    cages.fill(FETCH)
    cages.open(FETCH)
    assert (kernel.group(14), kernel.group(15)) == ("/", "/")


def test_what_is_refused(kernel: Kernel) -> None:
    cages = kernel.cages()
    for shared in ("/usr/bin/python3.12", "/bin/bash", "/usr/bin/node", "/usr/lib/../bin/sh"):
        if SHARED.match(shared):
            with pytest.raises(NotPermittedError, match="freeze"):
                cages.make(shared)
    assert not SHARED.match("/home/amina/bin/python3")
    assert not SHARED.match("/usr/bin/curl")
    (kernel.groups / "cgroup.controllers").unlink()
    with pytest.raises(OSActionError, match="freeze"):
        cages.make(FETCH)


def test_the_words_for_the_firewall() -> None:
    cage = cage_of(FETCH)
    text = rule_text("prohori", "output", -10, cage, "Prohori act-1 outbound|2026|x", outbound=True)
    assert f'socket cgroupv2 level 1 "{cage}" oifname != "lo" drop' in text
    assert len(text.splitlines()) == 3
    for name, comment in (("x", "ok"), (cage, 'a" ; flush ruleset ; "'), (cage, "a\nb")):
        with pytest.raises(OSActionError):
            rule_text("prohori", "output", -10, name, comment, outbound=True)


class Nft:
    """Reads the few words of :func:`rule_text`, and lists rules as ``nft -j`` does."""

    def __init__(self) -> None:
        self.rules: list[dict[str, Any]] = []
        self.answer: Completed | None = None

    def __call__(self, args: list[str], *, stdin: str | None = None) -> Completed:
        if args[0] != x.NFT:
            return Completed(0, "", "")
        if self.answer is not None and "list" not in args:
            return self.answer
        if "list" in args:
            if not self.rules:
                return Completed(1, "", "Error: No such file or directory")
            listed = [{"rule": rule} for rule in self.rules]
            return Completed(0, json.dumps({"nftables": listed}), "")
        if "-j" in args:
            for command in json.loads(stdin or "")["nftables"]:
                gone = command["delete"]
                handle = gone.get("rule", {}).get("handle")
                self.rules = [r for r in self.rules if "rule" in gone and r["handle"] != handle]
            return Completed(0, "", "")
        found = re.search(r'add rule inet prohori (\w+) .* comment "([^"]+)"', stdin or "")
        assert found
        self.rules.append(
            {
                "table": x.TABLE,
                "chain": found[1],
                "handle": len(self.rules) + 3,
                "comment": found[2],
                "expr": [{"match": {"left": {"socket": {"key": "cgroupv2"}}}}, {"drop": None}],
            }
        )
        return Completed(0, "", "")


def computer(kernel: Kernel, nft: Nft) -> x.LinuxOS:
    pc = x.LinuxOS(runner=nft, processes=object(), root=kernel.root)
    pc.cages = kernel.cages()
    return pc


def block(name: str, program: str, direction: Direction = Direction.OUTBOUND) -> FirewallRule:
    return FirewallRule(name, direction, LATER, program=program)


def test_a_block_from_beginning_to_end(kernel: Kernel) -> None:
    pc = computer(kernel, Nft())
    pc.add_firewall_rule(block("act-1 outbound", FETCH))
    pc.add_firewall_rule(block("act-1 inbound", FETCH, Direction.INBOUND))
    pc.add_firewall_rule(block("act-2 outbound", OTHER))
    assert [(r.name, r.program, r.remote_address) for r in pc.firewall_rules()] == [
        ("act-1 inbound", cage_of(FETCH), None),
        ("act-1 outbound", cage_of(FETCH), None),
        ("act-2 outbound", cage_of(OTHER), None),
    ]
    with pytest.raises(NotPermittedError, match="exists"):
        pc.add_firewall_rule(block("act-2 outbound", OTHER))
    pc.remove_firewall_rule("act-1 outbound")
    assert kernel.group(10) == f"/{cage_of(FETCH)}", "the other direction is still blocked"
    pc.remove_firewall_rule("act-1 inbound")
    assert kernel.group(10) == HOME
    assert kernel.group(12) == f"/{cage_of(OTHER)}"
    pc.remove_firewall_rule("act-2 outbound")
    assert pc.cages.cages() == []


def test_a_firewall_that_cannot_do_it_leaves_nothing_behind(kernel: Kernel) -> None:
    nft = Nft()
    nft.answer = Completed(1, "", "Error: Could not process rule: No such file or directory")
    pc = computer(kernel, nft)
    with pytest.raises(OSActionError, match="freeze it instead"):
        pc.add_firewall_rule(block("act-1 outbound", FETCH))
    assert pc.cages.cages() == []
    assert kernel.group(10) == HOME
    with pytest.raises(NotPermittedError, match="every address"):
        pc.add_firewall_rule(FirewallRule("n", Direction.OUTBOUND, LATER, FETCH, "203.0.113.9"))


def test_the_sensor_tells_of_each_start(monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori.endpoint.sensors import linux as sensors
    from prohori.endpoint.sensors.poller import ProcessInfo

    told: list[tuple[int, str | None]] = []
    known = {7: ProcessInfo(7, 1.0, "x", FETCH)}
    monkeypatch.setattr(sensors, "read_process", known.get)
    source = LinuxEventSource(lambda: LATER, lambda pid, program: told.append((pid, program)))
    assert source._read_new(7) is not None
    assert source._read_new(8) is None
    assert told == [(7, FETCH)]
