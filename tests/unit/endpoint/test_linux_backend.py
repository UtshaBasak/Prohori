# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Linux backend with every part that would reach the real machine replaced: a made-up ``nft``,
``/proc`` and ``/sys``. The file actions run on real files in a temporary folder, on Linux and macOS
only. ``tests_live_linux/`` tries the rest on GitHub's Ubuntu machines (R8)."""

import json
import os
import stat
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.os import (
    Direction,
    FirewallRule,
    NotPermittedError,
    OperatingSystem,
    OSActionError,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessRef,
    RegistryData,
)
from prohori.endpoint.os import linux as x
from prohori.endpoint.os.local import Completed, RealMachineBlockedError
from prohori.endpoint.response import NOT_LOOPBACK

LATER = datetime.now(UTC) + timedelta(hours=1)
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX files")
linux_only = pytest.mark.skipif(sys.platform != "linux", reason="needs Linux' file notes")


@dataclass
class FakeNft:
    """Keeps the rules it is given and lists them the way ``nft -j`` does."""

    rules: list[dict[str, Any]] = field(default_factory=list)
    table: bool = False
    calls: list[tuple[list[str], str | None]] = field(default_factory=list)
    error: str | None = None
    missing: bool = False

    def __call__(self, args: list[str], *, stdin: str | None = None) -> Completed:
        self.calls.append((args, stdin))
        if self.missing:
            raise FileNotFoundError(args[0])
        if self.error is not None:
            return Completed(1, "", self.error)
        if "list" in args:
            if not self.table:
                return Completed(1, "", "Error: No such file or directory\nlist table inet prohori")
            listed = [{"metainfo": {"version": "1.1"}}, *({"rule": r} for r in self.rules)]
            return Completed(0, json.dumps({"nftables": listed}), "")
        for command in json.loads(stdin or "{}").get("nftables", []):
            self._run(command)
        return Completed(0, "", "")

    def _run(self, command: dict[str, Any]) -> None:
        if "table" in command.get("add", {}):
            self.table = True
        if "rule" in command.get("add", {}):
            handle = 1 + max((r["handle"] for r in self.rules), default=3)
            self.rules.append({**command["add"]["rule"], "handle": handle})
        if "table" in command.get("delete", {}):
            self.table, self.rules = False, []
        if "rule" in command.get("delete", {}):
            handle = command["delete"]["rule"]["handle"]
            self.rules = [r for r in self.rules if r["handle"] != handle]


class _GoneError(Exception):
    pass


@dataclass
class FakeProc:
    pid: int
    parent: int = 1000
    called: str = "helper"
    started: float = 1_000_000.0
    nice_value: int = 0
    log: list[str] = field(default_factory=list)

    def create_time(self) -> float:
        return self.started

    def ppid(self) -> int:
        return self.parent

    def name(self) -> str:
        return self.called

    def suspend(self) -> None:
        self.log.append("suspend")

    def nice(self, value: int) -> None:
        self.nice_value = value


class FakePs:
    NoSuchProcess = type("NoSuchProcess", (_GoneError,), {})
    AccessDenied = type("AccessDenied", (_GoneError,), {})
    ZombieProcess = type("ZombieProcess", (_GoneError,), {})

    def __init__(self, *procs: FakeProc) -> None:
        self.table = {p.pid: p for p in procs}

    def Process(self, pid: int) -> FakeProc:  # noqa: N802 - psutil's name
        if pid not in self.table:
            raise self.NoSuchProcess(pid)
        return self.table[pid]


def machine(
    nft: FakeNft | None = None, ps: FakePs | None = None, root: Path | None = None
) -> x.LinuxOS:
    return x.LinuxOS(
        runner=nft or FakeNft(), processes=ps or FakePs(), root=root or Path("nowhere")
    )


def ref(proc: FakeProc, seconds: float = 0) -> ProcessRef:
    return ProcessRef(proc.pid, datetime.fromtimestamp(proc.started + seconds, UTC))


def rule(name: str = "Prohori act-1 outbound", address: str = "203.0.113.9") -> FirewallRule:
    return FirewallRule(name, Direction.OUTBOUND, LATER, remote_address=address)


def test_the_real_machine_is_out_of_reach_of_tests() -> None:
    with pytest.raises(RealMachineBlockedError):
        x.LinuxOS()
    assert isinstance(machine(), OperatingSystem)


# ---------------------------------------------------------------------- processes


def test_a_process_is_frozen_only_if_it_is_the_same() -> None:
    proc = FakeProc(4242)
    pc = machine(ps=FakePs(proc))
    pc.suspend_process(ref(proc, 1))  # the clock was corrected by a second
    assert proc.log == ["suspend"]
    with pytest.raises(ProcessChangedError):
        pc.suspend_process(ref(proc, 60))


def test_linux_itself_is_never_touched() -> None:
    kernel = FakeProc(77, parent=2, called="kworker/0:1")
    pc = machine(ps=FakePs(FakeProc(1), FakeProc(2, 0, "kthreadd"), kernel))
    for proc in pc.ps.table.values():
        with pytest.raises(NotPermittedError):
            pc.suspend_process(ref(proc))
        assert proc.log == []


def test_in_a_container_process_2_is_an_ordinary_one() -> None:
    child = FakeProc(77, parent=2)
    machine(ps=FakePs(FakeProc(2, 1, "bash"), child)).suspend_process(ref(child))
    assert child.log == ["suspend"]


def test_priorities_there_and_back() -> None:
    proc = FakeProc(50)
    pc = machine(ps=FakePs(proc))
    for priority in Priority:
        pc.set_priority(ref(proc), priority)
        assert pc.priority_from(proc.nice_value) is priority
    assert pc.priority_from(-20) is Priority.HIGH
    assert pc.priority_from(5) is Priority.BELOW_NORMAL
    assert pc.join_command(["/tmp/a b", "x"]) == "'/tmp/a b' x"  # noqa: S108 - a made-up path


# ---------------------------------------------------------------------- firewall


def test_a_rule_there_and_back() -> None:
    nft = FakeNft()
    pc = machine(nft)
    assert pc.firewall_rules() == []
    pc.add_firewall_rule(rule())
    pc.add_firewall_rule(rule("other", "198.51.100.0/24,2001:db8::1"))
    assert pc.firewall_rules() == [
        rule(),
        rule("other", "198.51.100.0/24,2001:db8::1"),
    ]
    assert len(nft.rules) == 3  # one for each version of IP
    assert pc.firewall_rules("somebody else's") == []
    pc.remove_firewall_rule("other")
    assert [r.name for r in pc.firewall_rules()] == ["Prohori act-1 outbound"]
    pc.remove_firewall_rule("never there")
    pc.remove_firewall_rule("Prohori act-1 outbound")
    assert not nft.table  # the last rule takes the table with it


def test_values_reach_nft_as_data_only() -> None:
    nft = FakeNft()
    name = '"; flush ruleset; #'
    machine(nft).add_firewall_rule(rule(name))
    args, stdin = nft.calls[-1]
    assert args == [x.NFT, "-j", "-f", "-"]
    commands = json.loads(stdin or "")["nftables"]
    assert [next(iter(c)) for c in commands] == ["add"] * 4
    assert commands[-1]["add"]["rule"]["comment"].startswith(name + "|")


def test_isolation_leaves_loopback_alone() -> None:
    commands = x.rule_commands(rule(address=NOT_LOOPBACK))
    rules = [c["add"]["rule"] for c in commands if "rule" in c["add"]]
    assert len(rules) == 2
    for one in rules:
        assert one["expr"][0]["match"] == {
            "op": "!=",
            "left": {"meta": {"key": "oifname"}},
            "right": "lo",
        }
    ranges = rules[0]["expr"][1]["match"]["right"]["set"]
    assert {"range": ["0.0.0.0", "126.255.255.255"]} in ranges  # noqa: S104 - a range to block
    inbound = FirewallRule("in", Direction.INBOUND, LATER, remote_address="203.0.113.9")
    matched = x.rule_commands(inbound)[-1]["add"]["rule"]
    assert matched["chain"] == "input"
    assert matched["expr"][1]["match"]["left"]["payload"]["field"] == "saddr"


@pytest.mark.parametrize(
    "bad",
    [
        FirewallRule("n", Direction.OUTBOUND, LATER, program="/usr/bin/curl"),
        FirewallRule("n", Direction.OUTBOUND, LATER),
        FirewallRule("n", Direction.OUTBOUND, LATER, remote_address="203.0.113.9", group="x"),
        FirewallRule(
            "n", Direction.OUTBOUND, datetime(2020, 1, 1, tzinfo=UTC), None, "203.0.113.9"
        ),
        FirewallRule("n", Direction.OUTBOUND, LATER, remote_address="nonsense"),
        FirewallRule("n", Direction.OUTBOUND, LATER, remote_address="203.0.113.9-::1"),
        FirewallRule("a|b", Direction.OUTBOUND, LATER, remote_address="203.0.113.9"),
        FirewallRule("n" * 200, Direction.OUTBOUND, LATER, remote_address="203.0.113.9"),
    ],
)
def test_rules_that_are_refused(bad: FirewallRule) -> None:
    nft = FakeNft()
    with pytest.raises(OSActionError):
        machine(nft).add_firewall_rule(bad)
    assert not nft.rules


def test_a_name_is_used_once() -> None:
    pc = machine()
    pc.add_firewall_rule(rule())
    with pytest.raises(NotPermittedError, match="exists"):
        pc.add_firewall_rule(rule())


def test_what_nft_complains_about() -> None:
    with pytest.raises(NotPermittedError):
        machine(FakeNft(error="Error: Operation not permitted")).firewall_rules()
    with pytest.raises(OSActionError, match="syntax"):
        machine(FakeNft(error="Error: syntax error")).firewall_rules()
    with pytest.raises(OSActionError, match="not installed"):
        machine(FakeNft(missing=True)).firewall_rules()


def test_a_rule_somebody_wrote_by_hand_counts_as_expired() -> None:
    nft = FakeNft(table=True)
    nft.rules = [{"table": "prohori", "chain": "output", "handle": 9, "expr": [{"drop": None}]}]
    found = machine(nft).firewall_rules()
    assert [r.expires for r in found] == [x.UNKNOWN_EXPIRY]


# ---------------------------------------------------------------------- network, devices, screen


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


def test_the_routers_and_dns_servers(tmp_path: Path) -> None:
    none, router = "0" * 32, "20010db8000000000000000000000001"
    _write(
        tmp_path,
        {
            "proc/net/route": "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
            "eth0\t00000000\t010200C0\t0003\t0\t0\t100\t00000000\n"
            "eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n",
            "proc/net/ipv6_route": f"{none} 00 {none} 00 {router} 00000400 1 0 3 eth0\n"
            f"{none} 00 {none} 00 {none} ffffffff 1 0 200200 lo\n",
            "etc/resolv.conf": "# by hand\nnameserver 127.0.0.53\nsearch example.org\n",
            "run/systemd/resolve/resolv.conf": "nameserver 198.51.100.53\n"
            "nameserver fe80::1%eth0\n",
        },
    )
    assert machine(root=tmp_path).network_essentials() == {
        "192.0.2.1",
        "2001:db8::1",
        "127.0.0.53",
        "198.51.100.53",
        "fe80::1",
    }


def test_routes_that_cannot_be_read_are_an_error(tmp_path: Path) -> None:
    with pytest.raises(OSActionError):  # else the router could be blocked
        machine(root=tmp_path).network_essentials()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no colon in file names")
def test_what_is_plugged_in(tmp_path: Path) -> None:
    usb = "sys/bus/usb/devices"
    _write(
        tmp_path,
        {
            f"{usb}/1-1/idVendor": "046D\n",
            f"{usb}/1-1/idProduct": "c31c\n",
            f"{usb}/1-1/product": "Keyboard K120\n",
            f"{usb}/1-1:1.0/bInterfaceClass": "03\n",
            f"{usb}/1-1:1.0/bInterfaceProtocol": "01\n",
            f"{usb}/1-2/idVendor": "0781\n",
            f"{usb}/1-2/idProduct": "5567\n",
            f"{usb}/1-2:1.0/bInterfaceClass": "08\n",
        },
    )
    keyboard, stick = machine(root=tmp_path).devices()
    assert (keyboard.type, keyboard.vendor_id, keyboard.name) == (
        "keyboard",
        "046d",
        "Keyboard K120",
    )
    assert (stick.type, stick.product_id, stick.name) == ("disk", "5567", None)


def test_no_usb_and_no_registry(tmp_path: Path) -> None:
    pc = machine(root=tmp_path)
    assert pc.devices() == []
    assert pc.registry_read("HKCU\\X\\Y") is None
    assert pc.registry_value("HKCU\\X\\Y") is None
    assert pc.service_start("x") is None
    assert pc.task_enabled("\\x") is None
    pc_calls: list[Callable[[], object]] = [
        lambda: pc.registry_export("HKCU\\X"),
        lambda: pc.registry_put("HKCU\\X\\Y", RegistryData(1, "1")),
        lambda: pc.set_service_start("x", 4),
        lambda: pc.set_task_enabled("\\x", enabled=False),
        lambda: pc.registry_delete("HKCU\\X\\Y"),
    ]
    for call in pc_calls:
        with pytest.raises(PathError):
            call()
    assert pc.expand_path("/home/me/%x%") == "/home/me/%x%"


def test_the_screen_is_locked_through_loginctl() -> None:
    nft = FakeNft()
    machine(nft).lock_screen()
    assert nft.calls == [([x.LOGINCTL, "lock-sessions"], None)]
    with pytest.raises(OSActionError):
        machine(FakeNft(error="no session")).lock_screen()
    with pytest.raises(OSActionError):
        machine(FakeNft(missing=True)).lock_screen()


# ---------------------------------------------------------------------- files


@pytest.fixture
def home(tmp_path: Path) -> Path:
    # macOS' temporary folder lies behind a link
    top = Path(os.path.realpath(tmp_path)) / "home"
    top.mkdir()
    return top


@posix_only
def test_a_file_moves_with_its_times_and_rights(home: Path) -> None:
    source, target = home / "tool.sh", home / "q" / "act-1" / "tool.sh"
    source.write_bytes(b"content")
    source.chmod(0o4755)  # may run as its owner: not kept
    os.utime(source, (1_000, 2_000))
    machine().move_file(str(source), str(target))
    assert not source.exists()
    assert target.read_bytes() == b"content"
    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    assert target.stat().st_mtime == 2_000


@posix_only
def test_nothing_is_overwritten(home: Path) -> None:
    (home / "a").write_text("a")
    (home / "b").write_text("b")
    for act in (machine().move_file, machine().copy_file):
        with pytest.raises(PathError, match="exists"):
            act(str(home / "a"), str(home / "b"))
    assert ((home / "a").read_text(), (home / "b").read_text()) == ("a", "b")


@posix_only
def test_no_link_is_followed_on_either_side(home: Path) -> None:
    system = home / "system"
    system.mkdir()
    (system / "secret").write_text("s")
    (home / "docs").symlink_to(system)
    (home / "alias").symlink_to(system / "secret")
    (home / "mine").write_text("m")
    pc = machine()
    for source, target in (
        ("docs/secret", "out"),
        ("alias", "out"),
        ("mine", "docs/planted"),
        ("mine", "docs/deeper/planted"),
    ):
        with pytest.raises(NotPermittedError):
            pc.move_file(str(home / source), str(home / target))
    assert sorted(p.name for p in system.iterdir()) == ["secret"]
    assert (home / "mine").exists()
    assert not (home / "out").exists()
    with pytest.raises(NotPermittedError):
        pc.set_execute_denied(str(home / "alias"), denied=True)


@posix_only
def test_a_file_with_two_names_is_left_alone(home: Path) -> None:
    (home / "one").write_text("x")
    os.link(home / "one", home / "two")
    with pytest.raises(NotPermittedError, match="single name"):
        machine().move_file(str(home / "one"), str(home / "out"))
    with pytest.raises(NotPermittedError):
        machine().move_file(str(home), str(home.parent / "out"))  # a folder


@posix_only
def test_a_file_swapped_during_the_move_is_not_removed(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = home / "a", home / "b"
    source.write_text("first")
    copy = x._copy_open

    def swap(opened: int, folder: int, name: str) -> None:
        copy(opened, folder, name)
        (home / "new").write_text("second")
        (home / "new").replace(source)

    monkeypatch.setattr(x, "_copy_open", swap)
    with pytest.raises(NotPermittedError, match="replaced"):
        machine().move_file(str(source), str(target))
    assert source.read_text() == "second"
    assert not target.exists()


@posix_only
@pytest.mark.parametrize("path", ["relative", "/a/../b", "/", ""])
def test_only_full_paths(path: str) -> None:
    with pytest.raises(PathError):
        machine().move_file(path, "/nowhere/else")


@posix_only
def test_a_missing_file(home: Path) -> None:
    with pytest.raises(PathError, match="no file"):
        machine().move_file(str(home / "none" / "x"), str(home / "y"))


@linux_only
def test_running_is_denied_and_given_back(home: Path) -> None:
    tool = home / "tool"
    tool.write_text("x")
    tool.chmod(0o750)
    pc = machine()
    pc.set_execute_denied(str(tool), denied=True)
    assert stat.S_IMODE(tool.stat().st_mode) == 0o640
    pc.set_execute_denied(str(tool), denied=False)
    assert stat.S_IMODE(tool.stat().st_mode) == 0o750
    pc.set_execute_denied(str(tool), denied=False)  # nothing noted, nothing changed
    assert stat.S_IMODE(tool.stat().st_mode) == 0o750


@linux_only
def test_a_forged_note_gives_no_more_than_the_right_to_run(home: Path) -> None:
    tool = home / "tool"
    tool.write_text("x")
    tool.chmod(0o640)
    os.setxattr(tool, x.MODE_ATTRIBUTE, str(0o7777).encode())  # type: ignore[attr-defined,unused-ignore]
    machine().set_execute_denied(str(tool), denied=False)
    assert stat.S_IMODE(tool.stat().st_mode) == 0o751
