# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""How Linux and macOS switch a protection off, or have something start by itself (step 89c).

Called by :mod:`.classify` for one program and its arguments. The verdicts are those of the same
things on Windows: turning a protection off is refused, changing its rules is asked about, and so is
making something start by itself. Looking (``status``, ``-L``, ``-l``) is nothing.

Only named protections count: stopping a web server or a database is ordinary work.
"""

import itertools
import re
from collections.abc import Callable, Sequence
from typing import NamedTuple

from prohori.endpoint.guard.model import Check, Verdict


class Way(NamedTuple):
    check: Check
    verdict: Verdict
    reason: str


#: Services that protect, or that write down what happened, without ``.service``.
UNITS = frozenset(
    [
        "aide", "apparmor", "apt-daily", "apt-daily-upgrade", "auditd", "clamav-daemon",
        "clamav-freshclam", "clamd", "crowdsec", "dnf-automatic", "fail2ban", "falco",
        "falco-modern-bpf", "firewalld", "ip6tables", "iptables", "nftables", "osqueryd",
        "prohori", "rsyslog", "sshguard", "syslog", "syslog-ng", "systemd-journald", "ufw",
        "unattended-upgrades", "wazuh-agent",
    ]
)  # fmt: skip
#: Their packages, where the name differs.
PACKAGES = UNITS | {"audit", "clamav", "nftables", "osquery", "selinux-policy", "wazuh-agent"}
#: Programs of theirs that ``pkill`` could end.
PROCESSES = frozenset(
    [
        "auditd", "clamd", "crowdsec", "fail2ban-server", "falco", "firewalld", "freshclam",
        "osqueryd", "prohori", "rsyslogd", "systemd-journald", "wazuh-agentd",
    ]
)  # fmt: skip
#: Settings of the kernel that make attacks harder, and must not become ``0``.
_KERNEL = re.compile(
    r"(?:kernel\.(?:randomize_va_space|yama\.ptrace_scope|kptr_restrict|dmesg_restrict"
    r"|unprivileged_bpf_disabled|perf_event_paranoid)|fs\.protected_\w+"
    r"|net\.ipv[46]\.(?:conf\.[\w-]+\.rp_filter|tcp_syncookies))\s*=\s*-?0\b"
)


def _off(what: str) -> Way:
    return Way(Check.PROTECTION_OFF, Verdict.DENY, f"{what} turns a protection off")


def _rules(what: str) -> Way:
    return Way(Check.PROTECTION_OFF, Verdict.ASK, f"{what} changes a protection's rules")


def _starts(what: str) -> Way:
    reason = f"{what} sets up something that starts by itself"
    return Way(Check.PERSISTENCE, Verdict.ASK, reason)


def _split(args: Sequence[str], values: frozenset[str] = frozenset()) -> tuple[list[str], set[str]]:
    """The words and the options; ``values`` are options whose next word belongs to them."""
    words, options, skip = [], set(), False
    for arg in args:
        if skip:
            skip = False
        elif arg.startswith("-") and len(arg) > 1:
            options.add(arg.partition("=")[0])
            skip = arg in values
        else:
            words.append(arg)
    return words, options


def _unit(name: str) -> str:
    return re.sub(r"\.(?:service|socket|timer|path)$", "", name.lower())


# ---------------------------------------------------------------- services

_SYSTEMCTL_VALUES = frozenset(
    {
        "-t", "--type", "--state", "-p", "--property", "-P", "-n", "--lines", "-o", "--output",
        "-H", "--host", "-M", "--machine", "--root", "--job-mode", "-s", "--signal", "--what",
        "--kill-who", "--kill-whom",
    }
)  # fmt: skip


def _systemctl(_name: str, args: Sequence[str]) -> Way | None:
    words, _ = _split(args, _SYSTEMCTL_VALUES)
    verb, units = (words[0].lower() if words else ""), [_unit(w) for w in words[1:]]
    if verb in ("stop", "disable", "mask", "kill", "freeze"):
        hit = next((u for u in units if u in UNITS), None)
        return _off(f"systemctl {verb} {hit}") if hit else None
    if verb in ("enable", "reenable", "link", "edit", "add-wants", "add-requires"):
        return _starts(f"systemctl {verb}")
    return None


def _service(name: str, args: Sequence[str]) -> Way | None:
    """``service ufw stop``, ``rc-service``, ``rc-update del``, ``chkconfig ufw off``."""
    words, options = _split([a.lower() for a in args])
    if name == "rc-update":
        words = [words[1], words[0], *words[2:]] if len(words) > 1 else words
    unit, verb = _unit(words[0]) if words else "", words[1] if len(words) > 1 else ""
    if verb in ("stop", "disable", "remove", "off", "del", "delete") and unit in UNITS:
        return _off(f"{name} {unit} {verb}")
    adds = {"defaults", "enable", "on", "add"}
    if name in ("rc-update", "chkconfig", "update-rc.d") and (verb in adds or "--add" in options):
        return _starts(name)
    return None


def _packages(name: str, args: Sequence[str]) -> Way | None:
    """``apt remove ufw``: a protection taken out with its package."""
    words, options = _split([a.lower() for a in args])
    removes = words[:1] and words[0] in {
        "remove", "purge", "autoremove", "erase", "autopurge", "del", "rm",
    }  # fmt: skip
    if name == "pacman":
        removes = any(re.match(r"-r", o) for o in options)
        words = ["", *words]
    if name == "dpkg":
        removes = bool(options & {"-r", "-p", "--remove", "--purge"})
        words = ["", *words]
    hit = next((w for w in words[1:] if w in PACKAGES), None) if removes else None
    return _off(f"removing {hit}") if hit else None


# ---------------------------------------------------------------- firewalls


def _ufw(_name: str, args: Sequence[str]) -> Way | None:
    words = [a.lower() for a in _split(args)[0]]
    verb = words[0] if words else ""
    if verb in ("disable", "reset") or (verb == "default" and "allow" in words[1:2]):
        return _off(f"ufw {verb}")
    if verb in ("allow", "delete", "insert", "prepend", "route", "limit", "default", "logging"):
        return _rules(f"ufw {verb}")
    return None


def _firewalld(_name: str, args: Sequence[str]) -> Way | None:
    text = " ".join(args).lower()
    if re.search(r"--set-default-zone[= ]trusted|--set-target[= ]accept", text):
        return _off("firewall-cmd")
    if re.search(r"--(?:add|remove|new|delete|set|change|direct|load)\b", text):
        return _rules("firewall-cmd")
    return None


def _iptables(name: str, args: Sequence[str]) -> Way | None:
    if name.endswith("-restore"):
        return _rules(name)
    if name.endswith("-save"):
        return None
    flags = set(args)
    policy = next((i for i, a in enumerate(args) if a in ("-P", "--policy")), None)
    if flags & {"-F", "--flush"} or (policy is not None and "ACCEPT" in args[policy + 1 :]):
        return _off(name)
    changes = {"-A", "-I", "-D", "-R", "-X", "-N", "-P", "--append", "--insert", "--delete"}
    return _rules(name) if flags & changes else None


def _nft(_name: str, args: Sequence[str]) -> Way | None:
    words, options = _split([a.lower() for a in " ".join(args).split()])
    verb = words[0] if words else ""
    whole = words[1:2] and words[1] in ("ruleset", "table", "chain")
    if verb in ("flush", "delete", "destroy") and whole:
        return _off(f"nft {verb} {words[1]}")
    if verb in ("add", "insert", "replace", "delete") or options & {"-f", "--file"}:
        return _rules("nft")
    return None


# ---------------------------------------------------------------- what the kernel enforces


def _setenforce(_name: str, args: Sequence[str]) -> Way | None:
    return _off("setenforce") if [a.lower() for a in args[:1]] in (["0"], ["permissive"]) else None


def _apparmor(name: str, args: Sequence[str]) -> Way | None:
    if name != "apparmor_parser" or set(args) & {"-R", "--remove"}:
        return _off(name)
    return None


def _auditctl(_name: str, args: Sequence[str]) -> Way | None:
    pairs = list(itertools.pairwise(args))
    if set(args) & {"-D", "-d", "-W"} or ("-e", "0") in pairs or "-e0" in args:
        return Way(Check.LOG_TAMPERING, Verdict.DENY, "auditctl takes away what Linux writes down")
    return None


def _sysctl(_name: str, args: Sequence[str]) -> Way | None:
    text = " ".join(args).replace("/", ".")
    return _off("sysctl") if _KERNEL.search(text) else None


def _selinux(name: str, args: Sequence[str]) -> Way | None:
    text = " ".join(args).lower()
    if re.search(r"\bpermissive (?:-a|--add)\b|(?:^| )(?:-r|-d|--remove|--disable)\b", text):
        return _rules(name)
    return None


# ---------------------------------------------------------------- starting by itself


def _crontab(_name: str, args: Sequence[str]) -> Way | None:
    words, options = _split(args, frozenset({"-u"}))
    if "-l" in options:
        return None
    if "-r" in options and not words:
        return Way(Check.PERSISTENCE, Verdict.ASK, "crontab -r removes every planned job")
    return _starts("crontab")


def _at(name: str, args: Sequence[str]) -> Way | None:
    words, options = _split(args, frozenset({"-q", "-t", "-f"}))
    looks = options & {"-l", "-c", "-r", "-d", "-V"}
    return None if looks or (name == "at" and not words and "-t" not in options) else _starts(name)


def _loginctl(_name: str, args: Sequence[str]) -> Way | None:
    return _starts("loginctl enable-linger") if "enable-linger" in args else None


def _journalctl(_name: str, args: Sequence[str]) -> Way | None:
    if any(a.startswith("--vacuum") for a in args):
        reason = "journalctl deletes older entries of the system's log"
        return Way(Check.LOG_TAMPERING, Verdict.ASK, reason)
    return None


# ---------------------------------------------------------------- macOS


def _macos(name: str, args: Sequence[str]) -> Way | None:
    words = [a.lower() for a in args]
    if name == "spctl":
        off = {"--master-disable", "--global-disable"}
        return _off("spctl") if set(words) & off else None
    if name in ("csrutil", "fdesetup"):
        return _off(f"{name} disable") if words[:1] == ["disable"] else None
    if name == "tmutil":
        off = {"disable", "delete", "deletelocalsnapshots", "removedestination"}
        return _off(f"tmutil {words[0]}") if words[:1] and words[0] in off else None
    if name == "socketfilterfw":
        pairs = list(itertools.pairwise(words))
        if ("--setglobalstate", "off") in pairs:
            return _off("socketfilterfw")
        return (
            _rules("socketfilterfw")
            if any(w.startswith(("--add", "--unb")) for w in words)
            else None
        )
    if words[:1] and words[0] in ("load", "bootstrap", "enable", "submit"):
        return _starts(f"launchctl {words[0]}")
    return None


# ---------------------------------------------------------------- the table

_WAYS: dict[str, Callable[[str, Sequence[str]], Way | None]] = {
    "systemctl": _systemctl,
    "service": _service,
    "rc-service": _service,
    "rc-update": _service,
    "chkconfig": _service,
    "update-rc.d": _service,
    **dict.fromkeys(("apt", "apt-get", "aptitude", "dnf", "yum", "zypper", "apk"), _packages),
    "pacman": _packages,
    "dpkg": _packages,
    "ufw": _ufw,
    "firewall-cmd": _firewalld,
    **{
        f"{first}{last}": _iptables
        for first in ("iptables", "ip6tables")
        for last in ("", "-legacy", "-nft", "-restore", "-save")
    },
    "nft": _nft,
    "setenforce": _setenforce,
    "aa-teardown": _apparmor,
    "aa-disable": _apparmor,
    "aa-complain": _apparmor,
    "apparmor_parser": _apparmor,
    "auditctl": _auditctl,
    "sysctl": _sysctl,
    "semanage": _selinux,
    "semodule": _selinux,
    "crontab": _crontab,
    "at": _at,
    "batch": _at,
    "loginctl": _loginctl,
    "journalctl": _journalctl,
    "spctl": _macos,
    "csrutil": _macos,
    "fdesetup": _macos,
    "tmutil": _macos,
    "socketfilterfw": _macos,
    "launchctl": _macos,
}
NAMES = frozenset(_WAYS)


def judge(name: str, args: Sequence[str]) -> Way | None:
    """What ``name`` with ``args`` does to a protection or to what starts by itself, if anything."""
    way = _WAYS.get(name)
    return way(name, args) if way is not None else None
