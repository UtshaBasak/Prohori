# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Firewall rules for agents in the ``allowlist`` network mode (step 53d, ADR-0094).

The guard (step 53a) asks about or refuses a hooked agent's commands that name a host off its
allow-list, and the service (step 53c) raises an alert when an agent's process tree reaches one.
Neither stops the agent's own connections: an agent with no hook, or one told to send data by
itself. For an agent whose network mode is ``allowlist``, :class:`AgentFirewall` adds Windows
Firewall rules while the agent runs:

- **Program-scoped blocks.** Prohori only adds block rules (R3), and Windows Firewall gives a
  block rule precedence over an allow rule, so "allow these hosts" becomes "block everything
  else": outbound blocks for the agent's program covering every address except the allow-list's
  addresses and loopback (:func:`complement`), split into rules of :data:`RANGES_PER_RULE`
  ranges.
- **Only agents with their own program.** A rule names a program, not a process tree. For an
  agent run by a runtime (``node.exe``, ``python.exe``), a rule would block every program of that
  runtime, so none is added; the status says so. Programs the agent starts (``curl.exe``,
  ``git.exe``) are not covered either: the guard and the alerts of step 53c are.
- **Addresses, not names.** Windows Firewall's name-based rules (dynamic keywords) need
  Microsoft Defender's Network Protection in block or audit mode, DNS over HTTPS turned off and
  the outbound default set to block: Windows security settings Prohori does not change. So the
  allow-list's names are resolved by the service, on a thread of their own, and resolved again
  every :data:`RESOLVE_EVERY`. A host behind a content delivery network can answer with an
  address the rule does not hold yet, and ``*.example.com`` entries match no address (only
  names are resolved; the built-in wildcards stand for the names in :data:`WILDCARD_NAMES`):
  those connections are blocked until the next resolution or for good.
- **Removal.** Rules go when the agent's last process ends, when the service stops, and on
  ``prohori respond release --all`` (which pauses them until the policy is loaded again).
  Windows Firewall rules do not expire by themselves: the expiry Prohori writes in a rule's
  description (:data:`RULE_TTL`, renewed while the agent runs) is for the service, which
  removes rules left by an earlier run when it starts. Uninstalling removes them too, with the
  service running or not (:func:`remove_left_rules`), and so does the recovery script.
"""

import hashlib
import ipaddress
import re
import socket
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from prohori.endpoint.attribution.known import RUNTIMES, program_name
from prohori.endpoint.attribution.tracker import START_TOLERANCE, Root
from prohori.endpoint.guard.network import limits_for
from prohori.endpoint.guard.settings import GuardSettings
from prohori.endpoint.os import Direction, FirewallRule, OperatingSystem, OSActionError
from prohori.endpoint.policy.never_touch import never_touch_reason

#: Rules this component adds start with this name, so leftovers can be found and removed.
RULE_PREFIX = "Prohori agent-net "
RULE_TTL = timedelta(minutes=30)
#: A rule is renewed when it expires within this, and checked this often.
RENEW_BEFORE = timedelta(minutes=10)
SYNC_EVERY = timedelta(seconds=5)
RESOLVE_EVERY = timedelta(minutes=10)
#: Ranges per rule: the rule's values travel to PowerShell in one environment variable.
RANGES_PER_RULE = 200
#: A resolution that takes longer than this is left for the next round.
RESOLVE_TIMEOUT_SECONDS = 5.0

#: Names a built-in wildcard entry stands for at the firewall, which holds addresses only (a
#: wildcard cannot be resolved). Other wildcard entries match no address.
WILDCARD_NAMES: dict[str, tuple[str, ...]] = {
    "*.github.com": ("api.github.com", "codeload.github.com", "uploads.github.com"),
    "*.githubusercontent.com": (
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "avatars.githubusercontent.com",
    ),
}

Record = Callable[[dict[str, Any]], object]
Resolve = Callable[[str], list[str]]

_SYSTEM = re.compile(r"(?i)^[a-z]:[\\/]windows[\\/]")
_LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))


def resolve_name(host: str) -> list[str]:
    """The addresses ``host`` resolves to now (an address resolves to itself)."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    try:
        found = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    return sorted({str(item[4][0]).split("%", 1)[0] for item in found})


def complement(addresses: Iterable[str]) -> list[str]:
    """Address ranges (``a-b``) covering every IPv4 and IPv6 address except ``addresses`` and
    loopback, smallest first."""
    ranges: list[str] = []
    for version, top in ((4, 2**32 - 1), (6, 2**128 - 1)):
        keep: list[tuple[int, int]] = []
        for network in _LOOPBACK:
            if network.version == version:
                keep.append((int(network.network_address), int(network.broadcast_address)))
        for text in addresses:
            try:
                address = ipaddress.ip_address(text)
            except ValueError:
                continue
            if address.version == version:
                keep.append((int(address), int(address)))
        start = 0
        for low, high in sorted(keep):
            if low > start:
                ranges.append(_span(version, start, low - 1))
            start = max(start, high + 1)
        if start <= top:
            ranges.append(_span(version, start, top))
    return ranges


def _span(version: int, low: int, high: int) -> str:
    make = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return str(make(low)) if low == high else f"{make(low)}-{make(high)}"


class Resolver:
    """The allow-list's addresses, resolved on a thread of their own and kept for
    :data:`RESOLVE_EVERY` (``inline`` resolves at once: for tests)."""

    def __init__(self, resolve: Resolve = resolve_name, *, inline: bool = False) -> None:
        self.resolve = resolve
        self.inline = inline
        self.cache: dict[str, tuple[datetime, list[str]]] = {}
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None

    def addresses(self, hosts: Iterable[str], now: datetime) -> dict[str, list[str]] | None:
        """The addresses of each host, or ``None`` while some host was never resolved (a
        rule built then would block it). Stale hosts are resolved again in the background."""
        expanded = [n for h in hosts for n in WILDCARD_NAMES.get(h, (h,))]
        names = [h for h in dict.fromkeys(expanded) if not h.startswith("*.")]
        with self._lock:
            stale = [
                h for h in names if h not in self.cache or now - self.cache[h][0] >= RESOLVE_EVERY
            ]
        if stale:
            self._start(stale, now)
        with self._lock:
            if any(h not in self.cache for h in names):
                return None
            return {h: self.cache[h][1] for h in names}

    def _start(self, hosts: list[str], now: datetime) -> None:
        def work() -> None:
            for host in hosts:
                found = self.resolve(host)
                with self._lock:
                    self.cache[host] = (now, found)

        if self.inline:
            work()
            return
        if self._worker is not None and self._worker.is_alive():
            return
        self._worker = threading.Thread(target=work, name="prohori-resolve", daemon=True)
        self._worker.start()


@dataclass
class Limit:
    """The rules in place for one agent program."""

    agent: str
    program: str
    rules: list[str]
    expires: datetime
    hosts: int
    addresses: list[str] = field(default_factory=list)
    generation: int = 1


def remove_left_rules(machine: OperatingSystem) -> int:
    """Remove every rule this component adds (``uninstall`` and an offline release, when the
    service is not running to do it)."""
    removed = 0
    for rule in machine.firewall_rules():
        if rule.name.startswith(RULE_PREFIX):
            machine.remove_firewall_rule(rule.name)
            removed += 1
    return removed


class AgentFirewall:
    """Adds, renews and removes the firewall rules of agents in the ``allowlist`` mode.

    The firewall is changed through PowerShell, which takes a second or more per call, so the
    work runs on a thread of its own (``inline`` runs it at once: for tests), and nothing is
    asked of the firewall while no agent is in the ``allowlist`` mode."""

    def __init__(
        self,
        machine: OperatingSystem,
        settings: GuardSettings,
        record: Record,
        resolver: Resolver | None = None,
        *,
        inline: bool = False,
    ) -> None:
        self.machine = machine
        self.settings = settings
        self.record = record
        self.resolver = resolver or Resolver()
        self.inline = inline
        self.limits: dict[str, Limit] = {}
        #: Agents not limited, and why: (agent, program) -> reason. Recorded once each.
        self.not_limited: dict[tuple[str, str], str] = {}
        #: ``prohori respond release --all`` pauses the rules until the policy is loaded again.
        self.released = False
        self._last_sync: datetime | None = None
        #: Rules left by an earlier run are removed at the first sync (listing rules is slow).
        self._swept = False
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None

    def use(self, settings: GuardSettings) -> None:
        """A new policy: its settings apply from the next sync, and a release ends."""
        self.settings = settings
        self.released = False
        self.not_limited.clear()
        self._last_sync = None

    def active(self) -> bool:
        """Whether any agent can be in the ``allowlist`` mode, or rules are held."""
        settings = self.settings
        return (
            bool(self.limits)
            or settings.network_mode == "allowlist"
            or any(r.mode == "allowlist" for r in settings.network_agents)
        )

    # ------------------------------------------------------------------ the rules

    def tick(self, now: datetime, roots: Iterable[Root]) -> None:
        if self._last_sync is not None and now - self._last_sync < SYNC_EVERY:
            return
        self._last_sync = now
        if self.released or not self.active():
            return
        snapshot = list(roots)
        if self.inline:
            self.sync(now, snapshot)
            return
        if self._worker is not None and self._worker.is_alive():
            return
        self._worker = threading.Thread(
            target=self.sync, args=(now, snapshot), name="prohori-agent-firewall", daemon=True
        )
        self._worker.start()

    def wait(self, timeout: float) -> None:
        """Wait for the firewall work under way (tests, and before a release)."""
        if self._worker is not None:
            self._worker.join(timeout)

    def sync(self, now: datetime, roots: Iterable[Root]) -> None:
        """Make the rules match the running agents."""
        with self._lock:
            if self.released:
                return
            wanted: dict[str, tuple[str, str]] = {}  # program key -> (agent, program)
            for root in roots:
                reason = self._reason(root)
                if reason == "":
                    continue  # not in the allowlist mode: nothing to say
                program = root.executable or ""
                if reason is not None:
                    if (root.agent.id, program.casefold()) not in self.not_limited:
                        self.not_limited[(root.agent.id, program.casefold())] = reason
                        self.record(
                            {"phase": "not_limited", "agent": root.agent.id, "reason": reason}
                        )
                    continue
                if self._alive(root):
                    wanted[program.casefold()] = (root.agent.id, program)
            for key in list(self.limits):
                if key not in wanted:
                    self._remove(key, "the agent ended")
            for key, (agent, program) in wanted.items():
                self._place(key, agent, program, now)
            if not self._swept:
                self._swept = True
                self._sweep()

    def clear(self, why: str, *, sweep: bool = False) -> int:
        """Remove the rules this component holds (at stop), and with ``sweep`` any others it
        left (on a release)."""
        with self._lock:
            count = 0
            for key in list(self.limits):
                count += len(self.limits[key].rules)
                self._remove(key, why)
            return count + (self._sweep() if sweep else 0)

    def release(self) -> int:
        self.released = True
        return self.clear("released", sweep=True)

    def _reason(self, root: Root) -> str | None:
        """``""``: not in the allowlist mode; a reason: cannot be limited; ``None``: limit it."""
        limits = limits_for(self.settings, root.agent.id)
        if limits.mode != "allowlist":
            return ""
        if not root.executable:
            return "its program is not known"
        name = program_name(root.executable)
        if name in RUNTIMES or name not in root.agent.executables:
            return (
                f"it runs under {name}.exe: a firewall rule names a program, and would block "
                f"every {name} program"
            )
        if _SYSTEM.match(root.executable):
            return "it is a Windows program: Prohori never limits those"
        refused = never_touch_reason({"process.executable": root.executable})
        if refused is not None:
            return refused
        return None

    def _alive(self, root: Root) -> bool:
        entry = self.machine.process(root.ref.pid)
        return entry is not None and abs(entry.ref.started - root.ref.started) <= START_TOLERANCE

    def _place(self, key: str, agent: str, program: str, now: datetime) -> None:
        hosts = limits_for(self.settings, agent).hosts
        resolved = self.resolver.addresses(hosts, now)
        if resolved is None:
            return  # placed once every name has been resolved
        addresses = sorted({a for found in resolved.values() for a in found})
        current = self.limits.get(key)
        if (
            current is not None
            and current.addresses == addresses
            and current.expires - now > RENEW_BEFORE
        ):
            return
        ranges = complement(addresses)
        expires = now + RULE_TTL
        tag = hashlib.sha256(key.encode()).hexdigest()[:8]
        generation = current.generation + 1 if current is not None else 1
        names: list[str] = []
        try:
            for index in range(0, len(ranges), RANGES_PER_RULE):
                number = index // RANGES_PER_RULE + 1
                name = f"{RULE_PREFIX}{agent} {tag} g{generation} {number}"
                rule = FirewallRule(
                    name,
                    Direction.OUTBOUND,
                    expires,
                    program=program,
                    remote_address=",".join(ranges[index : index + RANGES_PER_RULE]),
                )
                self.machine.add_firewall_rule(rule)
                names.append(name)
        except OSActionError as error:
            for name in names:
                self._drop(name)
            failed = {"phase": "failed", "agent": agent, "program": program}
            self.record({**failed, "error": str(error)[:300]})
            return
        # The new rules are in place before the old ones go: no moment without a rule.
        for name in current.rules if current is not None else []:
            self._drop(name)
        self.limits[key] = Limit(
            agent, program, names, expires, len(resolved), addresses, generation
        )
        unresolved = sorted(h for h, found in resolved.items() if not found)
        self.record(
            {
                "phase": "renewed" if current is not None else "added",
                "agent": agent,
                "program": program,
                "rules": names,
                "ranges": len(ranges),
                "addresses": len(addresses),
                "hosts": len(resolved),
                "unresolved": unresolved[:20],
                "expires": expires.isoformat(),
            }
        )

    def _remove(self, key: str, why: str) -> None:
        limit = self.limits.pop(key)
        for name in limit.rules:
            self._drop(name)
        self.record(
            {"phase": "removed", "agent": limit.agent, "program": limit.program, "why": why}
        )

    def _drop(self, name: str) -> None:
        try:
            self.machine.remove_firewall_rule(name)
        except OSActionError as error:
            self.record({"phase": "failed", "rule": name, "error": str(error)[:300]})

    def _sweep(self) -> int:
        """Remove this component's rules it does not hold (left by an earlier run)."""
        held = {n for limit in self.limits.values() for n in limit.rules}
        try:
            rules = self.machine.firewall_rules()
        except OSActionError:
            return 0
        removed = 0
        for rule in rules:
            if rule.name.startswith(RULE_PREFIX) and rule.name not in held:
                self._drop(rule.name)
                removed += 1
        return removed

    def status(self) -> dict[str, Any]:
        return {
            "released": self.released,
            "limited": [
                {
                    "agent": limit.agent,
                    "program": limit.program,
                    "rules": len(limit.rules),
                    "addresses": len(limit.addresses),
                    "hosts": limit.hosts,
                    "expires": limit.expires.isoformat(),
                }
                for limit in self.limits.values()
            ],
            "not_limited": [
                {"agent": agent, "reason": reason}
                for (agent, _program), reason in self.not_limited.items()
            ],
        }
