# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What an agent's process tree does outside its project and on the network (step 53c).

The guard (steps 53a and 53b) judges what a hooked agent proposes; a script an agent starts,
or an agent with no hook, is only seen afterwards, through the sensors. The tracker
(:mod:`~prohori.endpoint.attribution.tracker`) already tags every event of an agent's tree;
:class:`TreeWatch` adds two tags the rules cannot work out themselves (they cannot compare a
path with a folder or a host with a policy list):

- ``extra.agent_outside`` (the project folder) on a file the tree created or deleted outside
  its project folder: the root's working folder, widened to the git work tree around it.
  Temporary folders, ``AppData``, package caches and the agents' own folders are not outside.
  Only the first event per tree and folder is tagged, so a rule raises one alert each.
- ``extra.agent_destination`` (the host) on the first lookup of, or connection to, a host that
  is not on the agent's network allow-list (the policy's ``guard.network``, as the guard reads
  it). A connection is judged by the name the tree looked up for that address (from Sysmon's
  DNS events), else by the address. Loopback, link-local and multicast addresses, and names
  without a dot or under ``.arpa`` and ``.local``, are left out. In ``open`` mode nothing is
  tagged.

What the sensors do not show cannot be tagged: Sysmon logs file deletes in users' folders and
new programs and scripts, not every file written, and a program with its own resolver (DNS over
HTTPS) shows only addresses.
"""

import ipaddress
import re
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

from prohori.endpoint.guard.destinations import allowed, host_of, loopback
from prohori.endpoint.guard.network import limits_for
from prohori.endpoint.guard.settings import GuardSettings
from prohori.schema import Event

OUTSIDE_FIELD = "agent_outside"
DESTINATION_FIELD = "agent_destination"
#: Per tree, at most this many hosts and outside folders are remembered.
MAX_PER_TREE = 2000
#: Addresses remembered from lookups by any process, for connections made without one.
MAX_RESOLVED = 20_000
#: Places outside the project an agent's work normally writes or deletes in (lower case).
ALLOWED_FRAGMENTS = (
    "\\appdata\\",
    # Windows' own temporary folder, by parts: only compared with, never written to.
    "\\".join(("", "windows", "temp", "")),
    "\\.cache\\",
    "\\.npm\\",
    "\\.cargo\\",
    "\\.rustup\\",
    "\\go\\pkg\\",
    "\\.m2\\",
    "\\.gradle\\",
    "\\.nuget\\",
    "\\.bun\\",
    "\\.claude\\",
    "\\.cursor\\",
    "\\.gemini\\",
    "\\.codex\\",
    "\\.cline\\",
    "\\node_modules\\",
)
_FILE_ACTIONS = frozenset({"file.created", "file.modified", "file.deleted"})
_HOME = re.compile(r"^[a-z]:\\users\\[^\\]+$")
_ANSWER = re.compile(r"(?:::ffff:)?([0-9a-fA-F:.]+)")


def _key(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").lower()


def _under(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder + "\\")


@dataclass
class TreeState:
    """What one tree has been seen doing, for :class:`TreeWatch`."""

    #: The project folder (lower case), or ``None`` when the working folder is not known.
    project: str | None = None
    #: The user's home folder the project is in, for ``~`` in the policy's ``allow_paths``.
    home: str | None = None
    hosts: set[str] = field(default_factory=set)
    #: Hosts tagged as new destinations, in order.
    new_hosts: list[str] = field(default_factory=list)
    outside: set[str] = field(default_factory=set)
    resolved: dict[str, str] = field(default_factory=dict)


def project_of(folder: str | None, exists: Callable[[str], bool]) -> tuple[str | None, str | None]:
    """The project folder for a working folder (the git work tree around it, never a home
    folder or a drive's root) and the home folder it is in, both lower case."""
    if not folder:
        return None, None
    start = _key(folder)
    home_match = re.match(r"^([a-z]:\\users\\[^\\]+)", start)
    home = home_match.group(1) if home_match else None
    current = start
    for _ in range(32):
        if _HOME.match(current) or re.fullmatch(r"[a-z]:", current):
            break
        if exists(current + "\\.git"):
            return current, home
        parent = current.rsplit("\\", 1)[0]
        if parent == current or not parent:
            break
        current = parent
    return start, home


def answers(results: str) -> list[str]:
    """The addresses in Sysmon's ``QueryResults`` (``type:  5 name;::ffff:192.0.2.1;``)."""
    found: list[str] = []
    for part in results.split(";"):
        match = _ANSWER.fullmatch(part.strip())
        if not match:
            continue
        try:
            found.append(str(ipaddress.ip_address(match.group(1))))
        except ValueError:
            continue
    return found


class TreeWatch:
    """Adds the outside-folder and new-destination tags to agent trees' events."""

    def __init__(self, settings: GuardSettings) -> None:
        self.settings = settings
        #: Addresses any process looked up, newest last: address -> name.
        self.resolved: OrderedDict[str, str] = OrderedDict()

    def lookup(self, event: Event, state: TreeState | None) -> None:
        """Remember what a name lookup (by any process) resolved to."""
        if event.event.action != "dns.query" or event.dns is None or not event.dns.question:
            return
        name = host_of(event.dns.question)
        results = event.extra.get("query_results")
        if name is None or not isinstance(results, str):
            return
        for address in answers(results):
            self.resolved[address] = name
            self.resolved.move_to_end(address)
            if state is not None and len(state.resolved) < MAX_PER_TREE:
                state.resolved[address] = name
        while len(self.resolved) > MAX_RESOLVED:
            self.resolved.popitem(last=False)

    def tags(self, event: Event, agent: str, state: TreeState) -> dict[str, str]:
        """The tags this event of ``agent``'s tree gets."""
        action = event.event.action
        if action in _FILE_ACTIONS and event.file is not None and event.file.path:
            folder = self._outside(event.file.path, state)
            return {OUTSIDE_FIELD: state.project or ""} if folder else {}
        if action == "dns.query" and event.dns is not None and event.dns.question:
            host = host_of(event.dns.question)
            return self._new_host(host, agent, state)
        if action == "network.connection" and event.destination and event.destination.ip:
            address = event.destination.ip
            if address.is_loopback or address.is_link_local or address.is_multicast:
                return {}
            if address.is_unspecified:
                return {}
            text = str(address)
            host = state.resolved.get(text) or self.resolved.get(text) or text
            return self._new_host(host, agent, state)
        return {}

    def _outside(self, path: str, state: TreeState) -> str | None:
        """The folder of ``path`` when it is outside the project and not yet tagged."""
        if self.settings.boundary_mode == "off" or state.project is None:
            return None
        target = _key(path)
        if _under(target, state.project) or any(f in target + "\\" for f in ALLOWED_FRAGMENTS):
            return None
        for entry in self.settings.boundary_allow:
            text = entry.replace("/", "\\")
            if text.startswith("~"):
                if state.home is None:
                    continue
                text = state.home + text[1:]
            if _under(target, _key(text)):
                return None
        folder = target.rsplit("\\", 1)[0]
        if folder in state.outside or len(state.outside) >= MAX_PER_TREE:
            return None
        state.outside.add(folder)
        return folder

    def _new_host(self, host: str | None, agent: str, state: TreeState) -> dict[str, str]:
        if host is None or host in state.hosts or len(state.hosts) >= MAX_PER_TREE:
            return {}
        state.hosts.add(host)
        if loopback(host) or _not_a_destination(host):
            return {}
        limits = limits_for(self.settings, agent)
        if limits.mode == "open" or allowed(host, limits.hosts):
            return {}
        state.new_hosts.append(host)
        return {DESTINATION_FIELD: host}


def _not_a_destination(host: str) -> bool:
    """Names the system looks up for itself: single labels (NetBIOS, ``wpad``), reverse
    lookups and the local network's names."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host.endswith((".arpa", ".local", ".localdomain"))
    return False
