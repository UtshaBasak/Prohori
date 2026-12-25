# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The places where attackers hide so that a restart does not remove them (step 60b, ADR-0112).

Pure judgement over what :mod:`.places_windows` read, so it is tested with made-up entries:

- **programs that start by themselves:** the ``Run`` keys, Startup folders, scheduled tasks and
  services. Every PC has dozens. One is told only for a reason a reader can follow: a script or a
  hidden command that starts by itself, or a program without a trusted signature in a folder where
  any program may write;
- **what lets an attacker back in:** Remote Desktop, a hosts file that sends a known site
  elsewhere, folders Microsoft Defender was told to ignore.

Nothing here is called a sign of an attack: each has honest causes.
"""

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from prohori.endpoint.content.knownsites import KNOWN
from prohori.endpoint.content.links import site_of
from prohori.endpoint.lookback.logs import MAX_EXAMPLES, Finding, Verdict
from prohori.endpoint.os.provenance import Signature


class Place(StrEnum):
    RUN_KEY = "run-key"
    STARTUP = "startup-folder"
    TASK = "task"
    SERVICE = "service"
    #: The program Windows starts for you at sign-in, when it is not the usual one.
    WINLOGON = "sign-in-program"
    #: A program that Windows starts instead of another one.
    DEBUGGER = "in-front-of"
    #: Libraries that every program with a window loads.
    INJECTED = "in-every-program"
    #: Something Windows' management runs when an event happens.
    WMI = "on-an-event"
    #: Not a start-up entry: who may do everything on this PC.
    ADMIN = "administrator"
    #: Not a start-up entry: Remote Desktop, "on" or "off".
    REMOTE_DESKTOP = "remote-desktop"
    #: On Linux (:mod:`.places_linux`).
    UNIT = "unit"
    CRON = "cron-job"
    SHELL = "shell-start"
    SCRIPT = "system-script"
    PRELOAD = "preload"
    DESKTOP = "desktop-autostart"
    #: Not a start-up entry: a key somebody signs in with, and an account that can sign in.
    KEY = "sign-in-key"
    ACCOUNT = "account"
    #: Not a start-up entry: a setting that decides where the browser goes (step 65b).
    BROWSING = "browsing"


PLACE_WORDS = {
    Place.RUN_KEY: "at sign-in",
    Place.STARTUP: "at sign-in (Startup folder)",
    Place.TASK: "as a scheduled task",
    Place.SERVICE: "as a service",
    Place.WINLOGON: "at sign-in, in place of Windows' own program",
    Place.DEBUGGER: "whenever this program is started, in its place",
    Place.INJECTED: "inside every program with a window",
    Place.WMI: "when an event of Windows happens (WMI)",
    Place.ADMIN: "an administrator of this PC",
    Place.REMOTE_DESKTOP: "whether others may sign in over the network",
    Place.BROWSING: "a setting of your browsing",
    Place.UNIT: "as a service or timer of systemd",
    Place.CRON: "as a planned job (cron)",
    Place.SHELL: "whenever a shell opens",
    Place.SCRIPT: "run by the system",
    Place.PRELOAD: "inside every program",
    Place.DESKTOP: "at sign-in (autostart)",
    Place.KEY: "a key to sign in with",
    Place.ACCOUNT: "an account that can sign in",
}


@dataclass(frozen=True)
class Autostart:
    """Something Windows starts by itself."""

    place: Place
    name: str
    #: The whole command, with ``%VARIABLES%`` replaced.
    command: str
    #: The registry value or file that holds it, where there is one.
    item: str = ""
    #: For a task that waits: ``once`` (one date) or ``idle`` (nobody at the PC).
    trigger: str = ""


class Oddity(StrEnum):
    HIDDEN = "hidden"
    UNSIGNED = "unsigned"
    REPLACED = "replaced"
    INJECTED = "injected"
    WMI = "wmi"
    WAITS = "waits"
    TEMPORARY = "temporary"
    CHANGEABLE = "changeable"
    KEY = "key"


@dataclass
class Places:
    """What was read. ``None``: it could not be; the reason is in :attr:`not_read`."""

    autostarts: list[Autostart] = field(default_factory=list)
    remote_desktop: bool | None = None
    hosts: str | None = None
    exclusions: list[str] | None = None
    #: Proxy, DNS servers and browser policies, as entries with a name and a value.
    settings: list[Autostart] = field(default_factory=list)
    #: The members of the administrators group; the command is the account's SID.
    admins: list[Autostart] = field(default_factory=list)
    #: On Linux: the accounts that can sign in.
    accounts: list[Autostart] = field(default_factory=list)
    #: Place -> why it could not be read, in plain words.
    not_read: dict[str, str] = field(default_factory=dict)


#: Windows' own Administrator, which is switched off, and the account of whoever set up the PC.
USUAL_ADMINS = 2
#: Folders any program of the user may write to, so malware needs no rights to settle there.
OPEN_PLACE = re.compile(
    r"^[a-z]:\\(?:users\\|programdata\\|temp\\|tmp\\|perflogs\\|\$recycle\.bin\\"
    r"|windows\\(?:temp|tasks|debug|tracing)\\)"
    r"|^(?:/home/|/root/|/tmp/|/var/tmp/|/dev/shm/|/run/user/|/run/shm/|/memfd:|/var/www/)",
    re.IGNORECASE,
)
#: Programs of Windows that run what somebody else wrote.
_RUNNERS = frozenset(
    {
        "powershell", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
        "bitsadmin", "certutil", "msbuild", "installutil",
    }
)  # fmt: skip
_HIDDEN = re.compile(
    r"\s[-/]e(?:nc|ncodedcommand|c)?\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring"
    r"|\bhttps?://",
    re.IGNORECASE,
)
_NO_WINDOW = re.compile(r"\s[-/]w(?:indowstyle)?\s+hidden", re.IGNORECASE)
_SCRIPT = re.compile(r"\.(?:vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd)\b", re.IGNORECASE)
_QUOTED = re.compile(r'^\s*"([^"]+)"')
#: Where the name of a program ends, in a command without quotes.
_ENDING = re.compile(r"\.(?:exe|com|scr|bat|cmd|vbs|js|ps1|dll|sys)(?=\s|$|,)", re.IGNORECASE)


def program_of(command: str) -> str:
    """The program a command starts; Windows lets a path with spaces go without quotes."""
    quoted = _QUOTED.match(command)
    if quoted:
        return quoted.group(1)
    bare = command.strip()
    ending = _ENDING.search(bare, 1)
    if ending:
        return bare[: ending.end()]
    return bare.split()[0] if bare else ""


def runs_others(program: str) -> bool:
    """Whether a program runs what somebody else wrote (``powershell``, ``rundll32``, ...)."""
    return _stem(program) in _RUNNERS


def _stem(path: str) -> str:
    return re.sub(r"\.\w+$", "", path.replace("/", "\\").rsplit("\\", 1)[-1]).lower()


def oddity(entry: Autostart, signature: Callable[[str], Signature]) -> Oddity | None:
    """Why an entry is worth a look, if it is."""
    if entry.place in {Place.WINLOGON, Place.DEBUGGER}:
        return Oddity.REPLACED
    if entry.place is Place.INJECTED:
        return Oddity.INJECTED
    if entry.place is Place.WMI:
        return Oddity.WMI
    program = program_of(entry.command)
    if _hides(program, entry.command):
        return Oddity.HIDDEN
    if not OPEN_PLACE.match(program):
        return None
    if signature(program) is not Signature.VALID:
        return Oddity.UNSIGNED
    return Oddity.WAITS if entry.trigger else None


def moved_sites(text: str) -> list[Autostart]:
    """The known sites a hosts file sends elsewhere, as entries to compare."""
    pairs = (line.split(" -> ") for line in _moved_sites(text))
    return [Autostart(Place.BROWSING, f"hosts file: {name}", to) for name, to in pairs]


def judge(places: Places, signature: Callable[[str], Signature]) -> list[Finding]:
    """What is worth a look; ``signature`` checks a program's signature."""
    hidden, unsigned = [], []
    for entry in places.autostarts:
        reason = oddity(entry, signature)
        line = f"{entry.name} ({PLACE_WORDS[entry.place]}): {entry.command[:200]}"
        if reason is Oddity.UNSIGNED:
            unsigned.append(line)
        elif reason is not None:
            hidden.append(line)
    findings = []
    if hidden:
        findings.append(
            _finding(
                "hidden-autostart",
                "A script or hidden command starts by itself",
                "Malware settles this way so that a restart does not remove it. Some drivers and "
                "company tools do it too. Look whether you know the name.",
                hidden,
            )
        )
    if unsigned:
        findings.append(
            _finding(
                "unsigned-autostart",
                "A program nobody vouches for starts by itself",
                "It has no trusted signature and lies where any program may put files. Small "
                "honest tools look the same. If you do not know it, turn it off in Task Manager > "
                "Startup apps and scan its folder with Microsoft Defender.",
                unsigned,
            )
        )
    if len(places.admins) > USUAL_ADMINS:
        findings.append(
            _finding(
                "administrators",
                "Several accounts are administrators of this PC",
                "An administrator may do everything here. Usual are Windows' own Administrator, "
                "which is switched off, and one of yours. If you do not know one of these, take it "
                "out in Settings > Accounts > Other users.",
                [entry.name for entry in places.admins],
            )
        )
    if places.remote_desktop:
        findings.append(
            _finding(
                "remote-desktop",
                "Remote Desktop is on",
                "Others can sign in to this PC over the network if they know a password. If you do "
                "not use it, turn it off in Settings > System > Remote Desktop.",
                [],
            )
        )
    findings += moved(places)
    if places.exclusions:
        findings.append(
            _finding(
                "defender-exclusions",
                "Microsoft Defender was told not to look in some places",
                "Malware adds such places for itself; developers and games do it too. Look at "
                "Windows Security > Virus & threat protection > Manage settings > Exclusions.",
                places.exclusions,
            )
        )
    return findings


def moved(places: Places) -> list[Finding]:
    """Known sites that the hosts file sends elsewhere."""
    sites = list(_moved_sites(places.hosts or ""))
    if not sites:
        return []
    return [
        _finding(
            "hosts-file",
            "A known site is sent to another address on this PC",
            "The hosts file can lead you to a copy of a site, or keep security programs from "
            "updating. Developers and some companies change it on purpose.",
            sites,
        )
    ]


def _finding(kind: str, what: str, advice: str, examples: list[str]) -> Finding:
    shown = tuple(text[:300] for text in examples[:MAX_EXAMPLES])
    return Finding(Verdict.LOOK, kind, what, advice, max(len(examples), 1), examples=shown)


def _hides(program: str, command: str) -> bool:
    """Whether a script starts from an open place, or a runner of Windows runs a hidden command."""
    stem = _stem(program)
    if stem not in _RUNNERS:
        return bool(_SCRIPT.search(program) and OPEN_PLACE.match(program))
    if stem == "mshta" or _HIDDEN.search(command):
        return True
    paths = re.findall(r"[a-zA-Z]:\\[^\s\"',;]+", command)[1:]
    if any(OPEN_PLACE.match(path) for path in paths):
        return True
    # A window kept out of sight is odd, unless what it runs lies in Windows' own folders, which
    # only an administrator can write to: Windows has such tasks on every PC.
    return bool(_NO_WINDOW.search(command)) and not paths


def _moved_sites(text: str) -> Iterable[str]:
    """Known sites the hosts file sends somewhere. Sending them nowhere (``0.0.0.0``) is how ad
    blockers work, and is told only for Microsoft's own, which updates need."""
    for raw in text.splitlines()[:200_000]:
        words = raw.partition("#")[0].split()
        if len(words) < 2:
            continue
        try:
            address = ipaddress.ip_address(words[0])
        except ValueError:
            continue
        nowhere = address.is_loopback or address.is_unspecified
        for host in words[1:]:
            name = host.lower().rstrip(".")
            site = site_of(name)
            if nowhere and not re.search(r"(?:update|defender|wdcp|smartscreen)", name):
                continue
            if site in KNOWN or site == "windowsupdate.com":
                yield f"{name} -> {address}"
