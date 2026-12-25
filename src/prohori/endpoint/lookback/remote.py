# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Programs that let somebody else use this PC, and protections that are off (step 61a, ADR-0114).

Remote-access tools are honest programs that support staff use every day, and scammers have their
victims install the same ones. Prohori cannot tell who uses one, so it only says that it is there.
They are known by the name of their program: a renamed one is missed.
"""

import re
from collections.abc import Callable, Iterable

from prohori.endpoint.checkup import Result
from prohori.endpoint.checkup.model import Status
from prohori.endpoint.lookback.logs import MAX_EXAMPLES, Finding, Verdict
from prohori.endpoint.lookback.places import OPEN_PLACE, Autostart, program_of
from prohori.endpoint.os import ProcessEntry
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.policy import never_touch_reason

#: ``UNTRUSTED`` is left out: an honest signer looks so when Windows has not fetched the certificate
#: above it yet, and this PC may just have been taken off the internet.
_NOBODY_VOUCHES = frozenset({Signature.NONE, Signature.BROKEN})

#: Product: how its program's name begins (lower case, without the folder).
REMOTE_TOOLS: dict[str, tuple[str, ...]] = {
    "AnyDesk": ("anydesk",),
    "TeamViewer": ("teamviewer", "tv_w32", "tv_x64"),
    "RustDesk": ("rustdesk",),
    "ScreenConnect": ("screenconnect", "connectwisecontrol"),
    "UltraViewer": ("ultraviewer",),
    "Supremo": ("supremo",),
    "Ammyy Admin": ("aa_v3", "ammyy"),
    "LogMeIn": ("logmein", "lmi_rescue", "lmiguardiansvc"),
    "GoTo": ("g2assist", "gotoassist", "g2comm", "g2svc"),
    "Splashtop": ("strwinclt", "srserver", "srservice", "splashtop"),
    "Zoho Assist": ("zohours", "za_connect", "zaservice", "zohomeeting"),
    "RemotePC": ("remotepc", "rpcsuite"),
    "DWService": ("dwagent", "dwagsvc"),
    "HopToDesk": ("hoptodesk",),
    "Atera": ("ateraagent",),
    "VNC": ("winvnc", "vncserver", "tvnserver", "x11vnc", "x0vnc", "xvnc", "wayvnc"),
    "GNOME Remote Desktop": ("gnome-remote-desktop",),
    "KDE Remote Desktop": ("krfb", "krdpserver"),
    "xrdp": ("xrdp",),
    "Chrome Remote Desktop": ("remoting_host",),
    "Quick Assist (Windows)": ("quickassist",),
    "Remote Assistance (Windows)": ("msra.exe",),
}


def remote_tool(program: str) -> str | None:
    """The remote-access product a program belongs to, by its file name."""
    name = re.split(r"[\\/]", program)[-1].lower()
    for product, starts in REMOTE_TOOLS.items():
        if name.startswith(starts):
            return product
    return None


def remote_access(
    processes: Iterable[ProcessEntry], autostarts: Iterable[Autostart], *, linux: bool = False
) -> list[Finding]:
    """The remote-access tools that run now, or start by themselves."""
    running = {p for e in processes if (p := remote_tool(e.executable or e.name))}
    settled = {p for a in autostarts if (p := remote_tool(program_of(a.command)))}
    if not running | settled:
        return []
    lines = [
        f"{product}: {'running now' if product in running else 'starts by itself'}"
        for product in sorted(running | settled, key=lambda p: (p not in running, p))
    ]
    if linux:
        return [
            _finding(
                "linux-remote-tool",
                "A program that lets others use this PC over the network is here",
                "Support staff use such programs, and scammers have people install them. If you "
                "did not want it, take the PC off the internet, then remove the program in the App "
                "Center or with your package manager.",
                lines,
            )
        ]
    return [
        _finding(
            "remote-tool",
            "A program that lets others use this PC over the internet is here",
            "Support staff use such programs, and scammers have people install them. If you did "
            "not want it, take the PC off the internet, then remove the program in Settings > Apps "
            "> Installed apps.",
            lines,
        )
    ]


def remote_programs(processes: Iterable[ProcessEntry]) -> list[tuple[str, list[ProcessEntry]]]:
    """The remote-access tools that run now, each with its processes."""
    found: dict[str, list[ProcessEntry]] = {}
    for entry in processes:
        product = remote_tool(entry.executable or entry.name)
        if product is not None:
            found.setdefault(product, []).append(entry)
    return sorted(found.items())


def unsigned_programs(
    processes: Iterable[ProcessEntry], signature: Callable[[str], Signature], own_pid: int
) -> list[tuple[str, list[ProcessEntry]]]:
    """Programs that run now from a folder where any program may write, and that nobody vouches
    for. Prohori itself and what started it are left out."""
    listed = {entry.pid: entry for entry in processes}
    own: set[str] = set()
    pid: int | None = own_pid
    while pid is not None and (entry := listed.pop(pid, None)) is not None:
        own.add((entry.executable or "").casefold())
        pid = entry.parent_pid
    found: dict[str, list[ProcessEntry]] = {}
    for entry in listed.values():
        path = entry.executable
        if not path or path.casefold() in own or not OPEN_PLACE.match(path):
            continue
        # Defender's program lies in such a folder; whatever its signature says, it stays.
        if never_touch_reason({"process.executable": path}) is None:
            found.setdefault(path.casefold(), []).append(entry)
    return [
        (group[0].executable or "", group)
        for _key, group in sorted(found.items())
        if signature(group[0].executable or "") in _NOBODY_VOUCHES
    ]


def unsigned_running(programs: Iterable[tuple[str, list[ProcessEntry]]]) -> list[Finding]:
    paths = [path for path, _processes in programs]
    if not paths:
        return []
    return [
        _finding(
            "unsigned-running",
            "A program nobody vouches for is running now",
            "It has no trusted signature and lies where any program may put files. Small honest "
            "tools look the same. If you do not know it, scan its folder with Microsoft Defender.",
            paths,
        )
    ]


def protections_off(results: Iterable[Result], *, linux: bool = False) -> list[Finding]:
    """What the security checkup found switched off."""
    off = [f"{r.title}: {r.state}" for r in results if r.status is Status.AT_RISK]
    if not off:
        return []
    if linux:
        return [
            _finding(
                "linux-protection-off",
                "Some of this PC's protections are off",
                "`prohori checkup` explains each one and how to turn it on.",
                off,
            )
        ]
    return [
        _finding(
            "protection-off",
            "Some of Windows' protections are off",
            "Malware switches them off, and so do some programs and people. `prohori checkup` "
            "explains each one and how to turn it on.",
            off,
        )
    ]


def _finding(kind: str, what: str, advice: str, lines: list[str]) -> Finding:
    shown = tuple(line[:300] for line in lines[:MAX_EXAMPLES])
    return Finding(Verdict.LOOK, kind, what, advice, len(lines), examples=shown)
