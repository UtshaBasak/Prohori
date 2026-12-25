# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Switching off what starts by itself on Linux, and putting it back exactly (step 91a, ADR-0179).

What is to be switched off is named as ``prohori startup list`` and the alerts name it
(:mod:`prohori.endpoint.lookback.places_linux`):

==========================================  ==============================  =======================
Where                                       Switched off by                 Put back by
==========================================  ==============================  =======================
one line of a file (``/etc/crontab#...``):  taking the line out             the same line at its
a job, a key, a preloaded library, a line                                   place
of a shell's start-up file
a unit of systemd that is switched on       ``systemctl disable``           ``systemctl enable``
other files: a script root runs, a          moving the file aside           moving it back
desktop entry, a unit that others start
==========================================  ==============================  =======================

What came with a package is never moved or switched off, only a line somebody added to it.
"""

import re
from collections.abc import Callable
from typing import Any

from prohori.endpoint.lookback.places_linux import item_line
from prohori.endpoint.os import OperatingSystem, PathError
from prohori.endpoint.response.startup import SERVICE_DISABLED, SwitchOff
from prohori.endpoint.response.targets import RefusedError

#: Files of which single lines may be taken out.
_LINES = re.compile(
    r"/etc/(?:crontab|anacrontab|cron\.d/[^/]+|ld\.so\.preload|environment|profile|bash\.bashrc"
    r"|bashrc|zshrc|zsh/zsh(?:rc|env)|rc\.local|profile\.d/[^/]+|(?:cron\.\w+|update-motd\.d"
    r"|NetworkManager/dispatcher\.d|init\.d|X11/Xsession\.d|networkd-dispatcher|apt/apt\.conf\.d"
    r"|udev/rules\.d|modules-load\.d)/[^/]+)"
    r"|/var/spool/cron/(?:crontabs/)?[^/]+"
    r"|(?:/[^/]+){1,5}/\.ssh/authorized_keys2?"
    r"|/(?:root|home/[^/]+)/(?:\.config/fish/config\.fish"
    r"|\.(?:bashrc|bash_profile|bash_login|profile|bash_logout|zshrc|zshenv|zprofile|zlogin"
    r"|xprofile|xsession|xinitrc))"
)
#: Files that are moved as a whole.
_WHOLE = re.compile(
    r"/etc/(?:cron\.(?:hourly|daily|weekly|monthly)|update-motd\.d|NetworkManager/dispatcher\.d"
    r"|init\.d|systemd/system-generators|networkd-dispatcher)/[^/]+|/etc/rc\.local"
    r"|/etc/systemd/system/[^/]+\.d/[^/]+\.conf"
    r"|/(?:root|home/[^/]+)/\.config/(?:autostart/[^/]+\.desktop|systemd/user/[^/]+)"
)
_UNIT = re.compile(
    r"/(?:etc|usr/lib|usr/local/lib)/systemd/system/([^/]+\.(?:service|timer|socket|path))"
)
#: Units that protect this PC, or that it cannot do without.
PROTECTED_UNITS = re.compile(
    r"(?:prohori|auditd|apparmor|ufw|firewalld|nftables|fail2ban|clamav[\w-]*|falco[\w-]*"
    r"|unattended-upgrades|systemd-[\w-]+|dbus[\w-]*|ssh|sshd|display-manager|gdm3?|sddm|lightdm"
    r"|NetworkManager|networking)\.(?:service|timer|socket|path)"
)


def switch_off(machine: OperatingSystem, path: str, keep: Callable[[str], str]) -> SwitchOff | None:
    """How to switch off what ``path`` names; ``None`` when it is no place of this kind. ``keep``
    gives the place a file is moved to.

    Raises:
        RefusedError: when it belongs to a package, protects this PC, or is not there.
    """
    if ".." in path.split("/"):
        return None
    file, mark, _ = path.partition("#")
    if mark:
        return _line(machine, file, path) if _LINES.fullmatch(file) else None
    unit = _UNIT.fullmatch(file)
    if unit is None and not _WHOLE.fullmatch(file):
        return None
    if machine.belongs_to_system(file):
        msg = f"{file} came with a package; Prohori does not switch it off"
        raise RefusedError(msg)
    if unit is not None:
        name = unit.group(1)
        if PROTECTED_UNITS.fullmatch(name):
            msg = f"{name} protects this PC or is needed by it; Prohori does not switch it off"
            raise RefusedError(msg)
        start = machine.service_start(name)
        if start is not None and start != SERVICE_DISABLED:
            undo = {"kind": "service", "name": name, "start": start, "path": file}
            return SwitchOff(
                f"unit {name}", undo, lambda: machine.set_service_start(name, SERVICE_DISABLED)
            )
    if not machine.file_exists(file):
        msg = f"{file} is not there"
        raise RefusedError(msg)
    kept = keep(file.rpartition("/")[2])
    undo = {"kind": "moved", "path": file, "kept": kept}
    return SwitchOff(file, undo, lambda: machine.move_file(file, kept))


def _line(machine: OperatingSystem, file: str, item: str) -> SwitchOff:
    text = _read(machine, file)
    if text is None:
        msg = f"{file} is not there"
        raise RefusedError(msg)
    lines = text.splitlines(keepends=True)
    index = next((n for n, line in enumerate(lines) if item_line(file, line) == item), None)
    if index is None:
        msg = f"the line is no longer in {file}"
        raise RefusedError(msg)
    undo = {"kind": "line", "path": file, "line": lines[index], "index": index, "item": item}

    def run() -> None:
        # Read again: the file may have changed since the user was asked.
        now = (_read(machine, file) or "").splitlines(keepends=True)
        found = next((n for n, line in enumerate(now) if item_line(file, line) == item), None)
        if found is None:
            msg = f"the line is no longer in {file}"
            raise PathError(msg)
        machine.replace_text(file, "".join([*now[:found], *now[found + 1 :]]))

    return SwitchOff(f"one line of {file}", undo, run)


def _read(machine: OperatingSystem, file: str) -> str | None:
    try:
        text: str = machine.read_text(file)
    except PathError:
        return None
    return text


# ---------------------------------------------------------------------- the way back


def undo_line(machine: OperatingSystem, undo: dict[str, Any]) -> str:
    file, line, index = str(undo["path"]), str(undo["line"]), int(undo["index"])
    now = (_read(machine, file) or "").splitlines(keepends=True)
    if any(item_line(file, one) == item_line(file, line) for one in now):
        return "the line is in place; nothing to restore"
    at = min(index, len(now))
    if at and not now[at - 1].endswith("\n"):
        now[at - 1] += "\n"
    machine.replace_text(file, "".join([*now[:at], line, *now[at:]]))
    return f"the line is back in {file}"


def undo_moved(machine: OperatingSystem, undo: dict[str, Any]) -> str:
    file, kept = str(undo["path"]), str(undo["kept"])
    if not machine.file_exists(kept):
        if machine.file_exists(file):
            return "the file is in place; nothing to restore"
        msg = f"the kept copy {kept} is gone"
        raise PathError(msg)
    machine.move_file(kept, file)
    return f"restored {file}"
