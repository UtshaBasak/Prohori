# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The built-in never-touch list (safety rule R2): processes Prohori never acts on.

The list is part of the code, not of the policy file, so no policy can shrink it. A process is
on it when any of its identities says so: its name, the file name of its executable, process
id 0 or 4, or an executable under Prohori's own install folder.

Matching by name is deliberately cautious: a program that copies a protected name (an
``svchost.exe`` in a user folder) is also left alone by the response engine. It still raises
its alerts; catching such look-alikes is the detection rules' job (step 49). The opposite
mistake, suspending the real ``lsass.exe`` because its path looked odd, could break Windows.
"""

from collections.abc import Mapping

#: Windows' critical processes and Microsoft Defender, compared after :func:`process_key`.
#: Checked on Windows 11 build 26300 with ``Get-Process`` (2026-12-05).
NEVER_TOUCH_NAMES: frozenset[str] = frozenset(
    {
        # The kernel and session start-up.
        "system",
        "registry",
        "secure system",
        "memory compression",
        "smss",
        "csrss",
        "wininit",
        "winlogon",
        "services",
        "lsass",
        "lsaiso",
        "fontdrvhost",
        # Services and the desktop. Every svchost is protected: telling one that hosts a
        # critical service from another needs the service list, which arrives in step 46.
        "svchost",
        "dwm",
        "explorer",
        # Microsoft Defender and Windows Security.
        "msmpeng",
        "nissrv",
        "mpdefendercoreservice",
        "mpcmdrun",
        "securityhealthservice",
        "securityhealthsystray",
        "smartscreen",
    }
)

#: The System Idle Process and System.
NEVER_TOUCH_PIDS: frozenset[int] = frozenset({0, 4})

#: Prohori's protected install folder (R6), as :func:`_path_key` writes it.
PROHORI_INSTALL_DIR = "c:\\program files\\prohori\\"

#: The alert entity fields that name the process an action would act on. The parent process is
#: left out on purpose: ``explorer.exe`` starts nearly every program the user opens.
PROCESS_FIELDS = ("process.name", "process.executable", "process.pid")


def _path_key(value: str) -> str:
    text = value.strip().replace("/", "\\").casefold()
    for prefix in ("\\\\?\\", "\\??\\", "\\\\.\\"):
        text = text.removeprefix(prefix)
    return text


def process_key(value: str) -> str:
    """A process name or executable path reduced to the name it is compared by.

    ``C:\\Windows\\System32\\LSASS.EXE``, ``\\\\?\\c:/windows/system32/lsass.exe.`` and ``lsass``
    all become ``lsass``.
    """
    name = _path_key(value).rsplit("\\", 1)[-1].rstrip(". ")
    return name.removesuffix(".exe").rstrip(". ")


def never_touch_reason(entities: Mapping[str, str]) -> str | None:
    """Why the process named in ``entities`` must not be touched, or ``None`` if it may be."""
    for field in ("process.name", "process.executable"):
        value = entities.get(field)
        if not value:
            continue
        if process_key(value) in NEVER_TOUCH_NAMES:
            return f"{field} '{value}' is on the built-in never-touch list"
        if field == "process.executable" and _path_key(value).startswith(PROHORI_INSTALL_DIR):
            return f"{field} '{value}' is Prohori itself"
    pid = entities.get("process.pid", "").strip()
    if pid.isdigit() and int(pid) in NEVER_TOUCH_PIDS:
        return f"process.pid {pid} is a Windows system process"
    return None
