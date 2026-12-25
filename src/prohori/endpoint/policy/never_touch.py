# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The built-in never-touch list (safety rule R2): processes Prohori never acts on.

The list is part of the code, not of the policy file, so no policy can shrink it. A process is
on it when any of its identities says so: its name, the file name of its executable, process
id 0 or 4, or an executable under Prohori's own install folder.

A name counts where Windows keeps such a program, and where the place is not known. A
``svchost.exe`` in a user's folder is no part of Windows: up to 1.11 it was left alone like the
real one, so whoever took such a name could not be held. The real ``lsass.exe`` is protected twice,
by its name and by its place.
"""

import os
import re
from collections.abc import Mapping

from prohori.endpoint.pathstyle import is_posix, is_under, path_key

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
        # What every program that starts waits for, or every key and every sound.
        "sysmon",
        "sysmon64",
        "sysmon64a",
        "wudfhost",
        "audiodg",
        "ctfmon",
        "sihost",
        "logonui",
        "trustedinstaller",
    }
)

#: What may be held of the programs in Windows' own folder: those that run what somebody else
#: wrote, and tools that attackers use for their work. Everything else there is left alone,
#: whatever it is called: Prohori once froze Sysmon, for which every program that starts waits, and
#: with it the whole PC. A list of what is vital would always miss something.
HOLDABLE_IN_WINDOWS: frozenset[str] = frozenset(
    {
        "aspnet_compiler", "aspnet_regbrowsers", "addinprocess", "addinprocess32", "addinutil",
        "microsoft.workflow.compiler", "ilasm", "manage-bde", "diskpart", "msdt", "winrs",
        "pnputil", "rasautou", "tttracer", "verclsid", "workfolders", "xwizard", "runonce",
        "fltmc", "te",
        "desktopimgdownldr", "scriptrunner", "stordiag", "ttdinject", "pktmon", "dnscmd", "ntsd",
        "powershell", "powershell_ise", "pwsh", "cmd", "wscript", "cscript", "mshta", "rundll32",
        "regsvr32", "regasm", "regsvcs", "installutil", "msbuild", "csc", "vbc", "jsc", "msiexec",
        "bitsadmin", "certutil", "certreq", "curl", "ftp", "tar", "expand", "extrac32", "makecab",
        "wmic", "vssadmin", "wbadmin", "diskshadow", "bcdedit", "wevtutil", "cipher", "fsutil",
        "esentutl", "ntdsutil", "reg", "regedit", "regini", "schtasks", "at", "sc", "net", "net1",
        "netsh", "nltest", "psr", "forfiles", "pcalua", "cmstp", "odbcconf", "hh",
        "infdefaultinstall",
        "mavinject", "presentationhost", "ieexec", "robocopy", "xcopy", "ssh", "scp", "sftp",
        "takeown", "icacls", "cacls", "attrib", "taskkill", "print", "replace",
        "findstr", "notepad",
        "calc", "dfsvc", "syncappvpublishingserver", "wsl", "bash", "wusa", "dism", "nslookup",
        "ping", "tracert", "arp", "ipconfig", "whoami", "systeminfo", "tasklist", "cmdkey",
    }
)  # fmt: skip
#: Programs that run what somebody else wrote: their maker's signature says nothing about it.
_INTERPRETERS = re.compile(
    r"(?:python[\d.]*w?|pythonw[\d.]*|py|pyw|node|deno|bun|javaw?|ruby|perl|php|lua[\d.]*|rscript"
    r"|autohotkey\w*|autoit3\w*|dotnet|bash|sh|zsh|busybox|electron|wine\w*)"
)
#: The drive Windows is on; any where that is not known (tests, another system). On another drive a
#: user may make a folder called Windows.
_DRIVE = re.escape(os.environ.get("SYSTEMDRIVE", "").casefold()) if os.name == "nt" else ""
#: Places in Windows' own folder where any program may put files.
_OPEN_TO_ALL = (
    r"temp|tasks|debug|tracing|registration\\crmlog"
    r"|sys(?:tem32|wow64)\\(?:tasks|com\\dmp|fxstmp|spool\\(?:drivers\\color|printers|servers)"
    r"|microsoft\\crypto\\rsa\\machinekeys)"
)
#: Windows' own folder, without those.
WINDOWS_DIR = re.compile(rf"{_DRIVE or '[a-z]:'}\\windows\\(?!(?:{_OPEN_TO_ALL})\\)")

#: What a Linux PC needs to keep running, to show its desktop and to let its user in. On Linux a
#: program can give itself any name, so these count only for a file in :data:`LINUX_SYSTEM_DIRS`,
#: where only an administrator can put one.
LINUX_NEVER_TOUCH: frozenset[str] = frozenset(
    {
        "systemd", "init", "systemd-journald", "systemd-logind", "systemd-udevd", "udevadm",
        "systemd-networkd", "systemd-resolved", "systemd-timesyncd", "systemd-executor",
        "dbus-daemon", "dbus-broker", "dbus-broker-launch", "polkitd", "auditd", "rsyslogd",
        "networkmanager", "wpa_supplicant", "dhclient", "accounts-daemon", "udisksd", "upowerd",
        "sshd", "sshd-session", "login", "agetty", "sudo", "su", "nft", "loginctl",
        "xorg", "xwayland", "gdm3", "gdm", "gdm-session-worker", "gdm-wayland-session", "lightdm",
        "sddm", "gnome-shell", "gnome-session-binary", "kwin_wayland", "kwin_x11", "plasmashell",
        "cinnamon", "mutter", "sway", "pipewire", "pipewire-pulse", "wireplumber", "pulseaudio",
        "ibus-daemon", "fcitx5", "at-spi2-registryd", "orca", "dockerd", "containerd",
        "clamd",
    }
)  # fmt: skip
LINUX_SYSTEM_DIRS = ("/bin", "/sbin", "/lib", "/lib64", "/usr")
#: What belongs to macOS: its own programs lie on a volume nobody can write to. Shells, scripts and
#: the tools for administration lie in /bin and /usr/bin and are not meant.
MACOS_OWN = re.compile(r"(?:/system/|/usr/libexec/|/sbin/launchd$)", re.IGNORECASE)
#: Where Prohori lies on Linux.
PROHORI_LINUX_DIR = "/opt/prohori"

#: The System Idle Process and System.
NEVER_TOUCH_PIDS: frozenset[int] = frozenset({0, 4})

#: Prohori's protected install folder (R6), as :func:`_path_key` writes it.
PROHORI_INSTALL_DIR = "c:\\program files\\prohori\\"

#: The alert entity fields that name the process an action would act on. The parent process is
#: left out on purpose: ``explorer.exe`` starts nearly every program the user opens.
PROCESS_FIELDS = ("process.name", "process.executable", "process.pid")


#: Where Microsoft Defender and Windows Security lie.
_SECURITY_DIRS = re.compile(
    r"[a-z]:\\(?:program files(?: \(x86\))?\\windows (?:defender|security)"
    r"|programdata\\microsoft\\windows (?:defender|security health))\\"
)


def _elsewhere(executable: str) -> bool:
    """Whether a program certainly lies in a place where Windows keeps none of its own."""
    path = _path_key(executable)
    if path.startswith("\\\\"):
        return True  # on another computer
    if re.match(r"[a-z]:\\", path) is None or "\\..\\" in path:
        return False  # no place, or one written in another way: the name counts
    return not (WINDOWS_DIR.match(path) or _SECURITY_DIRS.match(path))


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


def runs_what_others_wrote(executable: str) -> bool:
    """Script hosts, interpreters and the tools for administration in Windows' own folder."""
    name = process_key(executable)
    return name in HOLDABLE_IN_WINDOWS or _INTERPRETERS.fullmatch(name) is not None


def never_touch_reason(entities: Mapping[str, str]) -> str | None:
    """Why the process named in ``entities`` must not be touched, or ``None`` if it may be."""
    executable = entities.get("process.executable", "")
    if is_posix(executable):
        return _linux_reason(executable)
    for field in ("process.name", "process.executable"):
        value = entities.get(field)
        if not value:
            continue
        if process_key(value) in NEVER_TOUCH_NAMES and not _elsewhere(executable):
            return f"{field} '{value}' is on the built-in never-touch list"
        if (
            field == "process.executable"
            and WINDOWS_DIR.match(_path_key(value))
            and process_key(value) not in HOLDABLE_IN_WINDOWS
        ):
            return f"{field} '{value}' is a part of Windows"
        if field == "process.executable" and _path_key(value).startswith(PROHORI_INSTALL_DIR):
            return f"{field} '{value}' is Prohori itself"
    pid = entities.get("process.pid", "").strip()
    if pid.isdigit() and int(pid) in NEVER_TOUCH_PIDS:
        return f"process.pid {pid} is a Windows system process"
    return None


def _linux_reason(executable: str) -> str | None:
    key = path_key(executable)
    if is_under(key, PROHORI_LINUX_DIR):
        return f"process.executable '{executable}' is Prohori itself"
    if MACOS_OWN.match(key):
        return f"process.executable '{executable}' is a part of macOS"
    name = key.rsplit("/", 1)[-1].casefold()
    if name in LINUX_NEVER_TOUCH and any(is_under(key, d) for d in LINUX_SYSTEM_DIRS):
        return f"process.executable '{executable}' is on the built-in never-touch list"
    return None
