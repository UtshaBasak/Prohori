# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reading what the checkup of Linux and macOS needs (step 77d, ADR-0150). Read-only.

Each fact is the text of one file or the answer of one fixed command, unchanged; the checks in
:mod:`.checks_linux` and :mod:`.checks_macos` read them. ``None`` means that the file does not
exist; what could not be read says why (:class:`~.model.Unreadable`).
"""

import os
import platform
import subprocess
import time
from collections.abc import Callable, Mapping
from pathlib import Path

from prohori.endpoint.checkup.model import Facts, Reason, System, Unreadable

Fact = str | Unreadable | None
#: Longest file and answer read.
MAX_CHARS = 512 * 1024
COMMAND_TIMEOUT = 20.0
_EFI_SECURE_BOOT = "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"

LINUX_FILES: Mapping[str, str] = {
    "os": "etc/os-release",
    "ufw": "etc/ufw/ufw.conf",
    "lsm": "sys/kernel/security/lsm",
    "apparmor": "sys/module/apparmor/parameters/enabled",
    "selinux": "sys/fs/selinux/enforce",
    "aslr": "proc/sys/kernel/randomize_va_space",
    "ptrace": "proc/sys/kernel/yama/ptrace_scope",
    "symlinks": "proc/sys/fs/protected_symlinks",
    "hardlinks": "proc/sys/fs/protected_hardlinks",
    "passwd": "etc/passwd",
    "shadow": "etc/shadow",
    "sudoers": "etc/sudoers",
    "sshd": "etc/ssh/sshd_config",
}
LINUX_COMMANDS: Mapping[str, tuple[str, ...]] = {
    "nft": ("/usr/sbin/nft", "list", "ruleset"),
    "firewalld": ("/usr/bin/systemctl", "is-active", "firewalld.service"),
    "sshd_active": ("/usr/bin/systemctl", "is-active", "ssh.service", "sshd.service", "ssh.socket"),
    "sshd_effective": ("/usr/sbin/sshd", "-T"),
    "apt": ("/usr/bin/apt-config", "dump"),
    "dnf": (
        "/usr/bin/systemctl",
        "is-enabled",
        "dnf-automatic.timer",
        "dnf5-automatic.timer",
    ),
    #: An older one, which installs whatever the settings say.
    "dnf_install": ("/usr/bin/systemctl", "is-enabled", "dnf-automatic-install.timer"),
    "disks": ("/usr/bin/findmnt", "--noheadings", "--output", "SOURCE,FSTYPE", "/"),
    "tree": ("/usr/bin/lsblk", "--inverse", "--noheadings", "--list", "--output", "NAME,TYPE"),
}
#: Folders whose newest change tells when the package lists were last fetched.
LINUX_UPDATE_STAMPS = (
    "var/lib/apt/periodic/update-success-stamp",
    "var/lib/apt/lists/partial",
    "var/cache/libdnf5",
    "var/cache/dnf",
)
_DEFAULTS = "/usr/bin/defaults"
_LOGIN = "/Library/Preferences/com.apple.loginwindow"
_UPDATE = "/Library/Preferences/com.apple.SoftwareUpdate"
MACOS_COMMANDS: Mapping[str, tuple[str, ...]] = {
    "version": ("/usr/bin/sw_vers", "-productVersion"),
    "gatekeeper": ("/usr/sbin/spctl", "--status"),
    "sip": ("/usr/bin/csrutil", "status"),
    "filevault": ("/usr/bin/fdesetup", "status"),
    "firewall": ("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"),
    "update.check": (_DEFAULTS, "read", _UPDATE, "AutomaticCheckEnabled"),
    "update.install": (_DEFAULTS, "read", _UPDATE, "AutomaticallyInstallMacOSUpdates"),
    "update.critical": (_DEFAULTS, "read", _UPDATE, "CriticalUpdateInstall"),
    "guest": (_DEFAULTS, "read", _LOGIN, "GuestEnabled"),
    "autologin": (_DEFAULTS, "read", _LOGIN, "autoLoginUser"),
    "services": ("/bin/launchctl", "print-disabled", "system"),
    "screenlock": ("/usr/sbin/sysadminctl", "-screenLock", "status"),
}

#: Set by the unit tests' autouse fixture: no test may read the PC it runs on (R8).
READ_BLOCKED = False


def read_text(path: Path) -> Fact:
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            return handle.read(MAX_CHARS)
    except FileNotFoundError:
        return None
    except PermissionError:
        return Unreadable(Reason.NEEDS_ADMIN, f"/{path} can be read by root only")
    except OSError as error:
        return Unreadable(Reason.FAILED, str(error)[:200])


def run(arguments: tuple[str, ...]) -> Fact:
    """What a fixed command says, on either output: some say "off" with an exit code of theirs."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed programs, no shell
            arguments,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
            stdin=subprocess.DEVNULL,
            env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/"},
        )
    except FileNotFoundError:
        return None
    except (OSError, subprocess.TimeoutExpired) as error:
        return Unreadable(Reason.FAILED, type(error).__name__)
    text = (done.stdout + done.stderr)[:MAX_CHARS]
    denied = ("not permitted", "ermission denied", "must be root", "requires root")
    if done.returncode != 0 and any(word in text for word in denied):
        return Unreadable(Reason.NEEDS_ADMIN, " ".join(text.split())[:200])
    return text


def _folder_text(folder: Path, pattern: str) -> Fact:
    """The files of a settings folder in the order of their names, joined."""
    parts = []
    try:
        names = sorted(folder.glob(pattern))
    except OSError:
        return None
    for path in names:
        text = read_text(path)
        if isinstance(text, Unreadable):
            return text
        parts.append(text or "")
    return "\n".join(parts)


def _days_since(paths: list[Path], now: float) -> int | None:
    times = []
    for path in paths:
        try:
            times.append(path.stat().st_mtime)
        except OSError:
            continue
    return max(0, int((now - max(times)) / 86400)) if times else None


def collect_linux(
    root: Path = Path("/"),
    *,
    command: Callable[[tuple[str, ...]], Fact] = run,
    elevated: bool = False,
    now: Callable[[], float] = time.time,
) -> Facts:
    if READ_BLOCKED and (root == Path("/") or command is run):
        msg = "tests may not read the PC they run on"
        raise RuntimeError(msg)
    values: dict[str, object] = {name: read_text(root / path) for name, path in LINUX_FILES.items()}
    values |= {name: command(arguments) for name, arguments in LINUX_COMMANDS.items()}
    values["sshd.d"] = _folder_text(root / "etc/ssh/sshd_config.d", "*.conf")
    values["sudoers.d"] = _folder_text(root / "etc/sudoers.d", "*")
    values["dnf.settings"] = _folder_text(root / "etc/dnf", "**/automatic.conf")
    values["cpu"] = _folder_text(root / "sys/devices/system/cpu/vulnerabilities", "*")
    values["update.days"] = _days_since([root / p for p in LINUX_UPDATE_STAMPS], now())
    for name, path in (
        ("restart", "run/reboot-required"),
        ("journal", "var/log/journal"),
        ("efi", "sys/firmware/efi"),
    ):
        values[name] = (root / path).exists()
    values["modes"] = _modes(root)
    values["secureboot"] = _last_byte(root / _EFI_SECURE_BOOT)
    name = "Linux"
    text = values["os"]
    for line in text.splitlines() if isinstance(text, str) else ():
        if line.startswith("PRETTY_NAME="):
            name = line.partition("=")[2].strip().strip("\"'")
    return Facts(values, elevated=elevated, system=System.LINUX, name=name)


#: Files whose change makes somebody root.
GUARDED = tuple(
    f"etc/{name}" for name in ("passwd", "shadow", "group", "sudoers", "ssh/sshd_config", "crontab")
)


def _modes(root: Path) -> dict[str, tuple[int, int]]:
    """The (rights, owner) of the files that decide who is root."""
    found = {}
    for name in GUARDED:
        try:
            info = (root / name).stat()
        except OSError:
            continue
        found["/" + name] = (info.st_mode & 0o7777, info.st_uid)
    return found


def _last_byte(path: Path) -> int | Unreadable | None:
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as error:
        return Unreadable(Reason.FAILED, str(error)[:200])
    return data[-1] if data else None


def collect_macos(
    *, command: Callable[[tuple[str, ...]], Fact] = run, elevated: bool = False
) -> Facts:
    if READ_BLOCKED and command is run:
        msg = "tests may not read the PC they run on"
        raise RuntimeError(msg)
    values: dict[str, object] = {name: command(args) for name, args in MACOS_COMMANDS.items()}
    version = values["version"]
    name = f"macOS {version.strip()}" if isinstance(version, str) else "macOS"
    return Facts(values, elevated=elevated, system=System.MACOS, name=name)


def collect() -> Facts:  # pragma: no cover - reads the real PC; the live tests run it
    getuid = getattr(os, "geteuid", None)
    elevated = getuid is not None and getuid() == 0
    if platform.system() == "Darwin":
        return collect_macos(elevated=elevated)
    return collect_linux(elevated=elevated)
