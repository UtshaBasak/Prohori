# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a computer looks like before Prohori came and after it was removed (step 96, ADR-0188).

    python scripts/traces.py look before.json
    (install Prohori, use it, remove it)
    python scripts/traces.py look after.json
    python scripts/traces.py compare before.json after.json

It reads names only: services, start-up places, folders for programs and data, firewall rules and
what Windows writes down. ``compare`` fails when something named after Prohori is still there, or
when a setting Prohori may change is not as before. Other differences are the system's own; they
are shown. What lies in the user's own home folder is told apart: ``uninstall`` leaves that on
purpose (docs/ENDPOINT.md).
"""

import argparse
import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

#: Must be the same afterwards, to the last line.
SETTINGS = ("audit policy", "firewall of Linux")
HOME = "in the home folder"


def _names(folder: str, depth: int = 1) -> list[str]:
    found: list[str] = []
    with contextlib.suppress(OSError):
        for entry in Path(folder).iterdir():
            found.append(str(entry))
            if depth > 1 and entry.is_dir() and not entry.is_symlink():
                found += _names(str(entry), depth - 1)
    return found


def _says(*args: str) -> list[str]:
    try:
        done = subprocess.run(  # noqa: S603 - fixed programs of the system
            args, capture_output=True, text=True, errors="replace", timeout=120, check=False
        )
    except OSError:
        return []
    return [line.rstrip() for line in done.stdout.splitlines() if line.strip()]


def _registry(root: str, *, values: bool = False) -> list[str]:
    if sys.platform != "win32":
        return []
    else:  # the type checker skips one branch on each platform
        import winreg

        found: list[str] = []
        with contextlib.suppress(OSError), winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as key:
            keys, count, _changed = winreg.QueryInfoKey(key)
            if values:
                found = [
                    f"{n}={v}" for n, v, _t in (winreg.EnumValue(key, i) for i in range(count))
                ]
            else:
                found = [winreg.EnumKey(key, i) for i in range(keys)]
        return found


def _waits_for_restart(folder: str) -> bool:
    """The uninstaller cannot delete itself; Windows deletes these files at the next start."""
    pending = {
        line.casefold()
        for value in _registry(r"SYSTEM\CurrentControlSet\Control\Session Manager", values=True)
        if value.startswith("PendingFileRenameOperations")
        for line in value.replace("\\\\", "\\").replace("\\??\\", "").split("'")
    }
    files = [str(p).casefold() for p in Path(folder).rglob("*") if p.is_file()]
    return all(name in pending for name in files)


def _windows() -> dict[str, list[str]]:
    control = r"SYSTEM\CurrentControlSet"
    rules = control + r"\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    return {
        "services": _registry(control + r"\Services"),
        "sources of event logs": _registry(control + r"\Services\EventLog\Application"),
        "start with Windows": _registry(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", values=True
        ),
        "tasks": _names(r"C:\Windows\System32\Tasks", 3),
        "firewall rules": [r for r in _registry(rules, values=True) if "prohori" in r.casefold()],
        "programs": [
            name
            for name in _names(os.environ.get("PROGRAMFILES", r"C:\Program Files"))
            if "prohori" not in name.casefold() or not _waits_for_restart(name)
        ],
        "data of programs": _names(os.environ.get("PROGRAMDATA", r"C:\ProgramData")),
        "software": _registry("SOFTWARE") + _registry(r"SOFTWARE\Policies"),
        # Without the name of the machine and the time of the question.
        "audit policy": [
            line.partition(",")[2] for line in _says("auditpol", "/get", "/category:*", "/r")
        ],
    }


def _linux() -> dict[str, list[str]]:
    return {
        "services": _names("/etc/systemd/system", 2) + _names("/run/systemd/system"),
        "programs": _names("/opt") + _names("/usr/local", 2),
        "data of programs": [
            n for f in ("/var/lib", "/var/log", "/var/cache", "/etc", "/run") for n in _names(f)
        ],
        "tracing": _names("/sys/kernel/tracing/instances"),
        "control groups": _names("/sys/fs/cgroup"),
        # -s: without the counters of packets, which rise by themselves.
        "firewall of Linux": _says("nft", "-s", "list", "ruleset"),
    }


def _macos() -> dict[str, list[str]]:
    return {
        "services": _names("/Library/LaunchDaemons") + _names("/Library/LaunchAgents"),
        "programs": _names("/opt") + _names("/usr/local", 2),
        "data of programs": [
            n
            for f in ("/Library/Application Support", "/Library/Logs", "/var/run", "/var/log")
            for n in _names(f)
        ],
    }


def look() -> dict[str, list[str]]:
    reader = {"win32": _windows, "linux": _linux, "darwin": _macos}[sys.platform]
    home = Path(os.environ.get("SUDO_HOME") or Path.home())
    own = [str(home), str(home / ".config"), str(home / ".cache"), str(home / ".local" / "share")]
    own += [os.environ[k] for k in ("LOCALAPPDATA", "APPDATA") if k in os.environ]
    found = reader() | {HOME: [n for folder in own for n in _names(folder)]}
    return {what: sorted(set(names)) for what, names in found.items()}


def compare(before: dict[str, list[str]], after: dict[str, list[str]]) -> list[str]:
    """What should not be there; everything else that differs is printed."""
    wrong: list[str] = []
    for what, names in after.items():
        old = before.get(what, [])
        new = [n for n in names if n not in old]
        gone = [n for n in old if n not in names]
        ours = [n for n in new if "prohori" in n.casefold()]
        if what == HOME:
            print(f"{what}: {ours or 'nothing of Prohori'}")
            continue
        if what in SETTINGS and (new or gone):
            wrong += [f"{what}: was {gone}, is {new}"]
            continue
        wrong += [f"{what}: {n}" for n in ours]
        others = [n for n in new if n not in ours]
        print(f"{what}: {len(names)}; of others new {others[:8]}, gone {gone[:8]}")
    return wrong


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="what", required=True)
    sub.add_parser("look").add_argument("file", type=Path)
    both = sub.add_parser("compare")
    both.add_argument("before", type=Path)
    both.add_argument("after", type=Path)
    args = parser.parse_args()
    if args.what == "look":
        args.file.write_text(json.dumps(look(), indent=1), encoding="utf-8")
        return 0
    found = compare(*(json.loads(f.read_text(encoding="utf-8")) for f in (args.before, args.after)))
    for line in found:
        print("LEFT BEHIND", line)
    print("nothing of Prohori is left" if not found else f"{len(found)} left behind")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
