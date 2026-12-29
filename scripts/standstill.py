# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The installer's trial cut into its parts, to find the one in which GitHub's machine stands still.

python -m scripts.standstill watch          # beside it: tells GitHub how the machine is
python -m scripts.standstill PART packed    # one part, on GitHub's throw-away machines only
"""

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

from scripts.try_installer import APP, call, gone, one, try_programs

CLI = APP / "prohori.exe"
BUILDS = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Prohori"
RECORDS = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "Prohori"
NOTE = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "part.txt"
QUIET = ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")


def install(packed: Path) -> None:
    call(one(packed, "prohori-setup-*.exe"), *QUIET, "/TASKS=terminal")


def programs(_: Path) -> None:
    try_programs(APP / "prohori-desktop.exe", CLI)


def service(_: Path) -> None:
    call(CLI, "service", "install", "--from", APP / "service", "--yes")
    print(call(CLI, "service", "status"))


def update(_: Path) -> None:
    call(CLI, "service", "update", "--from", APP / "service", "--yes")
    print(call(CLI, "service", "status"))


def broken(part: str) -> None:
    (kept,) = BUILDS.iterdir()
    folder = Path(tempfile.mkdtemp()) / "service"
    shutil.copytree(APP / "service", folder)
    spoiled = folder / "_internal" / part
    if spoiled.is_file():
        spoiled.write_bytes(b"")
    else:
        shutil.rmtree(spoiled)
    program = kept / "prohori-service.exe"
    call(program, "--admin", "update", "--source", folder, codes=(12,))
    print(call(CLI, "service", "status"))


def remove(_: Path) -> None:
    call(APP / "unins000.exe", *QUIET)
    gone(APP)
    call("sc.exe", "query", "Prohori", codes=(1060,))
    shutil.rmtree(RECORDS, ignore_errors=True)


def tell(text: str, about: str = "") -> None:
    """One line at GitHub, from this process alone: a machine that stands still starts no other."""
    where = f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}"
    body = {"state": "success", "context": os.environ["MACHINE"] + about, "description": text[:139]}
    request = urllib.request.Request(  # noqa: S310 - GitHub's own address
        f"{where}/statuses/{os.environ['GITHUB_SHA']}",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}"},
    )
    with urllib.request.urlopen(request, timeout=20) as answer:  # noqa: S310
        answer.read()


def room() -> str:
    """Free memory, memory that may still be promised, and free disk, in gigabytes."""
    memory = (ctypes.c_uint64 * 8)()
    memory[0] = ctypes.sizeof(memory)
    if sys.platform == "win32":
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory))
    disk = shutil.disk_usage(APP.anchor).free
    return f"mem {memory[2] / 2**30:.1f} page {memory[4] / 2**30:.1f} C {disk / 2**30:.0f}"


def repeated(once: Callable[[int], None], minutes: float = 8) -> None:
    end, number = time.monotonic() + minutes * 60, 0
    while time.monotonic() < end:
        number += 1
        once(number)
    print(f"{number} rounds")


def note(text: str) -> None:
    NOTE.write_text(f"{time.strftime('%H:%M:%S', time.gmtime())} {text}", encoding="utf-8")


def installer_again(packed: Path) -> None:
    def once(number: int) -> None:
        note(f"install {number}")
        call(one(packed, "prohori-setup-*.exe"), *QUIET, "/TASKS=terminal")
        note(f"remove {number}")
        call(APP / "unins000.exe", *QUIET)
        gone(APP)

    repeated(once)


def copy_again(_: Path) -> None:
    """The same files at the same place with the same rights, but nothing of our installer."""

    def once(number: int) -> None:
        note(f"copy {number}")
        shutil.copytree(Path("dist/Prohori"), APP)
        note(f"rights {number}")
        for what in (("/setowner", "*S-1-5-32-544"), ("/reset",)):
            call("icacls.exe", APP, *what, "/T", "/Q")
        note(f"delete {number}")
        shutil.rmtree(APP)

    repeated(once)


def tray_again(_: Path) -> None:
    def once(number: int) -> None:
        note(f"tray {number}")
        app = Path("dist/Prohori/prohori-desktop.exe").absolute()
        with tempfile.TemporaryFile() as out:
            done = subprocess.run(  # noqa: S603
                [app, "--beside-test"], check=False, timeout=200, stdout=out, stderr=out
            )
            out.seek(0)
            said = out.read().decode("utf-8", "replace")
        if done.returncode:
            print(f"round {number}: {done.returncode} {said}", flush=True)
            for file in Path(os.environ["RUNNER_TEMP"]).glob("stacks-*.txt"):
                print(file.read_text(encoding="utf-8", errors="replace"), flush=True)
            raise SystemExit(1)

    repeated(once)


def copy_first(_: Path) -> None:
    """What the installer does to the disk, without it: the control group."""
    for number in range(1, 6):
        note(f"copy {number}")
        shutil.copytree(Path("dist/Prohori"), APP)
        for what in (("/setowner", "*S-1-5-32-544"), ("/reset",)):
            call("icacls.exe", APP, *what, "/T", "/Q")
        shutil.rmtree(APP)


KEPT = Path("C:/standstill")
WORDS = ("GITHUB_ACTIONS", "GITHUB_REPOSITORY", "GITHUB_SHA", "GH_TOKEN", "MACHINE", "RUNNER_TEMP")


def after_a_restart() -> None:
    """Have this machine tell why, should Windows start again in the middle of it."""
    KEPT.mkdir(exist_ok=True)
    words = {word: os.environ[word] for word in WORDS}
    (KEPT / "words.json").write_text(json.dumps(words), encoding="utf-8")
    shutil.copytree(Path("scripts"), KEPT / "scripts", dirs_exist_ok=True)
    (KEPT / "boot.cmd").write_text(
        f'cd /d {KEPT}\n"{sys.executable}" -m scripts.standstill boot\n', encoding="utf-8"
    )
    task = ("schtasks.exe", "/Create", "/F", "/TN", "standstill", "/SC", "ONSTART", "/RU", "SYSTEM")
    call(*task, "/TR", str(KEPT / "boot.cmd"))


def boot() -> None:
    script = (
        "Get-WinEvent -FilterHashtable @{LogName='System';Id=1001,41,6008,1074;"
        "StartTime=(Get-Date).AddHours(-1)} -ErrorAction SilentlyContinue | ForEach-Object { "
        "'{0:HH:mm:ss} {1} {2}' -f $_.TimeCreated.ToUniversalTime(), $_.Id, "
        "($_.Message -replace '\\s+',' ') }"
    )
    said = "nothing in the log"
    for number in range(1, 21):
        time.sleep(10)
        try:
            tell(f"restarted; last {NOTE.read_text(encoding='utf-8')}", " restart")
            shell = ("powershell", "-NoProfile", "-Command", script)
            said = call(*shell).strip() or said
            for line, text in enumerate(said.splitlines()[:6]):
                tell(text, f" event {line}")
            return
        except (OSError, SystemExit) as error:
            print(number, error, flush=True)


def watch() -> None:
    began = [0.0]  # when the start of a small program began; 0 when none is going on

    def starts() -> None:
        while True:
            began[0] = time.monotonic()
            subprocess.run(["cmd.exe", "/c", "exit"], check=False)  # noqa: S607
            began[0] = 0.0
            time.sleep(3)

    after_a_restart()
    threading.Thread(target=starts, daemon=True).start()
    while True:
        part = NOTE.read_text(encoding="utf-8") if NOTE.exists() else "-"
        waits = time.monotonic() - began[0] if began[0] else 0.0
        now = time.strftime("%H:%M:%S", time.gmtime())
        try:
            tell(f"{now} | {part} | start waits {waits:.0f}s | {room()}")
        except OSError as error:
            print(now, part, error, flush=True)
        time.sleep(50)


def main() -> int:
    if sys.argv[1] == "boot":
        os.environ.update(json.loads((KEPT / "words.json").read_text(encoding="utf-8")))
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("this runs on GitHub's throw-away machines only", file=sys.stderr)
        return 2
    what = sys.argv[1]
    if what == "watch":
        watch()
    if what == "boot":
        # NOTE was read from the environment of this start, which has no RUNNER_TEMP yet
        globals()["NOTE"] = Path(os.environ["RUNNER_TEMP"]) / "part.txt"
        boot()
        return 0
    packed = Path(sys.argv[2])
    NOTE.write_text(f"{what} {time.strftime('%H:%M:%S', time.gmtime())}", encoding="utf-8")
    parts = {
        "install": install,
        "over": install,
        "programs": programs,
        "service": service,
        "update": update,
        "broken1": lambda _: broken("base_library.zip"),
        "broken2": lambda _: broken("prohori/rules"),
        "remove": remove,
        "installer-again": installer_again,
        "copy-again": copy_again,
        "tray-again": tray_again,
        "copy-first": copy_first,
    }
    parts[what](packed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
