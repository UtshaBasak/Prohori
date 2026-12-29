# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Install Prohori from its installer as a user would, start it, remove it, and look what is left.

It changes the computer it runs on, so it runs on GitHub's throw-away machines only.

    python scripts/try_installer.py packed
"""

import argparse
import contextlib
import importlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def call(*words: str | Path, codes: tuple[int, ...] = (0,), seconds: float = 300) -> str:
    """Run a program and return what it said. The words go into a file and not through a pipe: a
    program that it started may keep a pipe open, and then the time limit of Python never ends."""
    name = Path(str(words[0])).name
    line = f"{name} {' '.join(str(w) for w in words[1:])}"
    note = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir())) / "part.txt"
    short = " ".join(Path(str(w)).name for w in words[:6])
    note.write_text(f"{time.strftime('%H:%M:%S', time.gmtime())} {short}"[:70], encoding="utf-8")
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        started = subprocess.Popen(  # noqa: S603 - the installer and the programs under test
            [str(w) for w in words], stdin=subprocess.DEVNULL, stdout=out, stderr=err
        )
        late = False
        try:
            code = started.wait(seconds)
        except subprocess.TimeoutExpired:
            late, code = True, -1
            if sys.platform == "win32":
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    print(running(), flush=True)
            started.kill()
        texts = []
        for file in (out, err):
            file.seek(0)
            texts.append(file.read().decode("utf-8", "replace").replace("\r\n", "\n"))
    print(f"[{'late' if late else code}] {line}", flush=True)
    if late:
        raise SystemExit(f"{line} did not end in {seconds:g} seconds: {' '.join(texts)[-3000:]}")
    if code not in codes:
        raise SystemExit(f"it ended with {code}: {''.join(texts)[-1500:]}")
    return texts[0]


def running() -> str:
    """Our programs that run right now, to see what something waits for."""
    script = (
        "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'prohori' } | "
        "ForEach-Object { '{0} from {1}: {2}' -f $_.ProcessId, $_.ParentProcessId, $_.CommandLine }"
    )
    shell = ["powershell", "-NoProfile", "-Command", script]
    done = subprocess.run(shell, capture_output=True, timeout=60, check=False)  # noqa: S603
    return done.stdout.decode("utf-8", "replace")


#: Where the installer for Windows puts the app: for administrators to change only.
APP = Path(os.environ.get("PROGRAMFILES", "C:/Program Files")) / "Prohori App"


def check(true: bool, what: str) -> None:
    if not true:
        raise SystemExit(f"not so: {what}")


def try_programs(app: Path, cli: Path) -> None:
    check(
        "the pages answer" in call(app, "--self-test"),
        '"the pages answer" in call(app, "--self-test")',
    )
    check(
        call(cli, "--version").startswith("prohori "),
        'call(cli, "--version").startswith("prohori ")',
    )
    with tempfile.TemporaryDirectory() as folder:
        call(cli, "demo", "--out", Path(folder) / "demo")


def one(folder: Path, pattern: str) -> Path:
    (found,) = folder.glob(pattern)
    return found.absolute()


def gone(path: Path) -> None:
    """The remover of Windows ends a moment before its last file."""
    for _ in range(60):
        if not path.exists():
            return
        time.sleep(1)
    raise SystemExit(f"still there: {path}")


def machine_path() -> str:
    winreg: Any = importlib.import_module("winreg")  # Windows only
    where = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, where) as key:
        return str(winreg.QueryValueEx(key, "Path")[0])


def who_may_change(place: Path) -> list[str]:
    """What is wrong with the rights: nobody but Windows' own accounts may write there, not the
    user and not everybody, and none of it may belong to them, since an owner can change the rights.
    A list, so that one fault does not hide what the rest of the trial would find."""
    wrong = []
    for path in (
        place,
        place / "prohori-desktop.exe",
        place / "unins000.exe",
        place / "service",
        place / "service" / "prohori-service.exe",
        place / "service" / "_internal",
    ):
        wrong += writers(path)
    script = (
        f"@(Get-Item -LiteralPath '{place}') + @(Get-ChildItem -LiteralPath '{place}' -Recurse "
        "-Force) | Get-Acl | "
        "ForEach-Object { $_.GetOwner([Security.Principal.SecurityIdentifier]).Value } | "
        "Group-Object | ForEach-Object { $_.Name + ' ' + $_.Count }"
    )
    owners = call("powershell", "-NoProfile", "-Command", script).split("\n")
    print("owners:", owners)
    found = [line for line in owners if line.strip()]
    if not found or any(not line.startswith("S-1-5-32-544 ") for line in found):
        wrong.append(f"owners {found}")
    return wrong


def writers(path: Path) -> list[str]:
    said = call("icacls", path)
    print(said)
    wrong = []
    for who in ("Users:", "Everyone:", "Authenticated Users:", f"{os.environ['USERNAME']}:"):
        rights = [ln.rpartition(who)[2] for ln in said.splitlines() if who in ln]
        if any(re.search(r"\((F|M|W|WD|AD)[,)]", r) for r in rights):
            wrong.append(f"{path}: {who} {rights}")
    return wrong


def windows(packed: Path) -> None:
    setup = one(packed, "prohori-setup-*.exe")
    place = APP
    menu = Path(os.environ["PROGRAMDATA"], "Microsoft/Windows/Start Menu/Programs/Prohori.lnk")
    reports = Path.home() / "Documents" / "Prohori reports" / "kept.txt"
    reports.parent.mkdir(parents=True, exist_ok=True)
    reports.write_text("mine", encoding="utf-8")
    before = machine_path()
    # Another folder is refused, and nothing of it is touched.
    other = Path(tempfile.mkdtemp())
    call(setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/DIR={other}", codes=(1, 7, 8))
    check(list(other.iterdir()) == [] and not place.exists(), "another folder is refused")
    for tasks in ("terminal", "terminal,desktop"):  # the second time over the first: an update
        call(setup, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", f"/TASKS={tasks}")
        check(menu.is_file(), "menu.is_file()")
        check(
            machine_path().split(";").count(str(place)) == 1,
            'machine_path().split(";").count(str(place)) == 1',
        )
        try_programs(place / "prohori-desktop.exe", place / "prohori.exe")
    wrong = who_may_change(place)
    # What the app's button does: the service out of the files that came along.
    cli = place / "prohori.exe"
    call(cli, "service", "install", "--from", place / "service", "--yes")
    said = call(cli, "service", "status")
    check("The Prohori service is running." in said, said)
    # An update: the same build again takes the place of the one that runs, and answers.
    builds = Path(os.environ["PROGRAMFILES"]) / "Prohori"
    (old,) = builds.iterdir()
    call(cli, "service", "update", "--from", place / "service", "--yes")
    said = call(cli, "service", "status")
    check("The Prohori service is running." in said, said)
    check(old not in builds.iterdir(), "the build before is gone")
    waiting = call(cli, "respond", "waiting", "-f", "json")
    check(json.loads(waiting) == [], f"Prohori asks about its own update: {waiting}")
    # New ones that cannot run: one that never starts, and one that ends once it runs, which
    # Windows then starts again by itself. The one before comes back both times.
    (kept,) = builds.iterdir()
    for number, part in enumerate(("base_library.zip", "prohori/rules")):
        broken = Path(tempfile.mkdtemp()) / f"service{number}"
        shutil.copytree(place / "service", broken)
        spoiled = broken / "_internal" / part
        check(spoiled.exists(), f"{part} is in the build")
        spoiled.write_bytes(b"") if spoiled.is_file() else shutil.rmtree(spoiled)
        call(kept / "prohori-service.exe", "--admin", "update", "--source", broken, codes=(12,))
        said = call(cli, "service", "status")
        check("The Prohori service is running." in said, said)
        check(list(builds.iterdir()) == [kept], "only the build before is there")
    # A removal that asks nobody, as winget's, takes the protection off, too, and keeps the records.
    call(place / "unins000.exe", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
    gone(place)
    # The remover's own program cannot delete itself; Windows does it at the next start.
    check(not builds.exists() or list(builds.iterdir()) == [kept], "nothing but that is left")
    call("sc.exe", "query", "Prohori", codes=(1060,))
    records = Path(os.environ["PROGRAMDATA"]) / "Prohori"
    check(records.is_dir(), "the records are kept")
    shutil.rmtree(records, ignore_errors=True)
    gone(menu)
    check(machine_path() == before, "machine_path() == before")
    check(
        reports.read_text(encoding="utf-8") == "mine",
        'reports.read_text(encoding="utf-8") == "mine"',
    )
    check(not wrong, f"only administrators change the app: {wrong}")


def macos(packed: Path) -> None:
    image, app = one(packed, "prohori-*.dmg"), Path("/Applications/Prohori.app")
    with tempfile.TemporaryDirectory() as mount:
        call("hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", mount, image)
        call("cp", "-R", Path(mount) / "Prohori.app", app)
        for _ in range(10):  # the system may still be looking at the new files
            call("hdiutil", "detach", "-quiet", mount, codes=(0, 16))
            if not os.path.ismount(mount):
                break
            time.sleep(3)
    inside = app / "Contents" / "MacOS"
    call("codesign", "--verify", "--deep", app)
    try_programs(inside / "prohori-desktop", inside / "prohori")
    shutil.rmtree(app)


def linux(packed: Path) -> None:
    image = one(packed, "prohori-*.AppImage")
    image.chmod(0o755)
    os.environ["APPIMAGE_EXTRACT_AND_RUN"] = "1"  # the machine may have no FUSE
    check(
        "the pages answer" in call(image, "--app", "--self-test"),
        '"the pages answer" in call(image, "--app", "--self-test")',
    )
    check(
        call(image, "--version").startswith("prohori "),
        'call(image, "--version").startswith("prohori ")',
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("packed", type=Path)
    args = parser.parse_args(argv)
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("this installs and removes programs; it runs on GitHub only", file=sys.stderr)
        return 2
    kinds: dict[str, Callable[[Path], None]] = {
        "Windows": windows,
        "Darwin": macos,
        "Linux": linux,
    }
    kinds[platform.system()](args.packed)
    print("installed, started and removed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
