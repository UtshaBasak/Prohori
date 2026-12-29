# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The installer's trial cut into its parts, to find the one in which GitHub's machine stands still.

python -m scripts.standstill watch          # beside it: tells GitHub how the machine is
python -m scripts.standstill PART packed    # one part, on GitHub's throw-away machines only
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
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


def tell(text: str) -> None:
    """One line at GitHub, from this process alone: a machine that stands still starts no other."""
    where = f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}"
    body = {"state": "success", "context": os.environ["MACHINE"], "description": text[:139]}
    request = urllib.request.Request(  # noqa: S310 - GitHub's own address
        f"{where}/statuses/{os.environ['GITHUB_SHA']}",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}"},
    )
    with urllib.request.urlopen(request, timeout=20) as answer:  # noqa: S310
        answer.read()


def last_records() -> str:
    try:
        lines = (RECORDS / "audit" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
        return " ".join(str(json.loads(line).get("kind")) for line in lines[-4:])
    except (OSError, ValueError):
        return "-"


def watch() -> None:
    began = [0.0]  # when the start of a small program began; 0 when none is going on

    def starts() -> None:
        while True:
            began[0] = time.monotonic()
            subprocess.run(["cmd.exe", "/c", "exit"], check=False)  # noqa: S607
            began[0] = 0.0
            time.sleep(3)

    threading.Thread(target=starts, daemon=True).start()
    told, when = "", 0.0
    while True:
        part = NOTE.read_text(encoding="utf-8") if NOTE.exists() else "-"
        since = time.monotonic() - when
        if since > 45 or (part != told and since > 9):
            waits = time.monotonic() - began[0] if began[0] else 0.0
            now = time.strftime("%H:%M:%S", time.gmtime())
            try:
                tell(f"{now} | {part} | start waits {waits:.0f}s | {last_records()}")
            except OSError as error:
                print(now, part, error, flush=True)
            told, when = part, time.monotonic()
        time.sleep(1)


def main() -> int:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("this runs on GitHub's throw-away machines only", file=sys.stderr)
        return 2
    what = sys.argv[1]
    if what == "watch":
        watch()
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
    }
    parts[what](packed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
