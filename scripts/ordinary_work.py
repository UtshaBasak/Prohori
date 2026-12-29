# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Ordinary work with real programs, while Prohori protects the PC (step 96, ADR-0188).

    python scripts/ordinary_work.py path/to/prohori --build DIR --minutes 60 --out work.json

It installs the service and Sysmon's settings, puts the level ``protect`` into force and then does
what people do all day: clones and builds software in five languages, installs packages and a
program, browses, turns photos, packs documents, runs PowerShell scripts, cleans up. Nobody attacks,
so every alert is a false one, and every program held was an honest one. It changes the computer
it runs on, so it runs on GitHub's throw-away Windows only.

    python scripts/ordinary_work.py path/to/prohori --answer --out answers.json

Somebody sits at a real PC and lets go what was held for nothing. That is this second form: started
on its own beforehand, by Windows itself (what is held takes its own programs with it, and GitHub
ends what a step leaves behind). It looks every few seconds, waits :data:`THINKS` seconds, undoes
the action and writes down which it was.
"""

import argparse
import contextlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from collections import Counter
from pathlib import Path
from typing import Any, NoReturn

POWERSHELL = ("powershell", "-NoProfile", "-Command")
#: Through cmd: a program without a full path is looked for where this script runs.
OF_ENV = ("cmd", "/c", r"env\Scripts\python")
EDGE = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
AUDIT = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "Prohori" / "audit"
GO = 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("hello") }\n'
SCRIPT = """
$files = Get-ChildItem -Recurse -File | Sort-Object Length -Descending | Select-Object -First 20
$files | Select-Object Name, Length | Export-Csv sizes.csv -NoTypeInformation
Get-Service | Where-Object Status -eq Running | Out-File services.txt
Get-WinEvent -LogName System -MaxEvents 50 | Group-Object ProviderName | Out-File events.txt
Compress-Archive -Path *.csv, *.txt -DestinationPath report.zip -Force
"""

#: Name and commands of each kind of work; ``{n}`` is the number of the round.
WORK: dict[str, list[tuple[str, ...]]] = {
    "git": [
        ("git", "clone", "--quiet", "--depth", "50", "https://github.com/pallets/click", "click"),
        ("git", "-C", "click", "log", "--oneline", "-20"),
        ("git", "-C", "click", "gc", "--quiet"),
    ],
    "node": [
        ("cmd", "/c", "npm", "init", "-y"),
        ("cmd", "/c", "npm", "install", "--no-audit", "typescript", "webpack", "webpack-cli"),
        ("cmd", "/c", "npx", "tsc", "--init"),
    ],
    "python": [
        (sys.executable, "-m", "venv", "env"),
        (*OF_ENV, "-m", "pip", "install", "--quiet", "requests", "pandas"),
        (*OF_ENV, "-c", "import pandas; pandas.DataFrame({'a': [1]}).to_csv('a.csv')"),
    ],
    "dotnet": [
        ("dotnet", "new", "console", "--force", "-o", "app"),
        ("dotnet", "build", "--nologo", "app"),
    ],
    "go": [("go", "mod", "init", "example.com/hello"), ("go", "build", "-o", "hello.exe", ".")],
    "browser": [
        (EDGE, "--headless=new", "--disable-gpu", "--screenshot=a.png", "https://example.com"),
        (EDGE, "--headless=new", "--disable-gpu", "--dump-dom", "https://www.python.org"),
    ],
    "scripts": [
        ("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "report.ps1"),
        (*POWERSHELL, "Invoke-WebRequest https://www.python.org/robots.txt -OutFile robots.txt"),
        (*POWERSHELL, "Get-ComputerInfo | Out-File pc.txt; Get-Module -ListAvailable | Out-Null"),
    ],
    "packing": [
        ("7z", "a", "-bso0", "photos.7z", "photos"),
        ("7z", "x", "-bso0", "-ounpacked", "photos.7z"),
        ("cmd", "/c", "rmdir", "/s", "/q", "unpacked"),
        ("robocopy", "photos", "copy-of-photos", "/e", "/njh", "/njs", "/nfl", "/ndl"),
    ],
    "photos": [
        ("magick", "-size", "900x600", "plasma:", "-duplicate", "39", "photo-%02d.jpg"),
        ("magick", "mogrify", "-rotate", "90", "photo-*.jpg"),  # each file written over
        ("magick", "montage", "photo-*.jpg", "-geometry", "150x150", "sheet.png"),
    ],
    "installing": [("cmd", "/c", "choco", "install", "-y", "--no-progress", "notepadplusplus")],
    "tidying": [
        ("cmd", "/c", "schtasks", "/query", "/fo", "csv"),
        ("cmd", "/c", "ipconfig", "/flushdns"),
        ("cmd", "/c", "sc", "query", "type=", "service"),
    ],
}
ONCE = {"installing"}
#: How long the person at the PC needs to answer.
THINKS = 20.0
FINE = {"robocopy": range(8)}


def _prepare(kind: str, folder: Path) -> None:
    if kind == "go":
        (folder / "main.go").write_text(GO, encoding="utf-8")
    elif kind == "scripts":
        (folder / "report.ps1").write_text(SCRIPT, encoding="utf-8")
    elif kind == "packing":
        (folder / "photos").mkdir()
        for number in range(60):
            (folder / "photos" / f"{number:03d}.jpg").write_bytes(b"\xff\xd8" + os.urandom(90_000))


def _call(program: str, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - the installed program
        [program, *args], capture_output=True, encoding="utf-8", errors="replace", check=False
    )
    print("$ prohori", *args, "->", done.returncode, (done.stdout + done.stderr)[-600:], flush=True)
    if done.returncode:
        msg = f"prohori {' '.join(args)}: exit code {done.returncode}"
        raise SystemExit(msg)
    return done.stdout


def _load() -> dict[str, float]:
    """Memory and processor time of the service."""
    question = (
        "Get-Process prohori-service | ForEach-Object { "
        "'{0} {1}' -f ($_.PrivateMemorySize64 / 1MB), $_.TotalProcessorTime.TotalSeconds }"
    )
    said = subprocess.run(  # noqa: S603 - Windows' own shell
        [*POWERSHELL, question], capture_output=True, text=True, check=True
    ).stdout.split()
    return {"memory_mb": round(float(said[0]), 1), "processor_seconds": round(float(said[1]), 1)}


def _records(program: str) -> list[dict[str, Any]]:
    said = _call(program, "audit", "show", "--dir", str(AUDIT), "--last", "20000", "-f", "json")
    return [json.loads(line) for line in said.splitlines() if line.startswith("{")]


def work(minutes: float) -> tuple[int, list[str]]:
    """How many rounds were done, and what did not work."""
    end, rounds, troubles = time.monotonic() + 60 * minutes, 0, []
    while time.monotonic() < end:
        rounds += 1
        for kind, commands in WORK.items():
            if kind in ONCE and rounds > 1:
                continue
            folder = Path(tempfile.mkdtemp(prefix=f"work-{kind}-", dir=Path.home()))
            _prepare(kind, folder)
            for args in commands:
                try:
                    done = subprocess.run(  # noqa: S603 - the table above
                        args, cwd=folder, capture_output=True, timeout=300, check=False
                    )
                except (OSError, subprocess.TimeoutExpired) as error:
                    troubles.append(f"{kind}: {args[0]} {type(error).__name__}")
                    continue
                if done.returncode not in FINE.get(args[0], range(1)):
                    troubles.append(f"{kind}: {' '.join(args)[:80]} ended with {done.returncode}")
            shutil.rmtree(folder, ignore_errors=True)
        print(f"round {rounds}, {len(troubles)} troubles", flush=True)
    return rounds, troubles


def answer(program: str, out: Path) -> NoReturn:
    """The person at the PC."""
    let_go: list[dict[str, Any]] = []
    asked: set[str] = set()
    last = ""
    out.write_text("[]\n", encoding="utf-8")
    while True:
        time.sleep(5)
        try:
            said = subprocess.run(  # noqa: S603 - the installed program
                [program, "respond", "list", "-f", "json"],
                capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=60,
            )  # fmt: skip
            held = [a for a in json.loads(said.stdout)["actions"] if a["id"] not in asked]
            now = "it answers"
        except subprocess.TimeoutExpired:
            held, now = [], "no answer within a minute"
        except (ValueError, KeyError):  # the service does not run yet, or no longer
            held, now = [], (said.stdout + said.stderr).strip()[-300:]
        if now != last:
            print(time.strftime("%H:%M:%S"), now, flush=True)
            last = now
        if not held:
            continue
        time.sleep(THINKS)
        for action in held:
            asked.add(action["id"])
            done = subprocess.run(  # noqa: S603 - the installed program
                [program, "respond", "undo", str(action["id"])],
                capture_output=True, encoding="utf-8", errors="replace", check=False,
            )  # fmt: skip
            row = {k: action.get(k) for k in ("action", "target", "rule", "id")}
            let_go.append({**row, "undone": done.returncode == 0})
            print(json.dumps(let_go[-1]), (done.stdout + done.stderr)[-300:], flush=True)
        out.write_text(json.dumps(let_go, indent=1) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("program")
    parser.add_argument("--build", default="")
    parser.add_argument("--answer", action="store_true", help="let go what is held, until ended")
    parser.add_argument("--answers", type=Path, help="what the other one wrote down")
    parser.add_argument("--minutes", type=float, default=60)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or platform.system() != "Windows":
        raise SystemExit("this changes the computer; it runs on GitHub's throw-away Windows only")
    program = str(Path(args.program).absolute())
    if args.answer:
        log = args.out.with_suffix(".log").open("w", encoding="utf-8")
        with log, contextlib.redirect_stdout(log):
            try:
                answer(program, args.out)
            except Exception:
                print(traceback.format_exc(), flush=True)
                raise
    _call(program, "service", "install", "--from", args.build, "--yes")
    _call(program, "service", "sysmon", "--install", "--yes")
    _call(program, "policy", "init", "--level", "protect", "--yes")
    time.sleep(90)  # its first looks at the PC
    before, began, already = _load(), time.monotonic(), len(_records(program))
    rounds, troubles = work(args.minutes)
    time.sleep(20)
    after, took = _load(), time.monotonic() - began
    new = _records(program)[already:]
    alerts = [r["data"] for r in new if r.get("kind") == "alert"]
    acted = [r["data"] for r in new if r.get("kind") == "action"]
    status = json.loads(_call(program, "service", "status", "-f", "json"))
    result = {
        "minutes": round(took / 60, 1),
        "rounds": rounds,
        "events": status.get("events"),
        "alerts": dict(Counter(a["rule"] for a in alerts).most_common()),
        "examples": sorted({f"{a['rule']}: {a.get('title')}" for a in alerts}),
        "about": sorted(
            {f"{a['rule']}: {a['entities'].get('process.executable', '')}" for a in alerts}
        ),
        "actions": dict(Counter(a["action"] for a in acted if a.get("phase") == "intent")),
        "let_go": json.loads(args.answers.read_text(encoding="utf-8")) if args.answers else [],
        "troubles": troubles,
        "before": before,
        "after": after,
    }
    args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=1))
    _call(program, "service", "uninstall", "--yes", "--remove-data")
    if result["actions"]:  # everything here is honest work, so nothing may be held
        print(f"::error::Prohori acted against honest programs: {result['actions']}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
