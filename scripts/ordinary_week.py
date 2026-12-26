# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A week of made-up ordinary work on the made-up PC, under the level ``protect`` (step 96).

Nobody attacks here. Somebody surfs, writes documents, plays, updates programs, builds software
and cleans up; the background programs of a PC run beside. Every alert is a false one, and every
action would have stopped an honest program. The memory and the processor time of the service's
core are measured day by day, so that growth shows.

    python scripts/ordinary_week.py [--days 7] [--out results/ordinary_week.json]

What it cannot show: the same person wrote the rules and this week. ``scripts/ordinary_work.py``
runs real programs on GitHub's Windows instead.
"""

import argparse
import gc
import json
import random
import tempfile
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records
from prohori.endpoint.os import FakeOS
from prohori.endpoint.policy.templates import Level, document
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore
from prohori.version import __version__

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "ordinary_week.json"
FILES = "C:\\Program Files\\"
HOME = "C:\\Users\\me\\"
CHROME = FILES + "Google\\Chrome\\Application\\chrome.exe"
WORD = FILES + "Microsoft Office\\root\\Office16\\WINWORD.EXE"
TEAMS = HOME + "AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe"
SYNC = HOME + "AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe"
CODE = HOME + "AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe"
GIT = FILES + "Git\\cmd\\git.exe"
NODE = FILES + "nodejs\\node.exe"
PYTHON = HOME + "AppData\\Local\\Programs\\Python\\Python313\\python.exe"
SHELL = "C:\\Windows\\System32\\cmd.exe"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
ZIP = FILES + "7-Zip\\7zG.exe"
GAME = "D:\\Games\\Racing\\race.exe"
UPDATER = "C:\\Program Files (x86)\\Google\\Update\\GoogleUpdate.exe"
HELPER = "C:\\Windows\\System32\\svchost.exe"
SITES = [f"site{n}.example" for n in range(120)]
HOURS = range(8, 23)
#: What the made-up PC itself keeps (its files and the calls made to it) is not Prohori's.
OF_THE_PC = (
    tracemalloc.Filter(False, "*fake.py"),
    tracemalloc.Filter(False, "*ordinary_week.py"),
    tracemalloc.Filter(False, "*tracemalloc.py"),
)


class Week:
    """What the person at this PC does, one kind of work per method."""

    def __init__(self, machine: FakeOS, core: ServiceCore, seed: int) -> None:
        self.machine, self.core = machine, core
        self.random = random.Random(seed)  # noqa: S311 - the same week every time
        self.events = 0
        self.documents = 0
        self.teams = machine.start_process(TEAMS)
        self.sync = machine.start_process(SYNC)
        self.background = machine.start_process(HELPER)
        self.chrome = machine.start_process(CHROME)

    def tell(self) -> None:
        events = self.machine.take_events()
        self.events += len(events)
        self.core.feed(events)

    def wait(self, seconds: float) -> None:
        self.machine.advance(seconds)
        self.core.tick()

    def _address(self) -> str:
        return f"198.51.100.{self.random.randint(1, 254)}"

    def surf(self) -> None:
        tab = self.machine.start_process(CHROME, parent=self.chrome.pid)
        for site in self.random.sample(SITES, self.random.randint(3, 15)):
            self.machine.resolve(site, by=self.chrome.pid, answers=(self._address(),))
            for _ in range(self.random.randint(1, 6)):
                self.machine.connect(self._address(), 443, by=self.chrome.pid, domain=site)
            self.tell()
            self.wait(self.random.uniform(5, 60))
        if self.random.random() < 0.3:
            path = f"{HOME}Downloads\\paper-{self.random.randint(1, 999)}.pdf"
            self.machine.write_file(path, by=self.chrome.pid, size=90_000, entropy=7.6)
        self.machine.end_process(tab.pid)

    def write(self) -> None:
        word = self.machine.start_process(WORD)
        self.documents += 1
        for _ in range(self.random.randint(2, 8)):
            path = f"{HOME}Documents\\letter-{self.documents}.docx"
            self.machine.write_file(path, by=word.pid, size=20_000, entropy=7.4)
            self.tell()
            self.wait(self.random.uniform(60, 400))
        self.machine.end_process(word.pid)

    def build(self) -> None:
        """An editor's terminal: git, a package manager, a build, and its many small files."""
        code = self.machine.start_process(CODE)
        shell = self.machine.start_process(SHELL, parent=code.pid)
        for args in ("status", "fetch origin", "pull --ff-only"):
            git = self.machine.start_process(
                GIT, parent=shell.pid, command_line=f'"{GIT}" {args}', folder=HOME + "shop"
            )
            if args != "status":
                self.machine.connect("203.0.113.40", 443, by=git.pid, domain="git.example")
            self.machine.end_process(git.pid)
        node = self.machine.start_process(NODE, parent=shell.pid, folder=HOME + "shop")
        for number in range(self.random.randint(40, 160)):
            path = f"{HOME}shop\\dist\\part-{number}.js"
            self.machine.write_file(path, by=node.pid)
            if number % 20 == 0:
                self.tell()
                self.wait(0.2)
        python = self.machine.start_process(PYTHON, parent=shell.pid, folder=HOME + "shop")
        for number in range(self.random.randint(5, 30)):
            self.machine.write_file(f"{HOME}shop\\.cache\\{number}.bin", by=python.pid)
            self.machine.delete_file(f"{HOME}shop\\.cache\\{number}.bin", by=python.pid)
        self.tell()
        for process in (python, node, shell, code):
            self.machine.end_process(process.pid)

    def script(self) -> None:
        """A script somebody uses for work, signed or not, that hides nothing."""
        shell = self.machine.start_process(
            POWERSHELL, command_line=f"powershell -NoProfile -File {HOME}tools\\report.ps1"
        )
        self.machine.run_script(
            "Get-ChildItem $HOME\\Documents -Filter *.docx | Measure-Object Length -Sum | "
            "Export-Csv report.csv",
            by=shell.pid,
        )
        self.tell()
        self.machine.end_process(shell.pid)

    def play(self) -> None:
        game = self.machine.start_process(GAME)
        for _ in range(self.random.randint(5, 20)):
            self.machine.use(game.pid, cpu_seconds=100, memory_bytes=3 * 1024**3)
            self.machine.connect("203.0.113.80", 27015, by=game.pid, domain="play.example")
            self.tell()
            self.wait(180)
        self.machine.end_process(game.pid)

    def tidy(self) -> None:
        """Photos of a holiday packed into one archive, some of the originals thrown away."""
        photos = [f"{HOME}Pictures\\trip\\{n:03d}.jpg" for n in range(self.random.randint(10, 30))]
        for path in photos:
            self.machine.write_file(path, by=self.sync.pid, size=4_000, entropy=7.9)
        pack = self.machine.start_process(ZIP)
        self.machine.write_file(f"{HOME}Pictures\\trip.7z", by=pack.pid, size=90_000, entropy=7.99)
        self.tell()
        for path in photos[: len(photos) // 3]:
            self.machine.delete_file(path, by=pack.pid)
        self.tell()
        self.machine.end_process(pack.pid)

    def hum(self) -> None:
        """What a PC does by itself, at regular times."""
        self.machine.connect("203.0.113.10", 443, by=self.teams.pid, domain="chat.example")
        self.machine.connect("203.0.113.20", 443, by=self.sync.pid, domain="files.example")
        self.machine.resolve("time.example", by=self.background.pid)
        if self.random.random() < 0.05:
            update = self.machine.start_process(UPDATER)
            self.machine.connect("203.0.113.30", 443, by=update.pid, domain="update.example")
            self.machine.end_process(update.pid)
        self.tell()


def measure(days: int, seed: int = 1) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="prohori-week-") as name:
        folder = Path(name)
        machine = FakeOS()
        policy = folder / "policy.yml"
        policy.write_text(document(Level.PROTECT), encoding="utf-8")
        log = AuditLog(
            folder / "audit", clock=machine.now, keys=MemoryKeyStore(b"w" * 32), fsync=False
        )
        core = ServiceCore(machine, log, builtin(), policy_file=policy)
        core.start()
        week = Week(machine, core, seed)
        work = [week.surf, week.surf, week.surf, week.write, week.write, week.build, week.script]
        rare = [week.play, week.tidy]
        rows: list[dict[str, Any]] = []
        tracemalloc.start()
        for day in range(1, days + 1):
            before, began = week.events, time.process_time()
            for _hour in HOURS:
                for _ in range(8):
                    week.random.choice(work if week.random.random() < 0.9 else rare)()
                    for _ in range(12):
                        week.hum()
                        week.wait(10)
            for _ in range(9 * 6):  # the night
                week.hum()
                week.wait(600)
            used = time.process_time() - began
            gc.collect()
            held = sum(
                s.size
                for s in tracemalloc.take_snapshot().filter_traces(OF_THE_PC).statistics("filename")
            )
            count = week.events - before
            rows.append(
                {
                    "day": day,
                    "events": count,
                    "memory_mb": round(held / 1024**2, 1),
                    "ms_per_event": round(1000 * used / count, 2),
                }
            )
            print(rows[-1], flush=True)
        tracemalloc.stop()
        records = list(read_records(folder / "audit"))
        alerts = Counter(r["data"]["rule"] for r in records if r["kind"] == "alert")
        actions = Counter(
            r["data"]["action"]
            for r in records
            if r["kind"] == "action" and r["data"].get("phase") == "intent"
        )
        core.on_stop("done")
        log.close()
    return {
        "version": __version__,
        "seed": seed,
        "days": rows,
        "alerts": dict(sorted(alerts.items())),
        "actions": dict(sorted(actions.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--out", type=Path, default=RESULTS)
    args = parser.parse_args()
    result = measure(args.days)
    args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    print("alerts:", result["alerts"], "actions:", result["actions"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
