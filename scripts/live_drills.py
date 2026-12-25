# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Collect what the live tests measured on GitHub's Windows runners (step 75b, ADR-0143).

Each live drill calls :func:`measured` with the seconds until Prohori alerted or acted. With
``PROHORI_MEASURED`` set, that is written down; the workflow keeps the file as the artifact
``live-drills-*``. This script puts the files of several runs together:

    gh run download RUN_ID -p "live-drills-*" -D runs/RUN_ID
    uv run python scripts/live_drills.py runs/*/*/live-drills.jsonl

It writes ``results/live_drills.json``; ``scripts/generate_results_table.py`` makes the table in
``docs/ENDPOINT.md`` from it.
"""

import argparse
import json
import os
import statistics
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results" / "live_drills.json"


@dataclass(frozen=True)
class Drill:
    #: Of the coverage table in docs/ENDPOINT.md.
    sector: str
    words: str
    #: What is measured.
    until: str
    #: Seconds it may take. A live test that takes longer fails.
    limit: float


DRILLS = {
    "hidden-powershell": Drill("S1.10", "Hidden PowerShell with an encoded command", "frozen", 5),
    "disguised-script": Drill("S2.3", "PowerShell script written to hide itself", "frozen", 5),
    "downloaded-program": Drill("S1.2", "Downloaded program without a signature", "held", 5),
    "unsigned-program": Drill("S1.2", "Unsigned program started the first time", "held", 5),
    "decoy": Drill("S1.3", "Program that rewrites a folder", "frozen", 10),
    "in-place": Drill("S1.3", "Program that changes files in place", "whole tree frozen", 10),
    "renamed": Drill("S1.3", "Program that renames and changes files", "whole tree frozen", 10),
    "slow": Drill("S1.3", "The same, one file a second", "whole tree frozen", 10),
    "replaced": Drill("S1.3", "Program that leaves random files", "whole tree frozen", 10),
    "strange-endings": Drill("S1.3", "Program that encrypts in place and renames", "alerted", 10),
    "from-image": Drill("S1.2", "Unsigned program started from a disk image", "alerted", 5),
    "false-passwords": Drill("S5.1", "Program that opens false passwords", "alerted", 5),
    "side-loaded": Drill("S1.10", "Library put under an honest program", "alerted", 5),
    "keyboard": Drill("S1.6", "Script that follows the keyboard", "alerted", 5),
    "browser-memory": Drill("S1.5", "Program that may read a browser's memory", "alerted", 5),
    "blocklisted": Drill("S1.9", "Unsigned program that reaches a listed address", "alerted", 5),
    "made-up-names": Drill("S1.9", "Unsigned program that looks up made-up names", "alerted", 60),
    "rhythm": Drill("S1.9", "Unsigned program that reports every 6 seconds", "alerted", 120),
    "waits": Drill("S1.9", "Unsigned program that waits for calls", "alerted", 45),
    "watched-file": Drill("S1.3", "Change of a file you watch", "alerted", 90),
    "port-sweep": Drill("S1.1", "Program that tries many ports", "frozen", 10),
    "cpu-slowed": Drill("S1.8", "Program that takes the processor", "slowed down", 60),
    "cpu-frozen": Drill("S1.8", "The same, when it goes on", "frozen", 120),
    "password-reader": Drill("S5.1", "Program that reads saved passwords", "frozen", 5),
    "microphone": Drill("S1.5", "Unknown program at the microphone", "alerted", 15),
    "agent-deletes": Drill("S3.1", "AI agent's program that deletes files", "alerted", 10),
    "authority": Drill("S5.2", "Added certificate authority", "alerted", 45),
    "boot-file": Drill("S6.2", "Unsigned file where the PC starts from", "alerted", 90),
    "driver": Drill("S1.4", "Unsigned driver registered", "alerted", 120),
}


def _note(row: dict[str, Any]) -> None:
    target = os.environ.get("PROHORI_MEASURED")
    if target:
        row["run"] = os.environ.get("GITHUB_RUN_ID", "")
        row["commit"] = os.environ.get("GITHUB_SHA", "")[:12]
        with Path(target).open("a", encoding="utf-8", newline="\n") as file:
            file.write(json.dumps(row) + "\n")


def lost(drill: str, files: int, of: int) -> None:
    """Note how many files a drill against ransomware had changed when it stood still."""
    print(f"LOST {drill}: {files} of {of} files")
    _note({"drill": drill, "lost": files, "of": of})


def measured(drill: str, seconds: float) -> None:
    """Note what a live drill took, and fail when that is over its limit."""
    known = DRILLS[drill]
    print(f"MEASURED {drill}: {known.until} after {seconds:.2f} s (limit {known.limit:g} s)")
    _note({"drill": drill, "seconds": round(seconds, 2)})
    if seconds > known.limit:
        msg = f"{drill} took {seconds:.2f} s, the limit is {known.limit:g} s"
        raise AssertionError(msg)


def combine(files: list[Path]) -> dict[str, Any]:
    """The results of several runs; every drill has to be in at least one."""
    rows = [
        json.loads(line)
        for file in files
        for line in file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    times: dict[str, list[float]] = {name: [] for name in DRILLS}
    gone: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if "lost" in row:
            gone.setdefault(row["drill"], []).append(row)
        else:
            times[row["drill"]].append(float(row["seconds"]))
    missing = [name for name, found in times.items() if not found]
    if missing:
        msg = f"no measurement of {', '.join(missing)}"
        raise SystemExit(msg)
    return {
        "runner": "windows-latest",
        "runs": sorted({row["run"] for row in rows}),
        "drills": {
            name: {
                **asdict(DRILLS[name]),
                "times": len(found),
                "median": round(statistics.median(found), 2),
                "slowest": max(found),
            }
            for name, found in times.items()
        },
        "files_lost": {
            name: {
                "of": gone[name][0]["of"],
                "times": len(gone[name]),
                "median": statistics.median(row["lost"] for row in gone[name]),
                "most": max(row["lost"] for row in gone[name]),
            }
            for name in DRILLS
            if name in gone
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("files", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, default=RESULTS)
    args = parser.parse_args(argv)
    text = json.dumps(combine(args.files), indent=2) + "\n"
    args.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
