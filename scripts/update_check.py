# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Update an older Prohori with a service and data to a newer one (step 96, ADR-0188).

    python scripts/update_check.py OLD NEW [--old-build DIR] [--new-build DIR] --out update.json

OLD and NEW are two installed commands. The old service is installed, given a policy and an alert,
and removed the way the guide says (its data stay). Then the new one is installed: the policy must
be in force, every record of the old one must be there and verify, and an alert must come. It
changes the computer it runs on, so it runs on GitHub's throw-away machines only.
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DATA = {
    "win32": Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "Prohori",
    "linux": Path("/var/lib/prohori"),
}
SYSTEM = {"win32": "windows", "linux": "linux"}
POLICY = """version: 1
mode: ask
allow:
  - id: kept
    rule: PRH-EXEC-001
    match: {process.name: made-up.exe}
    reason: has to outlive the update
    owner: test
    expires: 2099-01-01
"""


class Check:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def run(self, program: str, *args: str, codes: tuple[int, ...] = (0,)) -> str:
        done = subprocess.run(  # noqa: S603 - the programs under test
            [program, *args],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=300,
            check=False,
            env={**os.environ, "PYTHONUTF8": "1", "NO_COLOR": "1", "COLUMNS": "160"},
        )
        said = done.stdout + done.stderr
        print("$ prohori", *args, "->", done.returncode, said[-1200:], flush=True)
        if done.returncode not in codes or "Traceback" in said:
            msg = f"prohori {' '.join(args)}: exit code {done.returncode}"
            raise AssertionError(msg)
        return done.stdout

    def told(self, what: str, good: bool, why: str = "") -> None:
        print("OK " if good else "FAILED", what, why, flush=True)
        self.rows.append({"command": what, "args": "", "result": "ok" if good else "failed"})
        if not good:
            self.rows[-1]["why"] = why


def _records(check: Check, program: str) -> list[dict[str, Any]]:
    said = check.run(
        program, "audit", "show", "--dir", str(DATA[sys.platform] / "audit"), "--last", "5000",
        "-f", "json",
    )  # fmt: skip
    return [json.loads(line) for line in said.splitlines() if line.startswith("{")]


def _wait_for_alert(check: Check, program: str, more_than: int) -> int:
    deadline = time.monotonic() + 60
    while True:
        alerts = sum(r.get("kind") == "alert" for r in _records(check, program))
        if alerts > more_than or time.monotonic() > deadline:
            return alerts
        time.sleep(3)


def update(old: str, new: str, old_build: str, new_build: str) -> list[dict[str, Any]]:
    check = Check()
    policy = DATA[sys.platform] / "policy.yml"
    old_from = ("--from", old_build) if old_build else ()
    new_from = ("--from", new_build) if new_build else ()
    check.run(old, "service", "install", *old_from, "--yes")
    policy.write_text(POLICY, encoding="utf-8")
    check.run(old, "policy", "reload")
    check.run(old, "drill", "pc", codes=(0, 1, 3))
    alerts = _wait_for_alert(check, old, 0)
    check.told("the old version raised an alert", alerts > 0, f"{alerts} alerts")
    before = _records(check, old)
    check.run(old, "service", "uninstall", "--yes")
    check.told("the old version left its data", policy.exists() and bool(before))

    check.run(new, "service", "install", *new_from, "--yes")
    status = json.loads(check.run(new, "service", "status", "-f", "json"))
    check.told("the policy is in force", status.get("mode") == "ask", str(status.get("mode")))
    check.told("the exception is kept", policy.read_text(encoding="utf-8") == POLICY)
    after = _records(check, new)
    known = {json.dumps(r, sort_keys=True) for r in after}
    lost = [r for r in before if json.dumps(r, sort_keys=True) not in known]
    check.told("every old record is there", not lost, f"{len(lost)} of {len(before)} lost")
    audit = str(DATA[sys.platform] / "audit")
    check.run(new, "audit", "verify", "--dir", audit)
    check.told("the audit log verifies across the update", True)
    for command in (["summary"], ["story", "list"], ["respond", "list"], ["startup", "list"]):
        check.run(new, *command)
    check.told("the new commands read the old data", True)
    count = sum(r.get("kind") == "alert" for r in after)
    check.run(new, "drill", "pc", codes=(0, 1, 3))
    alerts = _wait_for_alert(check, new, count)
    check.told("the new version raises an alert", alerts > count, f"{alerts} alerts")
    check.run(new, "service", "uninstall", "--yes", "--remove-data")
    check.told("nothing is left", not DATA[sys.platform].exists())
    return check.rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--old-build", default="")
    parser.add_argument("--new-build", default="")
    parser.add_argument("--old-version", default="1.8.0")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise SystemExit("this changes the computer; it runs on GitHub's throw-away machines only")
    rows: list[dict[str, Any]] = []
    try:
        rows = update(args.old, args.new, args.old_build, args.new_build)
    except (AssertionError, subprocess.SubprocessError, ValueError, OSError) as error:
        rows.append({"command": "the update", "args": "", "result": "failed", "why": str(error)})
        print("FAILED", error, flush=True)
    result = {
        "system": SYSTEM[sys.platform],
        "variant": f"updated from {args.old_version}",
        "version": "",
        "rows": rows,
    }
    args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    return 1 if any(row["result"] == "failed" for row in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
