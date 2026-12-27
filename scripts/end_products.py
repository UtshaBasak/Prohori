#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What GitHub tried of the app, the installers, the extensions, the website and the Action
(step 105, ADR-0212).

    python scripts/end_products.py COMMIT --out results/end_products.json

It asks GitHub (with ``gh``) for the workflow runs of one commit and writes down which of the steps
named here ran and how they ended. ``scripts/generate_results_table.py`` makes the table.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPOSITORY = "UtshaBasak/Prohori"
WINDOW = "The window opens and shows the first page"
EVERY = "Every command"
INSTALL = "Install it as a user does, start it and remove it"
MANAGERS = "Install and remove it with the package managers"
APP = {WINDOW: "the window opens", EVERY: "every command"}
#: Workflow, job, what it is, the system, and the steps that count with their words.
ROWS: tuple[tuple[str, str, str, str, dict[str, str]], ...] = (
    (
        "app.yml",
        "Build and try (windows-x64)",
        "The app",
        "Windows",
        APP
        | {
            INSTALL: "installed, protection turned on and updated, two broken updates taken back, "
            "removed",
            MANAGERS: "installed and removed with winget and Scoop",
        },
    ),
    (
        "app.yml",
        "Build and try (macos-arm64)",
        "The app",
        "macOS (Apple)",
        APP | {INSTALL: "disk image", MANAGERS: "installed and removed with Homebrew"},
    ),
    (
        "app.yml",
        "Build and try (macos-x64)",
        "The app",
        "macOS (Intel)",
        APP | {INSTALL: "disk image", MANAGERS: "installed and removed with Homebrew"},
    ),
    (
        "app.yml",
        "Build and try (linux-x64)",
        "The app",
        "Linux",
        APP | {INSTALL: "AppImage and archive"},
    ),
    (
        "extensions.yml",
        "Browser",
        "Browser extension",
        "Chromium",
        {"In a real Chromium, with the real Prohori": "connected with a code, addresses and links"},
    ),
    (
        "extensions.yml",
        "Browser",
        "Browser extension",
        "Firefox",
        {"In a real Firefox, with the real Prohori": "connected with a code, an address, a link"},
    ),
    (
        "extensions.yml",
        "VS Code (windows-latest)",
        "VS Code extension",
        "Windows",
        {"In a real VS Code": "a log checked and marked"},
    ),
    (
        "extensions.yml",
        "VS Code (ubuntu-latest)",
        "VS Code extension",
        "Linux",
        {"In a real VS Code": "a log checked and marked"},
    ),
    *(
        (
            "action.yml",
            f"Use it ({system}-latest)",
            "GitHub Action",
            name,
            {"As expected": "stops at something serious, tells only when asked to"},
        )
        for system, name in (("ubuntu", "Linux"), ("windows", "Windows"), ("macos", "macOS"))
    ),
    (
        "website.yml",
        "Build and look at it",
        "Website",
        "Chromium",
        {"In a real browser": "every kind of page on a phone's width, light and dark; its links"},
    ),
    *(
        (
            "ci.yml",
            f"Test ({system}-latest, Python 3.13)",
            "Python library, labs, pages in the browser",
            name,
            {"Pytest": "the guide's examples, all labs, every page"},
        )
        for system, name in (("windows", "Windows"), ("ubuntu", "Linux"), ("macos", "macOS"))
    ),
)


def ask(path: str) -> dict[str, Any]:
    done = subprocess.run(  # noqa: S603 - a fixed program and our own words
        ["gh", "api", f"repos/{REPOSITORY}/{path}"],  # noqa: S607
        check=True,
        capture_output=True,
        encoding="utf-8",
    )
    answer: dict[str, Any] = json.loads(done.stdout)
    return answer


def judge(jobs: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    """One row for each product and system: which steps passed, and whether all did."""
    rows = []
    for workflow, job, product, system, steps in ROWS:
        found = jobs.get((workflow, job), {"steps": []})
        ended = {s["name"]: s["conclusion"] for s in found["steps"]}
        rows.append(
            {
                "product": product,
                "system": system,
                "tried": [words for step, words in steps.items() if ended.get(step) == "success"],
                "missing": [words for step, words in steps.items() if ended.get(step) != "success"],
            }
        )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("commit")
    parser.add_argument("--version", required=True, help="what that commit calls itself")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    runs = ask(f"actions/runs?head_sha={args.commit}&per_page=100")["workflow_runs"]
    jobs: dict[tuple[str, str], dict[str, Any]] = {}
    wanted = {row[0] for row in ROWS}
    for run in sorted(runs, key=lambda r: r["id"]):  # the newest run of a workflow counts
        workflow = run["path"].rpartition("/")[2]
        if workflow in wanted:
            for job in ask(f"actions/runs/{run['id']}/jobs?per_page=100")["jobs"]:
                jobs[workflow, job["name"]] = job
    rows = judge(jobs)
    when = max((r["updated_at"] for r in runs), default="")[:10]
    data = {"version": args.version, "commit": args.commit, "measured": when, "rows": rows}
    args.out.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    missing = [
        f"{r['product']}, {r['system']}: {', '.join(r['missing'])}" for r in rows if r["missing"]
    ]
    print("\n".join(missing) or "everything passed")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
