# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What action.yml runs: check log files in somebody's workflow (docs/GITHUB_ACTION.md).

Its settings come from the environment, never through a command line. A log may hold text made to
look like an order to GitHub (``::error::``), so nothing of a log is printed; the summary holds
titles only, as text.
"""

import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import prohori
from prohori.reports import md_escape

LEVELS = ("low", "medium", "high", "critical")
MOST_ROWS = 50


class SettingError(ValueError):
    """An input of the action is wrong."""


def files(patterns: str, folder: Path) -> list[Path]:
    """The files the lines of ``patterns`` name, each once; every line has to find one."""
    found: dict[Path, None] = {}
    for pattern in filter(None, (line.strip() for line in patterns.splitlines())):
        path = Path(pattern)
        if path.is_absolute():
            matches = [path] if path.is_file() else []
        else:
            matches = sorted(p for p in folder.glob(pattern) if p.is_file())
        if not matches:
            raise SettingError(f"no file fits {pattern!r}")
        found |= dict.fromkeys(matches)
    if not found:
        raise SettingError("name at least one log file in the input logs")
    return list(found)


def flag(name: str, default: str) -> bool:
    value = os.environ.get(name, default).strip().lower()
    if value not in {"true", "false"}:
        raise SettingError(f"{name.removeprefix('PROHORI_').lower()} is true or false")
    return value == "true"


def say(kind: str, text: str) -> None:
    """One line for GitHub to show; the text cannot end the line and begin an order of its own."""
    safe = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{kind}::{safe}")


def write(name: str, text: str) -> None:
    """Add to the file GitHub names in ``name``, if it runs there."""
    if path := os.environ.get(name):
        with Path(path).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(text)


def check() -> int:
    limit = os.environ.get("PROHORI_FAIL_ON", "high").strip().lower()
    if limit not in {*LEVELS, "never"}:
        raise SettingError(f"fail-on is one of {', '.join(LEVELS)} or never")
    redact, online = flag("PROHORI_REDACT", "true"), flag("PROHORI_ONLINE", "false")
    own = os.environ.get("PROHORI_RULES", "").strip()
    rules = prohori.load_rules(*([own] if own else []))
    folder = Path(os.environ.get("GITHUB_WORKSPACE") or Path.cwd())
    logs = files(os.environ.get("PROHORI_LOGS", ""), folder)
    out = Path(os.environ.get("PROHORI_REPORTS") or "prohori-reports")
    out.mkdir(parents=True, exist_ok=True)
    # Of its own: another use in the same job may have written reports that nobody is to see.
    out = Path(tempfile.mkdtemp(prefix="run-", dir=out))
    rows: list[tuple[int, float, str]] = []
    unread, broken = [], []
    for number, log in enumerate(logs, 1):
        name = log.relative_to(folder).as_posix() if log.is_relative_to(folder) else log.name
        if not log.stat().st_size:  # a log that was just begun
            unread.append(f"{md_escape(name)}: empty")
            continue
        try:
            found = prohori.check_log(log, rules=rules, online=online)
            if found.events == 0 and found.unread:
                raise prohori.ProhoriError("not one line could be read")
        except prohori.ProhoriError as error:  # what the other logs hold is told all the same
            broken.append(f"{name}: {error}")
            unread.append(f"{md_escape(name)}: **not checked**")
            continue
        if found.unread:
            unread.append(f"{md_escape(name)}: {found.unread:,} line(s) not understood")
        for incident in found.incidents:
            report = prohori.make_report(incident, "html", redact=redact)
            file = f"{number:03}-{re.sub(r'[^A-Za-z0-9_-]', '', incident.id)}.html"
            (out / file).write_bytes(report)
            level = LEVELS.index(incident.severity.value)
            row = f"| {incident.severity.value} | {incident.score:g} | {md_escape(incident.title)} "
            rows.append((level, incident.score, f"{row}| {md_escape(name)} | {file} |"))
    rows.sort(key=lambda r: (-r[0], -r[1]))
    highest = LEVELS[rows[0][0]] if rows else "none"
    write("GITHUB_STEP_SUMMARY", summary(len(logs), [r[2] for r in rows], unread))
    write("GITHUB_OUTPUT", f"incidents={len(rows)}\nhighest={highest}\nreports={out.absolute()}\n")
    for problem in broken:
        say("error", f"Prohori: {problem}")
    print(f"{len(logs)} log file(s), {len(rows)} incident(s), the worst: {highest}")
    if rows and limit != "never" and rows[0][0] >= LEVELS.index(limit):
        say("error", f"Prohori found an incident of the level {highest}; see the summary.")
        return 1
    return 2 if broken else 0


def summary(logs: int, rows: list[str], unread: list[str]) -> str:
    lines = ["## Prohori", "", f"{logs} log file(s), {len(rows)} incident(s).", ""]
    if rows:
        lines += ["| Severity | Score | What | Log | Report |", "| --- | --- | --- | --- | --- |"]
        lines += rows[:MOST_ROWS]
        if len(rows) > MOST_ROWS:
            lines += ["", f"{len(rows) - MOST_ROWS} more are in the reports."]
        lines += ["", "Every sign can have an honest cause. The reports say how sure Prohori is."]
    else:
        lines += ["Nothing suspicious was found. That is no proof that nothing happened."]
    if unread:
        lines += ["", *(f"- {line}" for line in unread)]
    return "\n".join(lines) + "\n"


def main() -> int:
    try:
        return check()
    except (SettingError, prohori.ProhoriError) as error:
        say("error", f"Prohori: {error}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
