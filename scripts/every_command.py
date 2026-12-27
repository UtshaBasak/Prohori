# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Run every command of an installed Prohori once, the way a user gets it (step 96, ADR-0188).

    python scripts/every_command.py run path/to/prohori --out result.json
    python scripts/every_command.py run path/to/prohori --bare --out bare.json
    python scripts/every_command.py run path/to/prohori --service --out service.json
    python scripts/every_command.py table *.json --out results/as_installed.json

The program that is tried is the installed one, never this checkout: it starts in a folder of its
own, with a home folder of its own, and only sample files are copied there. A case passes when the
exit code is one of those expected, the words expected are there, and nothing crashed. With
``--bare`` the extras are not installed; a command may then say which one it needs.

Some commands change the PC they run on. They are left out unless this is a throw-away machine of
GitHub (``GITHUB_ACTIONS``). ``--service`` runs there only: it installs the service with the
installed program, tries what needs one, takes everything back and removes it again.
"""

import argparse
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
INCIDENT = "samples/incidents/INC-50346218c2074354.json"
#: How a command says that an extra is missing.
NEEDS_PART = re.compile(
    r"needs a part of Prohori that is not installed|needs the '?[a-z]{2,12}'? extra"
)
_COLOURS = re.compile(r"\x1b\[[0-9;]*m")
SYSTEMS = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}
ALL = ("windows", "linux", "macos")
AUDIT = {
    "windows": str(Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "Prohori" / "audit"),
    "linux": "/var/lib/prohori/audit",
    "macos": "/Library/Application Support/Prohori/audit",
}
HOMES = ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA")
LIST_COMMANDS = """
import json, typer
from prohori.cli import app
def walk(command, path):
    inside = getattr(command, "commands", None)
    if not inside:
        return [" ".join(path)]
    alone = [" ".join(path)] if path and command.invoke_without_command else []
    return alone + [p for name, sub in inside.items() for p in walk(sub, [*path, name])]
print(json.dumps(walk(typer.main.get_command(app), [])))
"""


@dataclass(frozen=True)
class Case:
    """One call. ``command`` is the name as ``prohori --help`` shows it, ``args`` what follows."""

    command: str
    args: tuple[str, ...] = ()
    codes: tuple[int, ...] = (0,)
    says: str = ""  # a pattern that must be in the answer
    systems: tuple[str, ...] = ALL
    changes: bool = False  # only on a throw-away machine
    save: str = ""  # write the standard output into this file
    typed: str = ""  # what comes in from another program
    reads: str = ""  # a file that an earlier command makes, if it has its extra


def _case(line: str, *codes: int, **more: Any) -> Case:  # noqa: ANN401 - the fields of Case
    """``command words | arguments``: a bar parts the two."""
    command, _, rest = line.partition("|")
    return Case(command.strip(), tuple(rest.split()), codes or (0,), **more)


#: Without a running service these commands say so (exit code 1).
NO_SERVICE = 1

CASES: tuple[Case, ...] = (
    # Logs, from a file to a report
    _case("version", says="built-in rules"),
    _case("parse | samples/logs/auth.log --year 2026"),
    _case("detect | samples/logs/auth.log --year 2026", 3, says="PRH-AUTH-001"),
    _case("enrich | 203.0.113.7 --offline"),
    _case("incidents | samples/logs/account-takeover.jsonl -f json", 3, save="incidents.jsonl"),
    _case("report | incidents.jsonl -f html -o report.html"),
    _case(f"explain | {INCIDENT} --show-payload"),
    _case(f"ask | What-happened? -f {INCIDENT} --show-payload"),
    _case("simulate | account-takeover --seed 1 --out sim"),
    _case("score | flows.csv", 2, says="(?i)model"),
    _case("triage | samples/logs/auth.log --year 2026 -o triage", 3),
    _case("demo | --out demo"),
    _case("ui | nowhere", 2, says="not found"),  # it would go on until Ctrl+C
    _case("ui | --show-token"),
    _case("learn list", says="ssh-guessing"),
    _case("learn start | parcel-message", says="parcel"),
    _case("learn hint | parcel-message 1", says="Hint"),
    _case("learn answer | parcel-message 2 1", says="Right"),
    _case("learn reset"),
    _case(f"notify | {INCIDENT} --dry-run", 2, says="no notification channel"),
    _case("scan | samples/README.md"),
    # Rules and lists
    _case("rules list", says="PRH-AUTH-001"),
    _case("rules validate"),
    _case("rules test"),
    _case("rules import-sigma | sigma --out converted"),
    _case("intel import | addresses.txt --name mine --type ip --dir intel"),
    _case("intel list | --dir intel", says="mine"),
    _case("intel lookup | 203.0.113.7 --dir intel", 3, says="mine"),
    _case("intel remove | mine --dir intel"),
    _case("intel update | --dir intel", 0, 1, systems=("linux",), changes=True),
    # The pipeline without Docker
    _case("pipeline replay | samples/logs/auth.log --year 2026 --state state"),
    _case("pipeline tail | samples/logs/auth.log --year 2026 --state tail --max-rounds 1"),
    # Needs a broker; the Docker stack's own test runs it with one.
    _case("pipeline run | --stage all --max-rounds 1", 2, says="bootstrap"),
    _case("pipeline load-labels | sim/account-takeover.jsonl --state state"),
    _case("pipeline load-results | ml.json --state state"),
    _case("pipeline digest | --state state --hours 24"),
    _case("pipeline check-recall | ml.json"),
    _case("pipeline refresh-enrichment | --state state"),
    _case("pipeline up", 1, says="clone|Docker is not"),  # needs a clone and Docker, and says so
    _case("pipeline down", 1),
    _case("pipeline status", 1),
    # The policy and what is asked of a service, which does not run here
    _case("policy validate | samples/policy.yml"),
    _case("policy show | samples/policy.yml"),
    _case("policy explain | samples/alerts/endpoint-alerts.jsonl --policy samples/policy.yml"),
    _case("policy init | --level watch -o mine.yml"),
    _case("policy reload", NO_SERVICE),
    _case("audit verify", 2),
    _case("audit show", 2),
    _case("respond list", 1),
    _case("respond undo | act-1", 2),
    _case("respond waiting", NO_SERVICE),
    _case("respond approve | prop-1", NO_SERVICE),
    _case("respond decline | prop-1", NO_SERVICE),
    _case("respond reset-limit", NO_SERVICE),
    _case("respond release", 2),
    _case("respond recovery-script | -o recover.ps1"),
    _case("service status", NO_SERVICE),
    _case("service install | --yes", 1, 2, changes=True),
    _case("service start", 1, 2, changes=True),
    _case("service stop | --yes", 1, 2, changes=True),
    _case("service look-now", NO_SERVICE),
    _case("service test-message", NO_SERVICE),
    _case("service update | --yes", 2),
    _case("service uninstall | --yes", 0, 1, 2, changes=True),
    _case("service sysmon"),
    _case("summary", 1),
    _case("senses"),
    # This PC
    _case("checkup | --local", 0, 3),
    _case("checkup fix | --list", systems=("windows",)),
    _case("checkup fix | --list", 2, says="on Windows only", systems=("linux", "macos")),
    _case("checkup protect | nowhere --yes", 1, 2, changes=True),
    _case("check-pc | --days 1", 0, 1, 2, 3),
    _case("help-me | scam --no-look", says="(?i)bank"),
    _case("startup list", 0, 1),
    _case("startup disable | none-1 --yes", 1, 2, changes=True),
    _case("startup restore | none-1", 1, 2, changes=True),
    _case("story list", 1),
    _case("story show | story-1", 1),
    _case("vault status", 1),
    _case("vault list"),
    _case("vault test", 2),
    _case("vault restore | run-1 --to back", 2),
    _case("decoys place | --folder decoys --yes", 0, 1, 2, changes=True),
    _case("decoys list | --folder decoys", 0, 1, 2, changes=True),
    _case("decoys refresh | --yes", 0, 1, 2, changes=True),
    _case("decoys remove | --folder decoys --yes", 0, 1, 2, changes=True),
    _case("credentials watch | --yes", 0, 1, 2, changes=True),
    _case("credentials unwatch | --yes", 0, 1, 2, changes=True),
    _case("credentials status", 1),
    _case("credentials find | samples"),
    _case("neighbours refuse | --yes", 1, 2, changes=True),
    _case("neighbours allow | --yes", 1, 2, changes=True),
    _case("neighbours status", 1),
    _case("connections", 0, 1, 2),
    _case("router", 0, 1, 2, changes=True),
    _case("drill pc", 0, 1, 2, changes=True),
    # Before opening or installing something
    _case("url check | https://www.example.com/", 0, 3),
    _case("url message | message.txt"),
    _case("file check | samples/README.md"),
    _case("mail check | mail.eml"),
    _case("secrets scan | samples"),
    _case("outdated", 0, 1, 2, 3),
    _case("password check", 3, typed="password1\n"),
    _case("downloads check | samples/README.md"),
    _case("downloads list", 0, 1, 2),
    _case("pkg check | requests"),
    _case("pkg lock | uv.lock"),
    _case("pkg update | -e npm", 0, 1, systems=("linux",), changes=True),
    _case("model scan | samples/README.md", 3),
    _case("extensions check", 0, 3),
    _case("extensions block | " + "a" * 32 + " --browser chrome --yes", 1, 2, changes=True),
    _case("extensions unblock | " + "a" * 32 + " --browser chrome --yes", 0, 1, 2, changes=True),
    _case("extensions blocked", 1),
    # AI agents
    _case("guard check | git status"),
    _case("guard hook-config", says="PreToolUse"),
    _case("guard exec | -- {python} --version", says="Python 3"),
    _case("guard exec | -- no-such-program now", 2, says="could not be started"),
    _case("guard shell"),
    _case("guard rm | extra.txt"),
    _case("guard staged"),
    _case("guard restore | 20261212T000000Z-abcdef", 2),
    _case("guard purge | 20261212T000000Z-abcdef", 2),
    _case("guard destinations | --dir nowhere", 2),
    _case("guard status"),
    _case("guard resume | none", 4),
    _case("guard snapshots"),
    _case("guard show | 20261212T000000Z-abcdef", 2),
    _case("guard rollback | 20261212T000000Z-abcdef", 2),
    _case("guard integrity"),
    _case("mcp wrap | mcp.json"),
    _case("mcp pins"),
    _case("mcp seal | none", 2),
    _case("mcp approve | none", 2),
    _case("agents check", 0, 3),
    _case("agents fix | --list"),
    _case("agents sessions"),
    _case("agents session | none", 2),
    _case("agents rollback | none", 2),
    _case("drill agents", 0, 1, 2, 3, changes=True),
    # Several PCs
    _case("team new-key | team.key"),
    _case("team collect | --key team.key --name one --days 1 -o sealed.prohori"),
    _case("team collect | --key team.key --name one --days 1 --no-encrypt -o one.prohori"),
    _case("team report | one.prohori --key team.key -o team --exit-zero", reads="one.prohori"),
    _case("team word | amina --key team.key"),
)

HARMLESS = "script-block-logging"  #: a fix that only has Windows write down more
#: With a service. What one line changes, a later one takes back.
SERVICE_CASES: tuple[Case, ...] = (
    _case("service install | {build} --yes", says="running"),
    _case("service status", says="running"),
    _case("service look-now"),
    _case("service test-message", 0, 1),  # nothing is set up to send to
    _case("policy init | --level watch --yes"),
    _case("policy show"),
    _case("policy reload"),
    _case("summary"),
    _case("respond list"),
    _case("respond waiting"),
    _case("respond reset-limit"),
    _case("respond approve | prop-999", 1, 2),
    _case("respond decline | prop-999", 1, 2),
    _case("audit verify | --dir {audit}"),
    _case("audit show | --dir {audit} --last 5"),
    _case("story list"),
    _case("vault status"),
    _case("vault test", 0, 2),
    _case("startup list"),
    _case("startup disable | none-1 --yes", 1, 2),
    _case("startup restore | none-1", 1, 2),
    _case("decoys place | --yes", systems=("windows", "linux")),
    _case("decoys list", systems=("windows", "linux")),
    _case("decoys refresh | --yes", systems=("windows", "linux")),
    _case("decoys remove | --yes", systems=("windows", "linux")),
    _case("checkup", 0, 3),
    _case(f"checkup fix | {HARMLESS} --yes", systems=("windows",)),
    _case(f"checkup fix | {HARMLESS} --undo --yes", systems=("windows",)),
    _case("checkup protect | {home}/kept --yes", systems=("windows",)),
    _case("checkup protect | {home}/kept --undo --yes", systems=("windows",)),
    _case("credentials watch | --yes", systems=("windows",)),
    _case("credentials status", systems=("windows",)),
    _case("credentials unwatch | --yes", systems=("windows",)),
    _case("neighbours refuse | --yes", systems=("windows",)),
    _case("neighbours status", systems=("windows",)),
    _case("neighbours allow | --yes", systems=("windows",)),
    _case("extensions block | " + "a" * 32 + " --browser chrome --yes", systems=("windows",)),
    _case("extensions blocked", systems=("windows",), says="a" * 32),
    _case("extensions unblock | " + "a" * 32 + " --browser chrome --yes", systems=("windows",)),
    _case("senses", systems=("windows",)),
    _case("connections"),
    # A fresh Windows does not write down which programs start; the drill needs that.
    _case("checkup fix | command-line-auditing --yes", systems=("windows",)),
    _case("drill pc", systems=("windows", "linux")),
    _case("checkup fix | command-line-auditing --undo --yes", systems=("windows",)),
    _case("respond release | --all"),
    _case("service stop | --yes"),
    _case("service start"),
    _case("service uninstall | --yes --remove-data"),
    _case("service status", NO_SERVICE),
)


def _prepare(folder: Path) -> None:
    """Files the commands are given: the samples, and a few of our own."""
    shutil.copytree(ROOT / "samples", folder / "samples")
    shutil.copy(ROOT / "uv.lock", folder / "uv.lock")
    shutil.copy(ROOT / "results" / "ml_unsw-nb15.json", folder / "ml.json")
    (folder / "sigma").mkdir()
    (folder / "sigma" / "one.yml").write_text(
        "title: A made-up rule\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\n"
        "logsource: {product: windows, category: process_creation}\n"
        "detection:\n  selection: {Image|endswith: '\\example.exe'}\n  condition: selection\n"
        "level: low\n",
        encoding="utf-8",
    )
    texts = {
        "addresses.txt": "203.0.113.7\n",
        "flows.csv": "a,b\n1,2\n",
        "message.txt": "Please see https://www.example.com/ for the minutes.\n",
        "extra.txt": "not needed\n",
        "mcp.json": '{"mcpServers": {"notes": {"command": "node", "args": ["notes.js"]}}}\n',
        "mail.eml": "From: a@example.com\nTo: b@example.com\nSubject: Minutes\n\nSee you.\n",
    }
    for name, text in texts.items():
        (folder / name).write_text(text, encoding="utf-8")


def _environment(home: Path) -> dict[str, str]:
    kept = {k: v for k, v in os.environ.items() if not k.startswith(("PROHORI_", "PYTHON"))}
    places = dict.fromkeys(HOMES, str(home))
    return {**kept, **places, "PYTHONUTF8": "1", "COLUMNS": "160", "NO_COLOR": "1"}


def _filled(word: str, places: dict[str, str], build: str) -> list[str]:
    """One word of a case with the paths of this machine, which may hold blanks."""
    if word == "{build}":
        return ["--from", str(Path(build).absolute())] if build else []
    for name, value in places.items():
        word = word.replace(name, value)
    return [word]


def _judge(case: Case, code: int, answer: str, *, bare: bool) -> tuple[str, str]:
    """``ok``, ``needs a part`` or ``failed``, and why."""
    answer = _COLOURS.sub("", answer)  # GitHub's machines get coloured help
    if "Traceback (most recent call last)" in answer:
        return "failed", "crashed: " + answer.strip().splitlines()[-1][:200]
    if NEEDS_PART.search(" ".join(answer.split())):
        return ("needs a part", "") if bare else ("failed", "says that a part is missing")
    if code not in case.codes:
        last = (answer.strip().splitlines() or [""])[-1]
        return "failed", f"exit code {code}, expected {case.codes}: {last[:200]}"
    if case.says and not re.search(case.says, answer):
        return "failed", f"the answer lacks {case.says!r}"
    return "ok", ""


def run(
    program: str,
    *,
    bare: bool = False,
    only: Iterable[str] = (),
    service: bool = False,
    build: str = "",
) -> dict[str, Any]:
    system = SYSTEMS[platform.system()]
    throw_away = os.environ.get("GITHUB_ACTIONS") == "true"
    if service and not throw_away:
        msg = "--service changes this computer; it runs on GitHub's throw-away machines only"
        raise SystemExit(msg)
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="prohori-every-", ignore_cleanup_errors=True) as name:
        folder, home = Path(name) / "work", Path(name) / "home"
        folder.mkdir()
        home.mkdir()
        _prepare(folder)
        env = _environment(home)
        if service:  # it belongs to the user who installs it, whose home is the real one
            env |= {k: v for k in HOMES if (v := os.environ.get(k)) is not None}
            (Path.home() / "kept").mkdir(exist_ok=True)
        filled = {
            "{home}": str(Path.home()),
            "{audit}": AUDIT[system],
            "{python}": sys.executable,
        }
        for case in SERVICE_CASES if service else CASES:
            if system not in case.systems or (only and case.command not in only):
                continue
            words = [w for given in case.args for w in _filled(given, filled, build)]
            row: dict[str, Any] = {"command": case.command, "args": " ".join(case.args)}
            rows.append(row)
            if case.changes and not throw_away:
                row |= {"result": "left out", "why": "it would change this PC"}
                continue
            if bare and case.reads and not (folder / case.reads).exists():
                row |= {"result": "needs a part", "why": f"{case.reads} was not made"}
                continue
            began = time.perf_counter()
            try:
                done = subprocess.run(  # noqa: S603 - the program under test
                    [program, *case.command.split(), *words],
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    input=case.typed,
                    timeout=180,
                    cwd=folder,
                    env=env,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                row |= {"result": "failed", "why": "no answer within 180 s"}
                continue
            if case.save:
                (folder / case.save).write_text(done.stdout, encoding="utf-8")
            result, why = _judge(case, done.returncode, done.stdout + done.stderr, bare=bare)
            seconds = round(time.perf_counter() - began, 1)
            row |= {"result": result, "why": why, "code": done.returncode, "seconds": seconds}
            if result == "failed":
                print(f"FAILED prohori {case.command} {row['args']}: {why}", flush=True)
                print((done.stdout + done.stderr)[-1500:], flush=True)
        listed = subprocess.run(  # noqa: S603 - the program under test
            [program, "version"], capture_output=True, encoding="utf-8", env=env, check=True
        )
    version = re.search(r"\d{1,4}\.\d{1,4}\.\d{1,4}", listed.stdout)
    return {
        "system": system,
        "variant": "with a service" if service else "without extras" if bare else "with extras",
        "version": version[0] if version else "",
        "rows": rows,
    }


def commands_of_checkout() -> list[str]:
    """Every command there is, so that none is forgotten here (``tests/unit/test_every.py``)."""
    done = subprocess.run(  # noqa: S603 - this Python
        [sys.executable, "-c", LIST_COMMANDS], capture_output=True, text=True, check=True
    )
    found: list[str] = json.loads(done.stdout)
    return found


def table(files: list[Path], out: Path) -> int:
    """Join the results of several runs into one file; how many cases failed."""
    runs = sorted(
        (json.loads(file.read_text(encoding="utf-8")) for file in files),
        key=lambda r: (ALL.index(r["system"]), r["variant"]),
    )
    joined = {
        "version": next((r["version"] for r in runs if r.get("version")), ""),
        "measured": f"{datetime.now(UTC):%Y-%m-%d}",
        "runs": runs,
    }
    out.write_text(json.dumps(joined, indent=1) + "\n", encoding="utf-8", newline="\n")
    return sum(row["result"] == "failed" for r in runs for row in r["rows"])


MARKS = {"ok": "yes", "needs a part": "needs an extra", "failed": "**no**", "left out": "-"}


def system_name(run: dict[str, Any]) -> str:
    return {"macos": "macOS"}.get(run["system"], str(run["system"]).capitalize())


def show(runs: list[dict[str, Any]]) -> str:
    """The joined results as Markdown: one line for each command, one column for each run.
    ``-``: not tried there."""
    names = [f"{system_name(r)}, {r['variant']}" for r in runs]
    marks: dict[str, dict[str, str]] = {}
    for name, result in zip(names, runs, strict=True):
        for row in result["rows"]:
            line = marks.setdefault(row["command"], {})
            mark = MARKS[row["result"]]
            if line.get(name) != MARKS["failed"]:  # a command tried twice counts by its worst
                line[name] = mark
    head = ["| Command | " + " | ".join(names) + " |", "| --- |" + " --- |" * len(names)]
    order = {c.command: i for i, c in enumerate(CASES)}
    body = [
        f"| `{command}` | " + " | ".join(marks[command].get(n, "-") for n in names) + " |"
        for command in sorted(marks, key=lambda c: (order.get(c, len(order)), c))
    ]
    return "\n".join([*head, *body]) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="what", required=True)
    one = sub.add_parser("run", help="run every command of an installed Prohori")
    one.add_argument("program")
    one.add_argument("--bare", action="store_true", help="the extras are not installed")
    one.add_argument("--service", action="store_true", help="install a service and try it")
    one.add_argument("--build", default="", help="Windows: the unpacked build of the service")
    one.add_argument("--name", default="", help="what the table calls this run")
    one.add_argument("--only", action="append", default=[], help="only this command (repeatable)")
    one.add_argument("--out", type=Path)
    both = sub.add_parser("table", help="join the results of several runs")
    both.add_argument("files", type=Path, nargs="+")
    both.add_argument("--out", type=Path, required=True)
    sub.add_parser("show", help="print joined results as Markdown").add_argument("file", type=Path)
    args = parser.parse_args()
    if isinstance(sys.stdout, io.TextIOWrapper):  # an answer may hold any character
        sys.stdout.reconfigure(errors="backslashreplace")
    if args.what == "show":
        print(show(json.loads(args.file.read_text(encoding="utf-8"))["runs"]))
        return 0
    if args.what == "table":
        return 1 if table(args.files, args.out) else 0
    result = run(
        str(Path(args.program).absolute()),
        bare=args.bare,
        only=args.only,
        service=args.service,
        build=args.build,
    )
    result["variant"] = args.name or result["variant"]
    if args.out:
        args.out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    counts: dict[str, int] = {}
    for row in result["rows"]:
        counts[row["result"]] = counts.get(row["result"], 0) + 1
    print(f"{result['system']}, {result['variant']}, {result['version']}: {counts}")
    return 1 if counts.get("failed") else 0


if __name__ == "__main__":
    raise SystemExit(main())
