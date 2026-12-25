# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori check-pc`` on Linux (step 91c, ADR-0181). Read-only.

Two sources: the journal of systemd (or ``/var/log/auth.log`` and its older parts), for sign-ins
over the network and wrong passwords, and the places of :mod:`.places_linux`, for what starts by
itself, keys, accounts and libraries. The words and steps are those of Windows' :mod:`.logs`: signs
of an attack, worth a look, nothing found, and always how far back it saw.
"""

import gzip
import json
import os
import re
import subprocess
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

from prohori.endpoint.lookback.logs import (
    MAX_EVENTS,
    MAX_EXAMPLES,
    MAX_RECORDS,
    Coverage,
    Finding,
    Report,
    System,
    Verdict,
    findings_of,
    grouped,
)
from prohori.endpoint.lookback.places import PLACE_WORDS, Oddity, Place, Places, moved
from prohori.endpoint.lookback.places_linux import TEMPORARY, Tree, oddity
from prohori.endpoint.os import ProcessEntry
from prohori.endpoint.sensors.hub import ChannelState
from prohori.endpoint.sensors.linux import IDENTIFIERS, JOURNALCTL, is_trusted
from prohori.parsers.auth_log import AuthLogParser
from prohori.parsers.base import ParseError
from prohori.parsers.journald import JournaldParser
from prohori.rules import CompiledRule, RuleEngine
from prohori.schema import Event

JOURNAL = "journal"
AUTH_LOG = "auth.log"
COVERS = "sign-ins and use of sudo"
_LOG_FILES = ("auth.log", "auth.log.1", "secure", "secure.1")
MAX_LOG = 200 * 1024 * 1024
SECONDS = 120
#: What is looked at, by the names shown to the reader.
UNITS, CRON, START, KEYS, PEOPLE, HOSTS = (
    "Services and timers (systemd)",
    "Planned jobs (cron)",
    "Start-up files and libraries",
    "Keys to sign in with",
    "Accounts and administrators",
    "Hosts file",
)
LOOKED_AT = (UNITS, CRON, START, KEYS, PEOPLE, HOSTS)
#: root and the account of whoever set up the PC.
USUAL_ADMINS = 2
#: An AppImage runs from a folder that it makes for itself.
_APP_IMAGE = re.compile(r"^/tmp/\.mount_[^/]+/")
_NEEDS_ROOT = "needs administrator rights"
#: Why a file was not read, as :class:`.places_linux.Tree` notes it, in words for the answer.
_REASONS = {"needs root": _NEEDS_ROOT, "too large": "a file there is too large to be read"}

RULES: dict[str, tuple[Verdict, str, str]] = {
    "PRH-AUTH-003": (
        Verdict.SIGNS,
        "Somebody signed in over SSH after many wrong passwords from the same place",
        "This is how guessing a password looks when it works. If it was not you mistyping, take "
        "the PC off the network, and change the account's password.",
    ),
    "PRH-AUTH-001": (
        Verdict.LOOK,
        "Many wrong passwords over SSH from one place",
        "Programs try this at every PC they can reach from the internet. If you do not use SSH, "
        "switch it off: `sudo systemctl disable --now ssh`. If you do, allow keys only.",
    ),
    "PRH-AUTH-002": (
        Verdict.LOOK,
        "Wrong passwords for many accounts over SSH from one place",
        "This is how guessing across accounts looks. If you do not use SSH, switch it off: `sudo "
        "systemctl disable --now ssh`.",
    ),
}


# ---------------------------------------------------------------------- the logs


def journal_command(since: datetime) -> list[str]:
    names = [f"--identifier={name}" for name in IDENTIFIERS]
    return [
        JOURNALCTL, "--no-pager", "--quiet", "--output=json", "--reverse",
        f"--lines={MAX_EVENTS}", f"--since=@{int(since.timestamp())}", *names,
    ]  # fmt: skip


Run = Callable[[list[str]], "tuple[int, str]"]


def run_program(args: list[str]) -> tuple[int, str]:  # pragma: no cover - live tests
    done = subprocess.run(  # noqa: S603 - fixed programs
        args,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=SECONDS,
        check=False,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    return done.returncode, done.stdout


def _oldest(run: Run) -> datetime | None:
    """When the journal's oldest entry was written."""
    _code, text = run([JOURNALCTL, "--no-pager", "--quiet", "--output=json", "--lines=+1"])
    try:
        return datetime.fromtimestamp(
            int(json.loads(text.splitlines()[0])["__REALTIME_TIMESTAMP"]) / 10**6, UTC
        )
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def read_journal(since: datetime, run: Run) -> tuple[Coverage, list[tuple[Event, str]]]:
    """What the journal says about sign-ins, the oldest first."""
    try:
        code, text = run(journal_command(since))
        oldest = _oldest(run)
    except (OSError, subprocess.SubprocessError):
        return Coverage(JOURNAL, COVERS, ChannelState.MISSING), []
    if code != 0 or oldest is None:
        # Root is refused nothing: then there is no journal.
        state = ChannelState.MISSING if is_root() else ChannelState.DENIED
        return Coverage(JOURNAL, COVERS, state), []
    parser, found = JournaldParser(), []
    lines = text.splitlines()
    first: datetime | None = None
    for line in reversed(lines):
        try:
            entry = json.loads(line)
            first = first or datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 10**6, UTC)
            if not is_trusted(entry):
                continue  # anybody may write under the name of sshd
            event = parser.parse_line(line, 0, JOURNAL)
        except (ValueError, ParseError, AttributeError, KeyError, TypeError):
            continue
        if event is not None:
            found.append((event, line))
    # Anybody may write there, and so push older entries out; that must not go untold.
    cut = first if len(lines) >= MAX_EVENTS else None
    return Coverage(JOURNAL, COVERS, ChannelState.READING, oldest, len(lines), cut), found


def read_auth_log(
    since: datetime, now: datetime, folder: Path = Path("/var/log")
) -> tuple[Coverage, list[tuple[Event, str]]]:
    """The same from the log files, for a PC whose journal is not kept."""
    files = [folder / name for name in _LOG_FILES]
    files += [f for f in sorted(folder.glob("auth.log.*.gz")) if f.is_file()]
    here = now.astimezone().tzinfo or UTC
    found: list[tuple[Event, str]] = []
    state = ChannelState.MISSING
    oldest: datetime | None = None
    for file in files:
        try:
            if not file.is_file() or file.stat().st_size > MAX_LOG:
                continue
            with gzip.open(file, "rb") if file.suffix == ".gz" else file.open("rb") as handle:
                text = handle.read(MAX_LOG).decode("utf-8", "replace")
        except PermissionError:
            state = ChannelState.DENIED if state is ChannelState.MISSING else state
            continue
        except (OSError, EOFError):
            continue
        state = ChannelState.READING
        # The lines of older systems name neither the year nor the time zone.
        written = datetime.fromtimestamp(file.stat().st_mtime, UTC)
        parser = AuthLogParser(reference_time=written, timezone=here)
        for number, line in enumerate(text.splitlines(), 1):
            try:
                event = parser.parse_line(line, number, file.name)
            except ParseError:
                continue
            if event is not None:
                oldest = min(oldest or event.timestamp, event.timestamp)
                if since <= event.timestamp <= now:
                    found.append((event, line))
    found.sort(key=lambda pair: pair[0].timestamp)
    cut = found[-MAX_EVENTS][0].timestamp if len(found) > MAX_EVENTS else None
    found = found[-MAX_EVENTS:]
    return Coverage(AUTH_LOG, COVERS, state, oldest, len(found), cut), found


def look_back(
    rules: Iterable[CompiledRule],
    now: datetime,
    days: int = 30,
    run: Run = run_program,
    folder: Path = Path("/var/log"),
) -> Report:
    """Read what was written of the last ``days`` days and say what it shows."""
    since = now - timedelta(days=days)
    report = Report(since, now, system=System.LINUX)
    coverage, found = read_journal(since, run)
    kept = coverage.state is ChannelState.READING and coverage.oldest is not None
    if not kept or (coverage.oldest is not None and coverage.oldest > since):
        # The journal may have been kept since the last start only. One of the two, never both:
        # they hold the same entries, which would count twice.
        other, more = read_auth_log(since, now, folder)
        earlier = other.oldest is not None and (
            coverage.oldest is None or other.oldest < coverage.oldest
        )
        if other.state is ChannelState.READING and earlier:
            coverage, found = other, more
    judge_events(report, coverage, found, rules, now)
    return report


def judge_events(
    report: Report,
    coverage: Coverage,
    found: list[tuple[Event, str]],
    rules: Iterable[CompiledRule],
    now: datetime,
) -> None:
    """Add what the sign-ins show to ``report``."""
    report.coverage.append(coverage)
    report.events = [event for event, _line in found]
    lines = {event.id: line for event, line in found}
    engine = RuleEngine([r for r in rules if r.id in RULES], reference_time=now, ordered=True)
    alerts = list(engine.run(report.events))
    report.findings = findings_of(alerts, RULES)
    behind = {a.detector_id: list(a.event_ids) for a in alerts}
    sessions = list(_sessions(report.events))
    if sessions:
        report.findings.append(
            grouped(
                sessions,
                "linux-ssh-session",
                "Somebody signed in to this PC over the network (SSH)",
                "If that was not you, take the PC off the network, change the account's password "
                "and look at the keys below.",
            )
        )
        behind["linux-ssh-session"] = [event.id for event, _text in sessions]
    for kind, ids in behind.items():
        report.records[kind] = [lines[i] for i in dict.fromkeys(ids) if i in lines][-MAX_RECORDS:]
    report.sort()


def _sessions(events: Iterable[Event]) -> Iterator[tuple[Event, str]]:
    for event in events:
        address = event.source.ip
        if event.event.action != "ssh.login.success" or address is None or address.is_loopback:
            continue
        yield event, f"{event.user.name or '?'} from {address}"


# ---------------------------------------------------------------------- the places


def not_read(places: Places) -> dict[str, str]:
    """Which of :data:`LOOKED_AT` could not be read in full; files of single homes are not told."""
    found: dict[str, str] = {}
    for path, why in places.not_read.items():
        if why not in _REASONS:
            continue
        for part, place in (("/cron", CRON), (".ssh", KEYS), ("/systemd/", UNITS), ("", START)):
            if part in path:
                if place not in found or why == "too large":
                    found[place] = _REASONS[why]
                break
    return found


def judge(places: Places, tree: Tree) -> list[Finding]:
    """What is worth a look among what was read."""
    why = oddity(tree)
    odd, loaded, keys = [], [], []
    for entry in places.autostarts:
        reason = why(entry)
        if reason is Oddity.KEY:
            keys.append(entry.name)
        elif entry.place is Place.PRELOAD:
            loaded.append(entry.command)
        elif reason is not None:
            odd.append(f"{entry.name} ({PLACE_WORDS[entry.place]}): {entry.command[:200]}")
    findings = []
    if loaded:
        findings.append(
            _finding(
                "linux-preload",
                "A library is loaded into every program of this PC",
                "It can hide files and programs and read what you type. Hardly any honest program "
                "does this. Look what /etc/ld.so.preload names, and ask an expert.",
                loaded,
                Verdict.SIGNS,
            )
        )
    if odd:
        findings.append(
            _finding(
                "linux-autostart",
                "Something that hides, or that others can change, starts by itself",
                "Malware settles this way so that a restart does not remove it. Look whether you "
                "know the name. With Prohori's service, `prohori startup disable` switches it off "
                "and can put it back.",
                odd,
            )
        )
    if keys:
        findings.append(
            _finding(
                "linux-keys",
                "Keys let somebody sign in to this PC without a password",
                "Whoever has the other half of such a key can sign in over SSH. Yours are fine. "
                "Take out one you do not know from the file .ssh/authorized_keys of that account.",
                keys,
            )
        )
    if len(places.admins) > USUAL_ADMINS:
        findings.append(
            _finding(
                "linux-administrators",
                "Several accounts can do everything on this PC",
                "Usual are root and one of yours. If you do not know one of these, take it out of "
                "the group: `sudo gpasswd -d NAME GROUP`.",
                [f"{entry.name} ({entry.command})" for entry in places.admins],
            )
        )
    return findings + moved(places)


def running(processes: Iterable[ProcessEntry]) -> list[Finding]:
    """Programs that run now from where only what hides would run."""
    paths = dict.fromkeys(
        entry.executable for entry in processes if entry.executable and _out_of_place(entry)
    )
    if not paths:
        return []
    return [
        _finding(
            "linux-running",
            "A program runs from a temporary folder, or from memory only",
            "Every program may write there, and nobody looks into it. Installers and tools for "
            "developers do it for a moment. If you do not know it, take the PC off the internet.",
            [path for path in paths if path],
        )
    ]


def _out_of_place(entry: ProcessEntry) -> bool:
    path = entry.executable or ""
    if _APP_IMAGE.match(path):
        return False
    return bool(TEMPORARY.match(path)) or path.startswith("/memfd:")


def read_places(root: Path = Path("/"), run: Run = run_program) -> tuple[Places, Tree]:
    from prohori.endpoint.lookback.places_linux import read
    from prohori.endpoint.os.packages import Packages

    def rpm() -> str:
        """Every file of every package, on distributions with rpm; asked only without dpkg."""
        try:
            code, text = run(["/usr/bin/rpm", "-qal"])
        except (OSError, subprocess.SubprocessError):
            return ""
        return text if code == 0 else ""

    tree = Tree(root, Packages(root, rpm))
    places = read(tree)
    places.hosts = tree.text("/etc/hosts")
    return places, tree


def is_root() -> bool:  # pragma: no cover - of this system
    return os.name == "posix" and os.geteuid() == 0  # type: ignore[attr-defined,unused-ignore]


def _finding(
    kind: str, what: str, advice: str, examples: list[str], verdict: Verdict = Verdict.LOOK
) -> Finding:
    shown = tuple(text[:300] for text in examples[:MAX_EXAMPLES])
    return Finding(verdict, kind, what, advice, len(examples), examples=shown)
