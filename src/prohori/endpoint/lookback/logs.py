# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What Windows' own logs say about the last weeks (step 60a, ADR-0111). Read-only.

Windows keeps records without anybody installing anything: sign-ins, new services, cleared logs,
what Microsoft Defender found. They are read through the parsers and rules the live sensors use, and
said in plain words, in three steps:

- **signs of an attack:** only for what ordinary use hardly ever causes, such as a sign-in that
  succeeded after many wrong passwords from one place;
- **worth a look:** has honest causes too, and the reader can tell;
- **nothing found.**

**How far back it saw is part of the answer.** Windows overwrites old records, a cleared log starts
again, and some logs need administrator rights. Each log's oldest record and state are reported, and
"nothing found" always names them.
"""

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

from prohori.endpoint.sensors.channels import CHANNELS, HISTORY_CHANNELS, Channel
from prohori.endpoint.sensors.hub import ChannelState, RenderedEvent, SubscribeError, time_of
from prohori.parsers.base import ParseError
from prohori.parsers.windows import POWERSHELL7_CHANNEL, POWERSHELL_CHANNEL, WMI_CHANNEL
from prohori.parsers.windows_security import WindowsSecurityParser
from prohori.rules import CompiledRule, RuleEngine
from prohori.schema import Alert, Event

#: At most this many records of one log are read, the newest first.
MAX_EVENTS = 30_000
#: The logs a finding below comes from.
LOGS = (*CHANNELS, *HISTORY_CHANNELS)
#: Without the logs that hold whole commands, for a team bundle, which others read.
SHAREABLE_LOGS = tuple(
    c for c in LOGS if c.name not in {POWERSHELL_CHANNEL, POWERSHELL7_CHANNEL, WMI_CHANNEL}
)
#: A task that is taken away again this soon was made to run something once.
SHORT_LIVED = timedelta(minutes=10)
#: Windows' own subscription, on every PC.
_OWN_SUBSCRIPTION = "SCM Event Log"
#: Records kept for each finding, the newest.
MAX_RECORDS = 100
#: Examples told with a finding.
MAX_EXAMPLES = 5


class System(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"


class Verdict(StrEnum):
    SIGNS = "signs"
    LOOK = "look"
    NOTHING = "nothing"

    @property
    def rank(self) -> int:
        return (Verdict.NOTHING, Verdict.LOOK, Verdict.SIGNS).index(self)


@dataclass(frozen=True)
class Finding:
    verdict: Verdict
    #: A short name that stays the same, for programs that read the answer.
    kind: str
    #: What was found, for somebody who does not know Windows.
    what: str
    #: What it can mean, the harmless causes included, and what to do.
    advice: str
    count: int
    #: When, for what a log recorded; ``None`` for what is so now.
    first: datetime | None = None
    last: datetime | None = None
    examples: tuple[str, ...] = ()


@dataclass(frozen=True)
class Coverage:
    """How far back one log was read."""

    log: str
    covers: str
    state: ChannelState
    #: The log's oldest record, or ``None`` when it could not be read or is empty.
    oldest: datetime | None = None
    records: int = 0
    #: There were more records than were read; the oldest one read.
    cut_at: datetime | None = None
    note: str = ""


@dataclass
class Report:
    since: datetime
    until: datetime
    findings: list[Finding] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)
    #: Other places looked at (step 60b), and why some could not be read.
    places: tuple[str, ...] = ()
    not_read: dict[str, str] = field(default_factory=dict)
    #: The records behind each finding from a log, by its kind, as Windows renders them.
    records: dict[str, list[str]] = field(default_factory=dict)
    #: Everything that was read, in its order (step 76).
    events: list[Event] = field(default_factory=list)
    system: System = System.WINDOWS

    def sort(self) -> None:
        """The most serious first, then the most recent."""
        self.findings.sort(
            key=lambda f: (-f.verdict.rank, -(f.last.timestamp() if f.last else 0.0))
        )

    @property
    def verdict(self) -> Verdict:
        return max(
            (f.verdict for f in self.findings), key=lambda v: v.rank, default=Verdict.NOTHING
        )


class History(Protocol):
    """Reads past records of a Windows log."""

    def oldest(self, channel: Channel) -> datetime | None:
        """When the log's oldest record was written; raises :class:`SubscribeError`."""

    def read(self, channel: Channel, since: datetime, limit: int) -> list[RenderedEvent]:
        """The newest ``limit`` matching records since then; raises :class:`SubscribeError`."""


#: What each rule's alert means to the reader: verdict, what, advice.
_RULES: dict[str, tuple[Verdict, str, str]] = {
    "PRH-WIN-003": (
        Verdict.SIGNS,
        "Somebody signed in after many wrong passwords from the same place",
        "This is how guessing a password looks when it works. If it was not you mistyping, take "
        "the PC off the network, and change the account's password from another device.",
    ),
    "PRH-PROC-004": (
        Verdict.SIGNS,
        "A program reached into the part of Windows that holds your passwords",
        "Very few honest programs do this. Take the PC off the network, change your passwords from "
        "another device, and run a scan with Microsoft Defender Offline.",
    ),
    "PRH-WIN-001": (
        Verdict.LOOK,
        "Many wrong passwords from one place",
        "Somebody may have tried to guess a password; a phone or drive with an old password does "
        "this too. If Remote Desktop is on and you do not use it, turn it off.",
    ),
    "PRH-WIN-002": (
        Verdict.LOOK,
        "Wrong passwords for many accounts from one place",
        "This is how guessing across accounts looks. If Remote Desktop is on and you do not use "
        "it, turn it off.",
    ),
    "PRH-WIN-004": (
        Verdict.LOOK,
        "An account was given administrator rights",
        "Setting up a PC or an account does this. If you do not know the account, look at Settings "
        "> Accounts > Other users.",
    ),
    "PRH-WIN-005": (
        Verdict.LOOK,
        "The Windows security log was emptied",
        "Attackers do this to hide, and some cleaning programs do it too. What happened before is "
        "not in this answer.",
    ),
    "PRH-WIN-006": (
        Verdict.LOOK,
        "Several accounts were locked after wrong passwords",
        "Somebody may be guessing passwords.",
    ),
    "PRH-WIN-007": (
        Verdict.LOOK,
        "Microsoft Defender's real-time protection was turned off",
        "Another antivirus program does this when it is installed. If you did not do it, turn it "
        "on again in Windows Security and run a full scan.",
    ),
    "PRH-PROC-001": (
        Verdict.LOOK,
        "A hidden command was run (encoded PowerShell)",
        "Malware hides its commands this way; some installers and administration tools do too.",
    ),
    "PRH-PROC-002": (
        Verdict.LOOK,
        "An Office document or a browser started a command window",
        "Documents with harmful macros do this. Think of what you opened at that time.",
    ),
    "PRH-PROC-003": (
        Verdict.LOOK,
        "A new Windows service was installed",
        "Most programs with an installer do this. Look whether you know the program.",
    ),
    "PRH-EXEC-008": (
        Verdict.LOOK,
        "A script fetched something from the internet and ran it at once",
        "Malware arrives this way, and so do some honest installers of tools for developers. Think "
        "of what you installed at that time.",
    ),
    "PRH-EXEC-009": (
        Verdict.LOOK,
        "A script was written so that nobody can read it",
        "Malware hides its text; some companies protect their scripts the same way.",
    ),
    "PRH-EXEC-010": (
        Verdict.LOOK,
        "A script put a program into memory without a file",
        "Malware does this to leave no trace on the disk, and few honest tools do. Run a scan with "
        "Microsoft Defender Offline.",
    ),
    "PRH-EXEC-011": (
        Verdict.LOOK,
        "A script switched off a part of Windows' protection",
        "Look in Windows Security whether everything is on, and run a full scan.",
    ),
    "PRH-RANSOM-001": (
        Verdict.LOOK,
        "The copies Windows keeps for repairs were removed",
        "Ransomware does this before it encrypts; cleaning programs do it to make room. See "
        "whether your documents still open.",
    ),
}
#: Folders a service's program does not normally run from.
_ODD_PLACE = re.compile(
    r"\\(?:users|temp|tmp|appdata|public|downloads|perflogs|\$recycle\.bin)\\", re.IGNORECASE
)
_ODD_PROGRAM = re.compile(
    r"\b(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32)(?:\.exe)?\b", re.I
)


def look_back(
    history: History,
    rules: Iterable[CompiledRule],
    now: datetime,
    days: int = 30,
    channels: Iterable[Channel] = LOGS,
) -> Report:
    """Read the logs of the last ``days`` days and say what they show."""
    report = Report(now - timedelta(days=days), now)
    parser, events = WindowsSecurityParser(), []
    rendered: dict[str, str] = {}
    for channel in channels:
        coverage, records = _read(history, channel, report.since)
        report.coverage.append(coverage)
        for record in reversed(records):  # oldest first: long scripts are joined in that order
            try:
                event = parser.parse_rendered(record.xml, f"{record.channel}:{record.record_id}")
            except ParseError:
                continue
            if event is not None and report.since <= event.timestamp <= now:
                events.append(event)
                rendered[event.id] = record.xml
    events.sort(key=lambda e: (e.timestamp, e.id))
    known = [r for r in rules if r.id in _RULES]
    engine = RuleEngine(known, reference_time=now, ordered=True)
    alerts = list(engine.run(events))
    noticed, behind = _from_events(events)
    report.findings = [*findings_of(alerts, _RULES), *noticed]
    for alert in alerts:
        behind.setdefault(alert.detector_id, []).extend(alert.event_ids)
    for kind, ids in behind.items():
        report.records[kind] = [rendered[i] for i in dict.fromkeys(ids)][-MAX_RECORDS:]
    report.events = events
    report.sort()
    return report


def _read(
    history: History, channel: Channel, since: datetime
) -> tuple[Coverage, list[RenderedEvent]]:
    try:
        oldest = history.oldest(channel)
        records = history.read(channel, since, MAX_EVENTS)
    except SubscribeError as error:
        return Coverage(channel.name, channel.covers, error.state, note=str(error)), []
    cut = time_of(records[-1].xml) if len(records) >= MAX_EVENTS else None
    found = Coverage(channel.name, channel.covers, ChannelState.READING, oldest, len(records), cut)
    return found, records


def findings_of(
    alerts: Iterable[Alert], rules: Mapping[str, tuple[Verdict, str, str]]
) -> list[Finding]:
    """The alerts of each rule as one finding, in the words of ``rules``."""
    by_rule: dict[str, list[Alert]] = {}
    for alert in alerts:
        by_rule.setdefault(alert.detector_id, []).append(alert)
    findings = []
    for rule, group in by_rule.items():
        verdict, what, advice = rules[rule]
        who = Counter(_who(a) for a in group)
        findings.append(
            Finding(
                verdict,
                rule,
                what,
                advice,
                len(group),
                min(a.first_seen for a in group),
                max(a.last_seen for a in group),
                tuple(text for text, _n in who.most_common(MAX_EXAMPLES) if text),
            )
        )
    return findings


def _who(alert: Alert) -> str:
    parts = [
        alert.entities[key]
        for key in ("user.name", "source.ip", "source.host")
        if alert.entities.get(key)
    ]
    return " from ".join(dict.fromkeys(parts))


def _from_events(events: Iterable[Event]) -> tuple[list[Finding], dict[str, list[str]]]:
    """What no rule covers, because on its own it is no alert; and the events behind it."""
    threats, services, sessions, bound = [], [], [], []
    made: dict[str, Event] = {}
    short: list[tuple[Event, str]] = []
    for event in events:
        task = str(event.extra.get("task_name") or "")
        if event.event.action == "defender.malware.detected":
            threats.append((event, str(event.extra.get("threat_name") or "a threat")))
        elif event.event.action == "windows.service.installed":
            program = str(event.extra.get("service_image") or "")
            if _ODD_PLACE.search(program) or _ODD_PROGRAM.search(program):
                services.append((event, f"{event.extra.get('service_name') or '?'}: {program}"))
        elif event.event.action in {"windows.session.started", "windows.session.resumed"}:
            if event.source.ip is not None and not event.source.ip.is_loopback:
                sessions.append((event, f"{event.user.name or '?'} from {event.source.ip}"))
        elif event.event.action == "windows.wmi.subscribed":
            consumer = str(event.extra.get("wmi_consumer") or "?")
            if _OWN_SUBSCRIPTION not in consumer:
                command = event.extra.get("wmi_command") or event.extra.get("wmi_binding") or "?"
                bound.append((event, f"{consumer}: {command}"))
        elif event.event.action == "windows.task.created":
            if not task.lower().startswith("\\microsoft\\"):
                made[task] = event
        elif event.event.action == "windows.task.deleted":
            first = made.pop(task, None)
            if first is not None and event.timestamp - first.timestamp <= SHORT_LIVED:
                short.append((first, task))
    findings = []
    if threats:
        findings.append(
            grouped(
                threats,
                "defender-found",
                "Microsoft Defender found malware on this PC",
                "Defender normally removes what it finds. Open Windows Security > Virus & threat "
                "protection > Protection history, look whether anything is still open, and run a "
                "full scan.",
            )
        )
    if services:
        findings.append(
            grouped(
                services,
                "odd-service",
                "A program that always runs was installed from an unusual place",
                "Windows services normally run from Program Files or Windows. Look whether you "
                "know this program.",
            )
        )
    if sessions:
        findings.append(
            grouped(
                sessions,
                "remote-session",
                "Somebody used this PC through Remote Desktop",
                "If that was not you, take the PC off the network, change the account's password "
                "from another device, and turn Remote Desktop off.",
            )
        )
    if bound:
        findings.append(
            grouped(
                bound,
                "wmi-subscription",
                "A command was bound to an event of Windows (WMI)",
                "It runs by itself each time that happens, and Task Manager does not show it. "
                "Tools of the PC's maker and of companies use this; so does some malware.",
            )
        )
    if short:
        findings.append(
            grouped(
                short,
                "short-lived-task",
                "A scheduled task was made and taken away again within minutes",
                "Attackers run a program with higher rights this way. Installers and updaters do "
                "it too. Look whether you know the name.",
            )
        )
    behind = {
        "defender-found": threats,
        "odd-service": services,
        "remote-session": sessions,
        "wmi-subscription": bound,
        "short-lived-task": short,
    }
    return findings, {k: [e.id for e, _text in found] for k, found in behind.items() if found}


def grouped(found: list[tuple[Event, str]], kind: str, what: str, advice: str) -> Finding:
    """Several events of one kind as one finding, with when and who."""
    names = Counter(text[:200] for _event, text in found)
    return Finding(
        Verdict.LOOK,
        kind,
        what,
        advice,
        len(found),
        found[0][0].timestamp,
        found[-1][0].timestamp,
        tuple(text for text, _n in names.most_common(MAX_EXAMPLES)),
    )
