# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What happened on this PC in the last days, in five lines (step 80c, ADR-0156).

Counted from the audit log's records: once when the service starts, then record by record as they
are written, so that asking costs nothing. Days are days of UTC, as in the log.
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

from prohori.endpoint.policy import Action
from prohori.parsers import sanitize
from prohori.schema import Severity

#: Days that are kept, today included.
KEPT_DAYS = 31
#: Different rules counted in a day; an attacker cannot make more, but a broken log could.
MAX_RULES = 500
TOP = 3
_MAX_OPEN = 1000

#: Actions in the words of a sentence, for one and for many.
WORDS = {
    Action.SUSPEND_PROCESS: ("program frozen", "programs frozen"),
    Action.SUSPEND_PROCESS_TREE: (
        "program frozen with its helpers",
        "programs frozen with their helpers",
    ),
    Action.KILL_PROCESS: ("program ended", "programs ended"),
    Action.LOWER_PRIORITY: ("program slowed down", "programs slowed down"),
    Action.BLOCK_PROCESS_NETWORK: (
        "program cut off the network",
        "programs cut off the network",
    ),
    Action.SNAPSHOT_TARGETS: ("copy made", "copies made"),
    Action.BLOCK_ADDRESS: ("address blocked", "addresses blocked"),
    Action.QUARANTINE_FILE: ("file put aside", "files put aside"),
    Action.DISABLE_PERSISTENCE: ("start-up entry switched off", "start-up entries switched off"),
    Action.ISOLATE_HOST: ("time cut off the network", "times cut off the network"),
    Action.LOCK_SCREEN: ("time locked", "times locked"),
    Action.SUSPEND_AGENT_TREE: ("AI agent frozen", "AI agents frozen"),
    Action.RESTORE_AGENT_FILES: ("time files put back", "times files put back"),
}


@dataclass
class Day:
    watched: bool = False
    alerts: Counter[str] = field(default_factory=Counter)
    rules: Counter[str] = field(default_factory=Counter)
    done: Counter[str] = field(default_factory=Counter)
    failed: int = 0
    unanswered: int = 0
    #: Starts after which a time without protection was found.
    gaps: int = 0


@dataclass
class Tally:
    days: dict[date, Day] = field(default_factory=dict)
    titles: dict[str, str] = field(default_factory=dict)
    #: Actions begun, whose outcome is written in a record of its own.
    _open: dict[str, str] = field(default_factory=dict)
    first: datetime | None = None
    #: When the weekly summary was last told.
    told: datetime | None = None

    def load(self, records: Iterable[dict[str, Any]]) -> None:
        for record in records:
            self.add(record.get("kind"), record.get("data"), record.get("time"))

    def add(self, kind: object, data: object, time: object) -> None:
        """Count one record. What cannot be read is left out: a summary is no proof."""
        if not isinstance(data, dict) or not isinstance(time, str):
            return
        try:
            when = datetime.fromisoformat(time.replace("Z", "+00:00"))
        except ValueError:
            return
        if when.tzinfo is None:
            return
        self.first = self.first or when
        if kind == "note" and data.get("event") == WEEKLY:
            self.told = when
        day = self._day(when.date())
        if day is None:
            return
        if kind == "heartbeat":
            day.watched = True
            day.gaps += "gap" in data
        elif kind == "alert":
            self._alert(day, data)
        elif kind == "action":
            self._action(day, data)
        elif kind == "proposal":
            day.unanswered += data.get("phase") == "expired"

    def _day(self, day: date) -> Day | None:
        if day not in self.days:
            newest = max(self.days, default=day)
            if day <= newest - timedelta(days=KEPT_DAYS):
                return None
            self.days[day] = Day()
            limit = max(newest, day) - timedelta(days=KEPT_DAYS)
            for old in [d for d in self.days if d <= limit]:
                del self.days[old]
        return self.days[day]

    def _alert(self, day: Day, data: dict[str, Any]) -> None:
        severity, rule = str(data.get("severity")), str(data.get("rule"))
        if severity not in {s.value for s in Severity} or data.get("repeat") is True:
            return
        day.alerts[severity] += 1
        if rule in day.rules or len(day.rules) < MAX_RULES:
            day.rules[rule] += 1
        if rule in self.titles or len(self.titles) < MAX_RULES:
            self.titles[rule] = str(data.get("title") or rule)

    def _action(self, day: Day, data: dict[str, Any]) -> None:
        phase, number = data.get("phase"), str(data.get("id"))
        if phase == "intent":
            while len(self._open) >= _MAX_OPEN:
                del self._open[next(iter(self._open))]
            self._open[number] = str(data.get("action"))
        elif phase in {"done", "failed"}:
            action = self._open.pop(number, None)
            if phase == "failed":
                day.failed += 1
            elif action is not None:
                day.done[action] += 1

    def summary(self, now: datetime, days: int) -> dict[str, Any]:
        """The last ``days`` days, today included."""
        since = now.date() - timedelta(days=days - 1)
        chosen = [day for when, day in self.days.items() if since <= when <= now.date()]
        alerts: Counter[str] = sum((d.alerts for d in chosen), Counter())
        rules: Counter[str] = sum((d.rules for d in chosen), Counter())
        done: Counter[str] = sum((d.done for d in chosen), Counter())
        return {
            "from": since.isoformat(),
            "to": now.date().isoformat(),
            "days": days,
            "days_watched": sum(d.watched for d in chosen),
            "alerts": {s.value: alerts[s.value] for s in reversed(Severity)},
            "top": [
                {"rule": rule, "title": self.titles.get(rule, rule), "count": count}
                for rule, count in rules.most_common(TOP)
            ],
            "done": dict(done),
            "failed": sum(d.failed for d in chosen),
            "unanswered": sum(d.unanswered for d in chosen),
            "gaps": sum(d.gaps for d in chosen),
        }


#: The note in the audit log that says when the last weekly summary was told.
WEEKLY = "weekly summary"
WEEK = timedelta(days=7)


def due(tally: Tally, now: datetime) -> bool:
    """Whether a week has passed since the last summary, or since Prohori began to watch."""
    since = tally.told or tally.first
    return since is not None and now - since >= WEEK


def _many(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def lines(summary: dict[str, Any]) -> list[str]:
    """Five lines somebody can read who knows nothing about any of it."""
    days, watched = int(summary["days"]), int(summary["days_watched"])
    first = f"Watched on {watched} of {_many(days, 'day', 'days')}."
    if summary["gaps"]:
        first += f" {_many(summary['gaps'], 'time', 'times')} Prohori was ended without notice."
    counted = {name: n for name, n in summary["alerts"].items() if n}
    total = sum(counted.values())
    second = "No alerts."
    if total:
        parts = ", ".join(f"{n} {name}" for name, n in counted.items())
        second = f"{_many(total, 'alert', 'alerts')}: {parts}."
        most = summary["top"][0]
        second += f" Most often: {sanitize(str(most['title']))} ({most['count']})."
    acted = []
    for name, count in summary["done"].items():
        try:
            acted.append(_many(count, *WORDS[Action(name)]))
        except (KeyError, ValueError):
            continue
    third = f"Prohori acted: {', '.join(acted)}." if acted else "Prohori changed nothing."
    if summary["failed"]:
        third += f" {_many(summary['failed'], 'action', 'actions')} failed."
    if summary.get("in_effect"):
        third += f" Still in effect: {summary['in_effect']} (prohori respond list)."
    fourth = "No question waits for you."
    if summary.get("waiting"):
        asked = _many(summary["waiting"], "question waits", "questions wait")
        fourth = f"{asked} for you (prohori respond waiting)."
    if summary["unanswered"]:
        fourth += f" {summary['unanswered']} closed without an answer."
    attention = summary.get("attention")
    if attention is None:
        fifth = "This PC's settings were not checked yet (prohori checkup)."
    elif attention:
        fifth = f"{_many(attention, 'setting needs', 'settings need')} attention (prohori checkup)."
    else:
        fifth = "The security settings of this PC are in order."
    return [first, second, third, fourth, fifth]
