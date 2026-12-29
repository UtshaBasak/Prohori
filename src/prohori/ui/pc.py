# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the Prohori service of this PC says, for the pages. It is only asked, never told to do
anything: :data:`READS` is all these pages can send, whatever a page or a request says.
"""

import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import tally
from prohori.endpoint.audit.verify import Report, verify
from prohori.endpoint.checkup import STATUS_LABELS, Result, Status, attention_order
from prohori.endpoint.checkup.fixes import FIXES
from prohori.endpoint.policy.model import Action
from prohori.endpoint.service import (
    Client,
    ProtocolError,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service.messages import DONE_WORDS, WANTED_WORDS
from prohori.reports import clean
from prohori.ui.plain import Told

#: The commands of the service that only answer.
READS = frozenset(
    {
        "status",
        "stories",
        "actions",
        "proposals",
        "checkup",
        "summary",
        "vault",
        "checkup_fixes",
        "policy",
    }
)
MAX_ROWS = 200

MODES = {
    "observe": "It only tells you what it sees and never acts by itself.",
    "ask": "It asks you before it does anything.",
    "enforce": "It acts by itself where the policy allows it, and tells you.",
}
STATES = {
    "pending": "begun, may be in effect",
    "active": "in effect",
    "permanent": "done, nothing to undo",
    "undone": "undone",
    "failed": "failed",
    "refused": "not done: Prohori refused it",
}
#: How each status of a check is shown, with a sign beside the word.
CHECK_MARKS = {
    Status.OK: ("✓", "sev-low"),
    Status.WEAK: ("▲", "sev-medium"),
    Status.AT_RISK: ("◆", "sev-high"),
}


class NotAnsweredError(Exception):
    """The service runs but gave no useful answer; the message says why."""


class NotRunningError(Exception):
    """There is no service to ask."""


NO_PART = (
    "These pages cannot ask the Prohori service, so they do not know whether it watches this PC: "
    "the part of Prohori for that is not installed. Install it with: "
    'pip install "prohori[endpoint,ui]"'
)


def _words(table: Mapping[Action, str], action: object) -> str:
    try:
        return table.get(Action(str(action)), clean(action, 60))
    except ValueError:
        return clean(action, 60)


def _time(value: object) -> str:
    text = clean(value, 40)
    return f"{text[:16].replace('T', ' ')} UTC" if text else "-"


def pc_started() -> datetime | None:
    """When this PC was last started; ``None`` if that cannot be told here."""
    try:
        import psutil

        return datetime.fromtimestamp(psutil.boot_time(), UTC)
    except (ImportError, OSError, RuntimeError):
        return None


def _later(time: object, than: datetime | None) -> bool:
    if than is None:
        return False
    try:
        return datetime.fromisoformat(str(time)) > than
    except (TypeError, ValueError):  # not a time, or one without its zone
        return False


@dataclass
class ThisPc:
    """The service of this PC and its audit log, for reading."""

    connect: Callable[[], Client | None]
    audit_dir: Path
    booted: Callable[[], datetime | None] = pc_started
    _verifying: threading.Lock = field(default_factory=threading.Lock)

    def ask(self, command: str, **args: str | bool | int) -> Any:  # noqa: ANN401 - JSON values
        """The answer to one of :data:`READS`.

        Raises:
            NotRunningError: if no service runs.
            NotAnsweredError: if it cannot be asked, or cannot or will not answer.
        """
        if command not in READS:
            raise ValueError(command)
        try:
            client = self.connect()
            answer = client.send(command, **args) if client is not None else None
        except ImportError:  # the service may well run: this must not sound as if it did not
            raise NotAnsweredError(NO_PART) from None
        except UntrustedServerError:
            raise NotAnsweredError(
                "Something answers in the place of the Prohori service that is not the installed "
                "one. Nothing was sent to it."
            ) from None
        except (ServiceUnavailableError, ProtocolError, OSError) as error:
            raise NotAnsweredError(f"The service does not answer: {clean(error)}") from None
        if answer is None:
            raise NotRunningError
        if not answer.ok:
            raise NotAnsweredError(f"The service says: {clean(answer.message)}")
        return answer.result

    # ------------------------------------------------------------------ the views

    def status(self) -> dict[str, Any]:
        status = dict(self.ask("status"))
        waiting = [
            {
                "id": clean(p.get("id"), 60),
                "wants": _words(WANTED_WORDS, p.get("action")),
                "target": clean(p.get("target"), 200),
                "title": clean(p.get("title"), 200),
                "until": _time(p.get("until")),
            }
            for p in self.ask("proposals")[:MAX_ROWS]
        ]
        mode = clean(status.get("mode"), 20)
        return {
            "mode": MODES.get(mode, mode),
            "level": clean(status.get("level"), 20) if status.get("level") else "",
            "since": _time(status.get("started")),
            "runs_version": clean(status.get("version"), 20) if status.get("version") else "",
            "in_effect": int(status.get("in_effect") or 0),
            "waiting": waiting,
            "problems": _problems(status),
            "week": self.week(),
            "blind": _strings((status.get("sensors") or {}).get("gaps")),
        }

    def level(self) -> tuple[str, bool]:
        """How far Prohori may go: the level, empty when none was chosen, and whether it follows a
        policy that somebody wrote instead."""
        found = dict(self.ask("policy"))
        level = clean(found.get("level"), 20) if found.get("level") else ""
        return level, bool(found.get("file")) and not level

    def week(self) -> list[str]:
        """The last seven days in a few sentences, as the service tells them once a week."""
        return [clean(line) for line in tally.lines(dict(self.ask("summary", days=7)))]

    def fixes(self) -> list[dict[str, Any]]:
        """The fixes of the checkup that Prohori made and that hold; ``restart`` for one that
        waits for a restart of the PC."""
        rows = dict(self.ask("checkup_fixes")).get("in_effect") or []
        booted = self.booted()
        found = []
        for row in rows:
            fix = FIXES.get(str(row.get("fix")))
            waits = fix is not None and fix.restart and _later(row.get("time"), booted)
            told = {"id": clean(row.get("fix"), 60), "time": _time(row.get("time"))}
            found.append({**told, "restart": waits})
        return found

    def vault(self) -> dict[str, Any]:
        """When the service last copied the user's folders, and how that went."""
        found = dict(self.ask("vault"))
        return {
            "folders": int(found.get("folders") or 0),
            "last": clean(found.get("id"), 60) if found.get("id") else "",
            "files": int(found.get("files") or 0),
            "error": clean(found.get("error"), 200) if found.get("error") else "",
            "changed": bool(found.get("mass_change")),
            "tested": int(found.get("tested") or 0),
            "damaged": int(found.get("damaged") or 0),
            "runs": [{"id": r, "when": run_time(r)} for r in _strings(found.get("runs"))],
        }

    def stories(self) -> list[dict[str, Any]]:
        return list(self.ask("stories"))[:MAX_ROWS]

    def story(self, story_id: str) -> dict[str, Any]:
        return dict(self.ask("stories", id=story_id))

    def actions(self) -> list[dict[str, Any]]:
        """What Prohori did, the newest first: whatever can still be taken back, however old, and
        of the rest as many as a page holds."""
        rows = [
            {
                "id": clean(a.get("id"), 60),
                "did": _words(DONE_WORDS, a.get("action")),
                "target": clean(a.get("target"), 200),
                "rule": clean(a.get("rule"), 64),
                "time": _time(a.get("time")),
                "state": STATES.get(str(a.get("state")), clean(a.get("state"), 30)),
                "error": clean(a.get("error"), 200) if a.get("error") else "",
                "undoable": a.get("state") in ("pending", "active"),
            }
            for a in self.ask("actions", all=True)
        ]
        rows.reverse()
        room = MAX_ROWS - sum(bool(r["undoable"]) for r in rows)
        kept = []
        for row in rows:
            if not row["undoable"]:
                room -= 1
                if room < 0:
                    continue
            kept.append(row)
        return kept

    def checkup(self) -> dict[str, Any]:
        """The last run of the service's own checkup; none is started here."""
        answer = self.ask("checkup")
        looking = answer.get("running") is not None
        latest = answer.get("latest")
        if not isinstance(latest, dict):
            nothing = {"time": "", "system": "", "flagged": [], "others": [], "error": ""}
            return {**nothing, "looking": looking}
        try:
            results = [Result.from_dict(r) for r in latest.get("results") or []]
        except ValueError:
            raise NotAnsweredError("The service's checkup cannot be read.") from None
        flagged = attention_order(results)
        ids = {r.id for r in flagged}
        return {
            "time": _time(latest.get("time")),
            "system": clean(latest.get("windows"), 120) if latest.get("windows") else "",
            "flagged": [_check(r) for r in flagged],
            "others": [_check(r) for r in results if r.id not in ids],
            "looking": looking,
            "error": clean(latest.get("error"), 200) if latest.get("error") else "",
        }

    def audit(self) -> dict[str, Any] | None:
        """Whether the audit log is whole; ``None`` if there is none this user may read."""
        try:
            if not self.audit_dir.is_dir():
                return None
            with self._verifying:  # reading a long log keeps the disk busy: one at a time
                report = verify(self.audit_dir)
        except OSError as error:
            msg = f"The audit log cannot be read: {error.strerror or error}"
            raise NotAnsweredError(clean(msg)) from None
        return _audit(report)


def run_time(run_id: str) -> str:
    """When a run of the vault was made, from its name: ``20261229T165200Z-0a1b2c``."""
    try:
        made = datetime.strptime(run_id[:16], "%Y%m%dT%H%M%SZ")  # noqa: DTZ007 - it says Z
    except ValueError:
        return run_id
    return f"{made:%Y-%m-%d %H:%M} UTC"


def _strings(values: object) -> list[str]:
    return [clean(v, 300) for v in values if v] if isinstance(values, list) else []


def _problems(status: dict[str, Any]) -> list[str]:
    """What needs a look, in sentences."""
    found = []
    if status.get("breaker_tripped"):
        found.append(
            "Prohori limited itself after too many actions and asks before acting. "
            "`prohori respond reset-limit` lets it act again."
        )
    if isinstance(gap := status.get("last_gap"), dict):
        found.append(
            f"Prohori was stopped without notice from {_time(gap.get('since'))} to "
            f"{_time(gap.get('until'))}. Something may have stopped it."
        )
    found += [
        f"The policy has a mistake, so the one before stays in force: {p}"
        for p in _strings(status.get("policy_problems"))
    ]
    found += [f"The audit log has a problem: {p}" for p in _strings(status.get("journal_problems"))]
    checkup = status.get("checkup")
    if isinstance(checkup, dict):
        if checkup.get("audit_ok") is False:
            found.append("The audit log no longer checks out: somebody may have changed it.")
        if number := checkup.get("attention"):
            found.append(f"The checkup found {number} protection(s) that need attention.")
    if isinstance(failures := status.get("failures"), dict):
        found += [f"A part of the service fails: {clean(name, 60)}" for name in failures]
    return found


def _check(result: Result) -> dict[str, str]:
    sign, style = CHECK_MARKS.get(result.status, ("?", "sev-unknown"))
    return {
        "id": result.id,
        "title": clean(result.title),
        "sign": sign,
        "style": style,
        "word": STATUS_LABELS[result.status],
        "state": clean(result.state),
        "why": clean(result.why),
        "advice": clean(result.advice),
        "area": result.area.value,
    }


def _audit(report: Report) -> dict[str, Any]:
    problem = report.problems[0] if report.problems else None
    return {
        "ok": report.ok,
        "records": report.records,
        "files": len(report.files),
        "problem": clean(problem.message) if problem else "",
        "last_good": problem.last_good if problem else None,
        "warnings": [clean(w) for w in report.warnings],
    }


# ---------------------------------------------------------------------- plain words


def tell_story(view: dict[str, Any], story: dict[str, Any]) -> Told:
    """The box over a story. ``view`` is the cleaned one, without account names."""
    count = int(story.get("alert_count") or len(view["alerts"]))
    signs = "one suspicious sign" if count == 1 else f"{count:,} suspicious signs"
    what = [f"It began on {view['began']} (UTC) with {view['program']}. Prohori saw {signs}."]
    titles = list(dict.fromkeys(a["title"] for a in view["alerts"]))
    what.append("What it saw: " + "; ".join(titles[:3]) + ("; and more." if titles[3:] else "."))
    if touched := [f"{part['title'].lower()}: {part['count']:,}" for part in view["touched"]]:
        what.append(f"What it reached: {', '.join(touched)}.")
    kinds = len(story.get("signs") or [])
    if kinds >= 3:
        sure = "Quite sure: signs of several kinds in one story. It can still have an honest cause."
    elif kinds == 2 or story.get("severity") in ("high", "critical"):
        sure = "Fairly sure. An installer or a tool for administrators can look the same."
    else:
        sure = "Not very sure. The evidence is weak: look for an honest cause first."
    return Told(tuple(what), sure, tuple(_story_steps(story)), 0, commands=True)


def _story_steps(story: dict[str, Any]) -> Sequence[str]:
    steps = []
    if waiting := story.get("proposals"):
        wants = _words(WANTED_WORDS, waiting[0].get("action"))
        steps.append(
            f"Prohori asks you whether it should {wants}. See the question with "
            "`prohori respond waiting` and answer it there."
        )
    active = [a for a in story.get("actions") or [] if a.get("state") in ("pending", "active")]
    if active:
        did = _words(DONE_WORDS, active[0].get("action"))
        steps.append(
            f"Prohori {did}. If you know the program and it is honest, take that back with "
            f"`prohori respond undo {clean(active[0].get('id'), 60)}`."
        )
    steps.append("If you started this program yourself and trust it, there is nothing to do.")
    steps.append("If you did not, or are not sure, `prohori help-me` leads you through what to do.")
    return steps
