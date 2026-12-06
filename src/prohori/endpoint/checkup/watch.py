# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which protections got weaker since the last checkup, and the events that say so (step 47c).

The service runs the checkup once a day (and at each start) and compares it with the last run
it recorded in its audit log. Plain functions only; :mod:`prohori.endpoint.service.checkups`
runs them.

- **Only a drop alerts:** a check that was OK and is now weak or at risk, or weak and now at
  risk. A check that cannot be read this time (unknown, needs an administrator, not
  applicable) is not a change: the last rated status is kept, so OK, then unknown, then weak
  is still a drop from OK.
- **The first run is a baseline.** What is off then is shown by ``prohori checkup``, not
  alerted.
- **Not every drop is someone switching something off.** Checks that get worse with time alone
  (:data:`AGEING`: signatures and updates going out of date) never alert; a check that Prohori
  itself changed with ``checkup fix`` or its undo since the last run does not either, nor a
  check a live event already alerted on (:data:`LIVE_EVENTS`: Defender's event 5001).
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime

from prohori.endpoint.checkup.model import Result, Risk, Status
from prohori.schema import Event

#: Statuses that rate a protection, worst last; the others mean "not known this time".
RANK = {Status.OK: 0, Status.WEAK: 1, Status.AT_RISK: 2}
#: Checks that get worse with time alone: nobody switched them off.
AGEING = frozenset({"defender-signatures", "windows-update"})
#: Live events that already alert on a check, by ``event.action``.
LIVE_EVENTS = {"defender.realtime.disabled": "defender-realtime"}
#: ``log_source`` of the events Prohori makes itself.
LOG_SOURCE = "prohori-checkup"
WEAKENED = "windows.protection.weakened"
AUDIT_BROKEN = "prohori.audit.broken"


@dataclass(frozen=True)
class Drop:
    """A protection that got weaker."""

    check: str
    title: str
    before: Status
    after: Status
    risk: Risk
    state: str

    def as_dict(self) -> dict[str, str]:
        return {
            "check": self.check,
            "title": self.title,
            "before": self.before.value,
            "after": self.after.value,
            "risk": self.risk.value,
            "state": self.state,
        }


def rated(results: Iterable[Result]) -> dict[str, str]:
    """Each check's status, for the record of a run."""
    return {r.id: r.status.value for r in results}


def carry(known: Mapping[str, str], statuses: Mapping[str, str]) -> dict[str, str]:
    """The last rated status of each check after a run: unread checks keep the one before."""
    merged = dict(known)
    for check, value in statuses.items():
        try:
            status = Status(value)
        except ValueError:
            continue
        if status in RANK:
            merged[check] = status.value
    return merged


def drops(
    known: Mapping[str, str] | None, results: Iterable[Result]
) -> tuple[list[Drop], dict[str, str]]:
    """The protections that got weaker since ``known`` (the last rated statuses; ``None`` for
    the first run), and the checks left out with why. Nothing is left out of the first run's
    baseline, and nothing alerts in it."""
    found: list[Drop] = []
    skipped: dict[str, str] = {}
    if known is None:
        return found, skipped
    for result in results:
        if result.status not in RANK:
            continue
        try:
            before = Status(known.get(result.id, ""))
        except ValueError:
            continue
        if before not in RANK or RANK[result.status] <= RANK[before]:
            continue
        if result.id in AGEING:
            skipped[result.id] = "out of date, not switched off"
            continue
        found.append(
            Drop(result.id, result.title, before, result.status, result.risk, result.state)
        )
    return found, skipped


def drop_event(drop: Drop, at: datetime) -> Event:
    """The event a drop is alerted from (PRH-WIN-008 for high-risk checks, PRH-WIN-009)."""
    raw = (
        f"{at.isoformat()} checkup {drop.check}: {drop.before.value} -> {drop.after.value} "
        f"({drop.state})"
    )
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": WEAKENED, "category": "admin", "outcome": "success"},
            "raw": raw[:4000],
            "extra": {
                "check": drop.check,
                "title": drop.title,
                "before": drop.before.value,
                "after": drop.after.value,
                "risk": drop.risk.value,
                "state": drop.state[:200],
            },
        }
    )


def audit_event(message: str, seq: int | None, last_good: int | None, at: datetime) -> Event:
    """The event a broken audit log is alerted from (PRH-WIN-010)."""
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": LOG_SOURCE,
            "event": {"action": AUDIT_BROKEN, "category": "admin", "outcome": "failure"},
            "raw": f"{at.isoformat()} audit log: {message}"[:4000],
            "extra": {
                "problem": message[:200],
                "seq": seq if seq is not None else -1,
                "last_good": last_good if last_good is not None else -1,
            },
        }
    )
