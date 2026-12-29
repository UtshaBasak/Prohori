# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What an incident means, in everyday words, made from the incident alone (no model writes here).

Nothing in it is a promise: a sign can have an honest cause, and the words say so.
"""

from collections import Counter
from dataclasses import dataclass

from prohori.reports import clean
from prohori.schema import Confidence, Incident, IndicatorType, Severity
from prohori.ui.clock import here

#: Actions shown in the box; the report below it has all.
MAX_ACTIONS = 3
MAX_NAMED = 3


@dataclass(frozen=True)
class Mark:
    """How a severity is shown: a sign and a word beside the colour, never the colour alone."""

    sign: str
    word: str
    meaning: str
    style: str


MARKS = {
    Severity.LOW: Mark("○", "Low", "worth knowing, seldom urgent", "sev-low"),
    Severity.MEDIUM: Mark(
        "▲", "Medium", "look at it when you can, today or tomorrow", "sev-medium"
    ),
    Severity.HIGH: Mark("◆", "High", "look at it today", "sev-high"),
    Severity.CRITICAL: Mark("■", "Critical", "look at it now", "sev-critical"),
}

SURE = {
    Confidence.HIGH: "Quite sure: the evidence is strong. It can still have an honest cause.",
    Confidence.MEDIUM: "Fairly sure. The signs fit an attack, but an honest cause is possible.",
    Confidence.LOW: "Not very sure. The evidence is weak: look for an honest cause first.",
}
LOOK_YOURSELF = (
    "Read the timeline below and ask whoever is named there whether it was them.",
    "If nobody knows about it, change the passwords of the accounts concerned.",
)


@dataclass(frozen=True)
class Told:
    """The box at the top of an incident."""

    what: tuple[str, ...]
    sure: str
    now: tuple[str, ...]
    more_actions: int
    #: Whether what stands between backticks in ``now`` is a command of ours.
    commands: bool = False


def _named(values: list[str]) -> str:
    shown = [clean(v, 80) for v in values[:MAX_NAMED]]
    if len(values) > MAX_NAMED:
        return f"{', '.join(shown)} and {len(values) - MAX_NAMED} more"
    return " and ".join([", ".join(shown[:-1]), shown[-1]]) if len(shown) > 1 else shown[0]


def _count(number: int, one: str, many: str) -> str:
    return f"one {one}" if number == 1 else f"{number:,} {many}"


def tell(incident: Incident) -> Told:
    """The incident as somebody would tell it who has no time for the tables."""
    first, last = here(incident.first_seen), here(incident.last_seen)
    when = f"on {first:%d %B %Y} at {first:%H:%M}"
    if last.date() != first.date():
        when = f"from {first:%d %B %Y, %H:%M} to {last:%d %B %Y, %H:%M}"
    elif f"{last:%H:%M}" != f"{first:%H:%M}":
        when = f"on {first:%d %B %Y} between {first:%H:%M} and {last:%H:%M}"
    signs = _count(len(incident.alerts), "suspicious sign", "suspicious signs")
    together = " that belong together" if len(incident.alerts) > 1 else ""
    what = [f"Prohori found {signs}{together}, {when}."]
    titles = Counter(clean(a.title, 160) for a in incident.alerts)
    kinds = [title if n == 1 else f"{title} ({n:,} times)" for title, n in titles.most_common(3)]
    what.append("What it saw: " + "; ".join(kinds) + ("; and more." if len(titles) > 3 else "."))
    ips = [i.value for i in incident.indicators if i.type is IndicatorType.IP]
    names = incident.entities.get("user.name") or incident.entities.get("user.id") or ()
    if ips:
        what.append(
            f"It came from the {'address' if len(ips) == 1 else 'addresses'} {_named(ips)}."
        )
    if names:
        accounts = "account" if len(names) == 1 else "accounts"
        what.append(f"It concerns the {accounts} {_named(sorted(names))}.")
    actions = tuple(clean(a) for a in incident.recommended_actions)
    return Told(
        what=tuple(what),
        sure=SURE[incident.confidence],
        now=actions[:MAX_ACTIONS] or LOOK_YOURSELF,
        more_actions=max(0, len(actions) - MAX_ACTIONS),
    )
