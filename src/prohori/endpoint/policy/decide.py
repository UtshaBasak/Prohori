# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The decision function: alert + policy -> what Prohori would do, and at which mode.

It is pure: it reads the alert and the policy and never the clock, the operating system or a
file, so the same alert and policy always give the same decision, and ``prohori policy
explain`` shows exactly what the service would decide.

The order of the checks is the order of the safety rules:

1. A suppressed alert, or one an allow entry covers, gets no actions.
2. The first playbook in file order whose rule and severity match is chosen; the others that
   would also have matched are listed, never added.
   A quota's alert that no playbook matches gets what the quota itself wants done.
3. If the alert names a process on the built-in never-touch list, there are no actions at all
   (R2). Nothing in the policy can change this.
4. Actions that need something the alert does not name (a process, a file, an address) are
   dropped with the reason.
5. The playbook's mode is capped by the global mode (R1).
"""

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum

from prohori.endpoint.policy.model import Action, AllowEntry, Mode, Playbook, Policy, Target
from prohori.endpoint.policy.never_touch import never_touch_reason
from prohori.schema import Alert

#: The alert entity fields that name each kind of target.
TARGET_FIELDS: dict[Target, tuple[str, ...]] = {
    Target.NONE: (),
    Target.PROCESS: ("process.pid", "process.executable", "process.name"),
    Target.FILE: ("file.path", "registry.path"),
    Target.ADDRESS: ("destination.ip", "source.ip"),
    Target.AGENT: ("extra.agent_root",),
}


class Outcome(StrEnum):
    """What would happen. Only ``ask`` and ``enforce`` ever lead to an action."""

    NOTHING = "nothing"  # no playbook, allowed, suppressed, never-touch or no usable action
    OBSERVE = "observe"  # the alert is shown; the actions are listed for information only
    ASK = "ask"  # Prohori proposes the actions and waits for the user
    ENFORCE = "enforce"  # Prohori acts, then tells the user


@dataclass(frozen=True)
class Decision:
    alert_id: str
    detector_id: str
    outcome: Outcome
    #: The playbook's mode capped by the global mode; ``observe`` when no playbook applies.
    mode: Mode
    #: The actions the playbook would take, after the never-touch and target checks.
    actions: tuple[Action, ...]
    playbook: Playbook | None
    allow: AllowEntry | None
    #: Other playbooks that also match; the first match in file order is the one used.
    also_matched: tuple[str, ...]
    #: Playbook actions left out, each with why.
    dropped: tuple[tuple[Action, str], ...]
    reasons: tuple[str, ...]

    @property
    def acts(self) -> bool:
        """Whether this decision would lead to an action (after approval, in ``ask``)."""
        return self.outcome in {Outcome.ASK, Outcome.ENFORCE}


def _allowed_by(alert: Alert, policy: Policy) -> AllowEntry | None:
    entities = alert.entities
    for item in policy.allow:
        entry = item.entry
        if not (
            entry.covers(alert.detector_id)
            and entry.in_force(alert.last_seen)
            and entry.matches_values(entities)
        ):
            continue
        if item.signer is not None:
            signer = entities.get("process.signer")
            if signer is None or signer.strip().casefold() != item.signer.casefold():
                continue
        return item
    return None


#: These act on one running process, which only its id names for certain.
NEEDS_PID = frozenset(
    {
        Action.SUSPEND_PROCESS,
        Action.SUSPEND_PROCESS_TREE,
        Action.KILL_PROCESS,
        Action.LOWER_PRIORITY,
    }
)


def _fields(action: Action) -> tuple[str, ...]:
    """The fields of an alert of which one must name what ``action`` acts on."""
    return ("process.pid",) if action in NEEDS_PID else TARGET_FIELDS[action.target]


def _target_named(action: Action, entities: dict[str, str]) -> bool:
    return action.target is Target.NONE or any(
        entities.get(field, "").strip() for field in _fields(action)
    )


#: The rule about a quota, and the alert's entity that names which one.
QUOTA_RULE = "PRH-LIMIT-001"
QUOTA_FIELD = "extra.quota"


def _quota_playbook(alert: Alert, policy: Policy) -> Playbook | None:
    """What a quota wants done, as a playbook: its own ``do``, up to the global mode."""
    if alert.detector_id != QUOTA_RULE:
        return None
    named = alert.entities.get(QUOTA_FIELD)
    for quota in policy.quotas:
        if quota.id == named:
            rules, ttl = (QUOTA_RULE,), timedelta(minutes=15)
            return Playbook(quota.id, rules, None, quota.actions, Mode.ENFORCE, ttl)
    return None


def decide(alert: Alert, policy: Policy) -> Decision:
    """What ``policy`` says to do about ``alert`` (nothing is done here)."""
    matching = [p for p in policy.playbooks if p.matches(alert.detector_id, alert.severity)]
    playbook = matching[0] if matching else _quota_playbook(alert, policy)
    also = tuple(p.id for p in matching[1:])

    def nothing(reason: str, allow: AllowEntry | None = None) -> Decision:
        return Decision(
            alert_id=alert.id,
            detector_id=alert.detector_id,
            outcome=Outcome.NOTHING,
            mode=Mode.OBSERVE,
            actions=(),
            playbook=playbook,
            allow=allow,
            also_matched=also,
            dropped=(),
            reasons=(reason,),
        )

    if alert.suppression is not None:
        return nothing(f"the alert was suppressed by {alert.suppression.id!r}")
    allow = _allowed_by(alert, policy)
    if allow is not None:
        return nothing(f"allow entry {allow.id!r} covers it: {allow.entry.reason}", allow)
    if playbook is None:
        return nothing("no playbook matches this rule and severity; the alert is only shown")
    untouchable = never_touch_reason(alert.entities)
    if untouchable is not None:
        return nothing(f"{untouchable}; Prohori never acts on it, whatever the policy says")
    actions: list[Action] = []
    dropped: list[tuple[Action, str]] = []
    for action in playbook.actions:
        if _target_named(action, alert.entities):
            actions.append(action)
        else:
            fields = " or ".join(_fields(action))
            dropped.append((action, f"the alert names no {action.target.value} ({fields})"))
    mode = playbook.mode.cap(policy.mode)
    reasons = [f"playbook {playbook.id!r} matches ({playbook.condition})"]
    if mode is not playbook.mode:
        reasons.append(f"its mode {playbook.mode.value} is capped by the global mode {mode.value}")
    if not actions:
        reasons.append("none of its actions has a target in this alert")
        outcome = Outcome.NOTHING
    else:
        outcome = Outcome(mode.value)
    return Decision(
        alert_id=alert.id,
        detector_id=alert.detector_id,
        outcome=outcome,
        mode=mode,
        actions=tuple(actions),
        playbook=playbook,
        allow=None,
        also_matched=also,
        dropped=tuple(dropped),
        reasons=tuple(reasons),
    )


def can_restore(policy: Policy) -> bool:
    """Whether some playbook may put back files an AI agent's processes deleted (at ``ask`` or
    ``enforce`` after the global mode); only then does the service copy agents' folders."""
    return any(
        Action.RESTORE_AGENT_FILES in p.actions and p.mode.cap(policy.mode) is not Mode.OBSERVE
        for p in policy.playbooks
    )
