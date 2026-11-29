# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Measure the unrecovered-failure rule (PRH-AUTH-012) with users who give up.

Every simulated user who mistypes a password signs in a moment later, so the background has
almost no failure that is never followed by a success, and a threshold taken from it would only
reflect the simulator. Real users sometimes give up. This module drops, **for evaluation only**,
the success after a share of the benign failures (chosen by a hash of the scenario, variant,
seed and line, so runs repeat) and measures what the rule counts on the result. The simulator,
its fixtures and every other result are unchanged.

ADR-0055 fixes the procedure: the threshold is twice the benign maximum at
:data:`STATED_ABANDONMENT` on the default variants, seeds 1 to 5, rounded up, and is committed
before the fresh held-out runs (:data:`FRESH_SEEDS`) are scored once.
"""

import hashlib
import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import Any

from prohori.rules import CompiledRule
from prohori.schema import Event
from prohori.simulate.evaluate import RuleScore, ScenarioScore, detect, score_run
from prohori.simulate.run import Simulation, simulate
from prohori.simulate.scenarios import SCENARIOS

RESULTS_FORMAT = "prohori.unrecovered-eval/1"
RULE_ID = "PRH-AUTH-012"
FAILURES = frozenset({"auth.signin.failure", "ssh.login.failure"})
SUCCESSES = frozenset({"auth.signin.success", "ssh.login.success"})
#: The rule's follow-up time and window (kept equal to the rule file; checked by the tests).
FOLLOW_UP = timedelta(minutes=30)
WINDOW = timedelta(hours=1)
#: How soon after a benign failure a success counts as the user's retry, for dropping it.
RETRY = timedelta(minutes=5)
#: The share of benign failures whose user gives up, on which the threshold is set.
STATED_ABANDONMENT = 0.25
#: The shares reported.
ABANDONMENT = (0.0, 0.05, 0.1, 0.25, 0.5)
#: Seeds the threshold is derived on, and the fresh seeds scored once afterwards.
DERIVATION_SEEDS = range(1, 6)
FRESH_SEEDS = range(6, 11)
CAVEAT = (
    "Synthetic results. Simulated users always sign in again after a typo; the abandonment "
    "shares are an evaluation-only assumption, not a measurement of real users."
)


def account(event: Event) -> str | None:
    """The account the rule keys on: ``user.id``, else ``user.name``, else ``user.email_hash``."""
    return event.user.id or event.user.name or event.user.email_hash


def address(event: Event) -> str | None:
    """The address the rule keys on: ``source.ip``, else ``source.host``."""
    return str(event.source.ip) if event.source.ip is not None else event.source.host


def existing_failure(event: Event) -> bool:
    return event.event.action in FAILURES and event.event.reason != "unknown_user"


def _gives_up(simulation: Simulation, line: int, share: float) -> bool:
    key = f"{simulation.scenario.name}:{simulation.variant}:{simulation.seed}:{line}"
    digest = hashlib.sha256(key.encode()).digest()
    return int.from_bytes(digest[:4], "big") / 2**32 < share


def _parsed(simulation: Simulation) -> tuple[list[Event], dict[str, int]]:
    events: list[Event] = []
    detection = detect(simulation, [], events=events)
    return sorted(events, key=lambda e: (e.timestamp, e.id)), detection.line_of


def abandon(simulation: Simulation, share: float) -> Simulation:
    """``simulation`` without the success that followed ``share`` of the benign failures.

    The success dropped is the first benign success of the same account from the same address
    within :data:`RETRY` after the failure.
    """
    if share <= 0:
        return simulation
    events, line_of = _parsed(simulation)
    labels = [attack for _, attack in simulation.lines]
    benign = {e.id for e in events if labels[line_of[e.id] - 1] is None}
    dropped: set[int] = set()
    for index, failure in enumerate(events):
        if failure.id not in benign or not existing_failure(failure):
            continue
        if not _gives_up(simulation, line_of[failure.id], share):
            continue
        key = (account(failure), address(failure))
        for later in events[index + 1 :]:
            if later.timestamp - failure.timestamp > RETRY:
                break
            if (
                later.event.action in SUCCESSES
                and later.id in benign
                and (account(later), address(later)) == key
            ):
                dropped.add(line_of[later.id])
                break
    lines = [line for n, line in enumerate(simulation.lines, start=1) if n not in dropped]
    return replace(simulation, lines=lines)


def unrecovered(events: Sequence[Event]) -> list[Event]:
    """The existing-account failures no success of the same account and address follows within
    :data:`FOLLOW_UP` (a failure the log ends before is unrecovered, as the engine decides it).
    """
    ordered = sorted(events, key=lambda e: (e.timestamp, e.id))
    found: list[Event] = []
    for index, failure in enumerate(ordered):
        if not existing_failure(failure) or account(failure) is None:
            continue
        key = (account(failure), address(failure))
        recovered = False
        for later in ordered[index + 1 :]:
            if later.timestamp - failure.timestamp > FOLLOW_UP:
                break
            if later.event.action in SUCCESSES and (account(later), address(later)) == key:
                recovered = True
                break
        if not recovered:
            found.append(failure)
    return found


def largest_hour(points: Iterable[tuple[datetime, str, str]]) -> int:
    """The most distinct values one key has within any window (``t - event time < window``)."""
    by_key: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    for when, key, value in points:
        by_key[key].append((when, value))
    best = 0
    for items in by_key.values():
        items.sort()
        start = 0
        for end in range(len(items)):
            while items[end][0] - items[start][0] >= WINDOW:
                start += 1
            best = max(best, len({value for _, value in items[start : end + 1]}))
    return best


def benign_maximum(simulation: Simulation) -> int:
    """The most distinct accounts with a benign unrecovered failure in one log and hour."""
    events, line_of = _parsed(simulation)
    labels = [attack for _, attack in simulation.lines]
    points = [
        (e.timestamp, e.log_source, name)
        for e in unrecovered(events)
        if labels[line_of[e.id] - 1] is None and (name := account(e)) is not None
    ]
    return largest_hour(points)


def threshold(maximum: int) -> int:
    """ADR-0036's margin rule, at least 2 (a distinct threshold's minimum)."""
    return max(2, math.ceil(2 * maximum))


def derive(seeds: Sequence[int] = DERIVATION_SEEDS) -> dict[str, Any]:
    """The benign maxima on the default variants at every abandonment share, and the threshold."""
    shares: dict[str, dict[str, Any]] = {}
    for share in ABANDONMENT:
        best = 0
        where: dict[str, object] | None = None
        for name in sorted(SCENARIOS):
            for seed in seeds:
                value = benign_maximum(abandon(simulate(name, seed=seed, variant="default"), share))
                if value > best:
                    best, where = value, {"scenario": name, "seed": seed}
        shares[f"{share:g}"] = {"max": best, "where": where}
    stated = shares[f"{STATED_ABANDONMENT:g}"]
    return {
        "variant": "default",
        "seeds": list(seeds),
        "rule": "threshold = max(2, ceil(2 x benign maximum at the stated abandonment))",
        "stated_abandonment": STATED_ABANDONMENT,
        "maxima": shares,
        "threshold": threshold(int(stated["max"])),
    }


def score(
    rules: Sequence[CompiledRule],
    name: str,
    variant: str,
    seeds: Sequence[int],
    share: float = 0.0,
) -> dict[str, Any]:
    """Alerts of the rule on one scenario and variant: true and false, and attacks caught."""
    scores: dict[str, RuleScore] = {r.id: RuleScore() for r in rules}
    scenario = ScenarioScore()
    caught: list[int] = []
    for seed in seeds:
        simulation = abandon(simulate(name, seed=seed, variant=variant), share)
        before = scores[RULE_ID].detected if RULE_ID in scores else 0
        score_run(simulation, detect(simulation, rules), scores, scenario)
        if RULE_ID in scores and scores[RULE_ID].detected > before:
            caught.append(seed)
    rule = scores.get(RULE_ID, RuleScore())
    return {
        "runs": len(seeds),
        "alerts": rule.tp + rule.fp,
        "true_positives": rule.tp,
        "false_positives": rule.fp,
        "attacks_expected": rule.expected,
        "attacks_detected": rule.detected,
        "caught_in_seeds": caught,
    }


def false_alerts(
    rules: Sequence[CompiledRule], seeds: Sequence[int], share: float
) -> dict[str, int]:
    """False alerts of the rule per scenario on the default variants at ``share`` abandonment."""
    return {
        name: score(rules, name, "default", seeds, share)["false_positives"]
        for name in sorted(SCENARIOS)
    }
