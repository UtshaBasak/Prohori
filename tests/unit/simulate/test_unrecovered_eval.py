# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The unrecovered-failure evaluation (ADR-0055) and its committed results."""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from prohori.rules import builtin_rules_dir, load_rules
from prohori.simulate import simulate
from prohori.simulate import unrecovered_eval as ue
from scripts import evaluate_unrecovered


def builtin_rule() -> object:
    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    return next(r for r in rules if r.id == ue.RULE_ID)


def test_rule_matches_the_evaluation() -> None:
    rule = builtin_rule()
    spec = rule.aggregate  # type: ignore[attr-defined]
    assert spec.window == ue.WINDOW
    assert spec.unless_followed.within == ue.FOLLOW_UP
    results = json.loads(evaluate_unrecovered.RESULTS.read_text(encoding="utf-8"))
    assert results["format"] == ue.RESULTS_FORMAT
    derivation = results["derivation"]
    assert derivation["stated_abandonment"] == ue.STATED_ABANDONMENT
    stated = derivation["maxima"][f"{ue.STATED_ABANDONMENT:g}"]["max"]
    assert derivation["threshold"] == ue.threshold(stated) == spec.distincts[0].gte


def test_abandon_drops_only_benign_retries() -> None:
    run = simulate("password-spraying", seed=1, variant="default")
    assert ue.abandon(run, 0.0) is run
    every = ue.abandon(run, 1.0)
    dropped = [line for line in run.lines if line not in every.lines]
    assert dropped
    assert all(attack is None and "auth.signin.success" in text for text, attack in dropped)
    assert ue.abandon(run, 1.0).lines == every.lines  # repeatable
    events, line_of = ue._parsed(every)
    labels = [attack for _, attack in every.lines]
    benign_failures = [
        e for e in events if labels[line_of[e.id] - 1] is None and ue.existing_failure(e)
    ]
    assert len(ue.unrecovered(events)) >= len(benign_failures)


def test_benign_maximum_and_threshold() -> None:
    run = simulate("password-spraying", seed=1, variant="default")
    assert ue.benign_maximum(run) == 0  # every simulated user recovers
    assert ue.benign_maximum(ue.abandon(run, 1.0)) > 0
    assert ue.threshold(0) == 2
    assert ue.threshold(6) == 12


def test_largest_hour_uses_the_engine_window() -> None:
    from datetime import UTC, datetime

    t0 = datetime(2026, 10, 24, tzinfo=UTC)
    points = [
        (t0, "log", "a"),
        (t0 + timedelta(minutes=59), "log", "b"),
        (t0 + ue.WINDOW, "log", "c"),
    ]
    assert ue.largest_hour(points) == 2


def test_script_refuses_a_second_score(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    out.write_text(json.dumps({"fresh": {}}), encoding="utf-8")
    assert evaluate_unrecovered.main(["score", "--out", str(out)]) == 1
    assert evaluate_unrecovered.main(["derive", "--out", str(out)]) == 1


def test_script_refuses_another_threshold(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    out.write_text(json.dumps({"derivation": {"threshold": 99}}), encoding="utf-8")
    assert evaluate_unrecovered.main(["score", "--out", str(out)]) == 1


@pytest.mark.parametrize("share", [0.0, 0.5])
def test_score_counts_false_alerts(share: float) -> None:
    found = ue.score([builtin_rule()], "token-reuse", "default", [1], share)  # type: ignore[list-item]
    assert found["runs"] == 1
    assert found["false_positives"] == 0
