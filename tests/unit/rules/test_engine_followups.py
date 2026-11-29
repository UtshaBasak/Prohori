# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Aggregates with ``unless_followed`` (1.3): counting only events no follow-up event answers."""

from typing import Any

import pytest

from prohori.rules import compile_rule
from prohori.rules import engine as engine_module
from prohori.rules.engine import RuleEngine
from tests.unit.rules.test_engine import FAILURE, SUCCESS, ev, rule, run


def followup_rule(gte: int = 3, within: str = "10m", window: str = "1h") -> Any:
    return rule(
        {
            "failure": FAILURE,
            "success": SUCCESS,
            "aggregate": {
                "group_by": ["log_source"],
                "window": window,
                "distinct": {"field": "user.name", "gte": gte},
                "unless_followed": {
                    "selection": "success",
                    "by": ["user.name", "source.ip"],
                    "within": within,
                },
            },
            "condition": "failure and aggregate",
        }
    )


def fail(seconds: float, name: str, ip: str = "203.0.113.7") -> Any:
    return ev(seconds, ip=ip, user__name=name)


def ok(seconds: float, name: str, ip: str = "203.0.113.7") -> Any:
    return ev(seconds, "auth.signin.success", ip=ip, user__name=name)


def test_unanswered_failures_alert_when_their_time_is_over() -> None:
    events = [fail(0, "a"), fail(10, "b"), fail(20, "c"), ok(2000, "z", ip="192.0.2.1")]
    engine = RuleEngine([followup_rule()])
    alerts = [a for e in events[:3] for a in engine.process(e)]
    assert alerts == []  # still waiting: a success may come
    state = engine.state_size()
    assert (state["waiting_events"], state["buffered_events"]) == (2, 1)
    alerts = engine.process(events[3]) + engine.flush()
    assert len(alerts) == 1
    assert alerts[0].first_seen == events[0].timestamp
    assert "3 distinct user.name values" in alerts[0].explanation


def test_a_success_from_the_same_address_answers_the_failure() -> None:
    alerts, _ = run([followup_rule()], [fail(0, "a"), ok(30, "a"), fail(40, "b"), fail(50, "c")])
    assert alerts == []


def test_a_success_from_another_address_does_not() -> None:
    events = [fail(0, "a"), ok(30, "a", ip="192.0.2.1"), fail(40, "b"), fail(50, "c")]
    alerts, _ = run([followup_rule()], events)
    assert len(alerts) == 1


def test_a_success_at_exactly_the_time_still_answers_and_a_later_one_does_not() -> None:
    on_time = [fail(0, "a"), ok(600, "a"), fail(1, "b"), fail(2, "c")]
    assert run([followup_rule()], on_time)[0] == []
    late = [fail(0, "a"), ok(601, "a"), fail(1, "b"), fail(2, "c")]
    assert len(run([followup_rule()], late)[0]) == 1


def test_flush_keeps_waiting_and_finish_decides() -> None:
    engine = RuleEngine([followup_rule()])
    for event in (fail(0, "a"), fail(1, "b"), fail(2, "c")):
        engine.process(event)
    assert engine.flush() == []
    assert engine.state_size()["waiting_events"] == 3
    assert len(engine.finish()) == 1
    assert engine.finish() == []  # safe twice
    assert engine.stats.alerts == 1


def test_waiting_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine_module, "MAX_WAITING_EVENTS", 2)
    engine = RuleEngine([followup_rule(gte=2)])
    alerts = [a for e in (fail(0, "a"), fail(1, "b"), fail(2, "c")) for a in engine.process(e)]
    alerts += engine.flush()
    assert engine.stats.waiting_decided_early == 1
    assert engine.state_size()["waiting_events"] <= 2
    assert len(alerts + engine.finish()) == 1


def test_events_without_the_follow_up_fields_still_count() -> None:
    events = [ev(0, ip=None, user__name="a"), fail(1, "b"), fail(2, "c")]
    alerts, _ = run([followup_rule()], events)
    assert len(alerts) == 1


def test_a_success_answers_every_waiting_failure_of_the_key() -> None:
    events = [fail(0, "a"), fail(5, "a"), ok(10, "a"), fail(20, "b"), fail(30, "c")]
    assert run([followup_rule()], events)[0] == []


def test_validation() -> None:
    document = {
        "id": "TST-E-002",
        "title": "t",
        "status": "test",
        "severity": "low",
        "detection": {
            "failure": FAILURE,
            "aggregate": {
                "group_by": ["log_source"],
                "window": "1h",
                "count_gte": 2,
                "unless_followed": {"selection": "success", "by": ["user.name"], "within": "2d"},
            },
            "condition": "failure and aggregate",
        },
    }
    errors = [str(e) for e in compile_rule(document).errors]
    assert any("at most 1d" in e for e in errors)
    document["detection"]["aggregate"]["unless_followed"]["within"] = "5m"  # type: ignore[index]
    errors = [str(e) for e in compile_rule(document).errors]
    assert any("unknown selection 'success'" in e for e in errors)
