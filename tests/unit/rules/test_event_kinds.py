# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The engine asks only the rules an event of its kind can concern (step 79). The alerts must be
those of an engine that asks every rule about every event."""

import itertools
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.rules import engine as engine_module
from prohori.rules.compiler import compile_rule
from prohori.rules.engine import RuleEngine, _Evaluator
from prohori.rules.testing import RuleTestFile, build_events
from prohori.schema import Event, EventCategory

START = datetime(2026, 11, 1, 9, tzinfo=UTC)
RULES = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]


class AsksEverybody(RuleEngine):
    def _for(self, event: Event) -> tuple[_Evaluator, ...]:
        return tuple(self._evaluators)


def _alerts(engine: RuleEngine, events: Iterable[Event]) -> list[str]:
    return [a.model_dump_json() for a in engine.run(events)]


def _event(number: int, seconds: float, **values: object) -> Event:
    data = {
        "id": f"evt-{number}",
        "timestamp": START + timedelta(seconds=seconds),
        "log_source": "app",
        "event": {"action": "auth.login", "category": "authentication", "outcome": "failure"},
        "source": {"ip": "203.0.113.7"},
        "raw": f"line {number}",
        **values,
    }
    return Event.model_validate(data)


def _rule(detection: dict[str, object], **more: object) -> CompiledRule:
    result = compile_rule(
        {
            "id": "PRH-TEST-001",
            "title": "test",
            "description": "test",
            "severity": "low",
            "status": "experimental",
            "logsource": {},
            "detection": detection,
            **more,
        }
    )
    assert result.rule is not None, result.errors
    return result.rule


#: Conditions that say something about the kind of an event, and some that say nothing.
CONDITIONS: list[dict[str, object]] = [
    {"a": {"event.action": "auth.login"}, "condition": "a"},
    {"a": {"event.action": "auth.login"}, "condition": "not a"},
    {"a": {"event.action|startswith": "auth."}, "b": {"user.id": "u1"}, "condition": "a and b"},
    {"a": {"event.action": "web.request"}, "b": {"user.id": "u1"}, "condition": "a or b"},
    {"a": {"event.category": "web"}, "b": {"user.id": "u1"}, "condition": "not (a or b)"},
    {"a": {"event.action|contains|all": ["auth", "log"]}, "condition": "all of them"},
    {"a": [{"event.action": "x"}, {"user.id": "u1"}], "condition": "a"},
    {"a": {"event.action|fieldref": "user.id"}, "condition": "a"},
    {"a": {"event.action|re": "^web"}, "b": {"log_source": "app"}, "condition": "any of them"},
    {
        "a": {"event.action": "auth.login"},
        "aggregate": {"group_by": ["user.id"], "count_gte": 2, "window": "1m"},
        "condition": "a and aggregate",
    },
]


@pytest.mark.parametrize("detection", CONDITIONS, ids=lambda d: str(d["condition"]))
@pytest.mark.parametrize("action", ["auth.login", "web.request", "x", "u1"])
def test_no_rule_is_left_out_that_could_match(detection: dict[str, object], action: str) -> None:
    rule = _rule(detection)
    for category, user, source in itertools.product(["web", "authentication"], ["u1", None], "ab"):
        event = _event(
            1,
            0,
            event={"action": action, "category": category},
            user={"id": user},
            log_source={"a": "app", "b": "other"}[source],
        )
        assert rule.could_match(event) or not rule.matches_filter(event)


ACTIONS = ["auth.login", "web.request", "process.created", "registry.set", "nothing.known"]


@settings(max_examples=60, deadline=None)
@given(
    st.lists(
        st.tuples(
            st.sampled_from(ACTIONS),
            st.sampled_from(list(EventCategory)),
            st.sampled_from(["success", "failure", "unknown"]),
            st.sampled_from(["u1", "u2", None]),
            st.integers(0, 4000),
        ),
        max_size=60,
    )
)
def test_the_same_alerts_for_made_up_events(
    rows: list[tuple[str, EventCategory, str, str, int]],
) -> None:
    clock, events = 0, []
    for number, (action, category, outcome, user, wait) in enumerate(rows):
        clock += wait
        what = {"action": action, "category": category, "outcome": outcome}
        events.append(_event(number, clock, event=what, user={"id": user, "name": user}))
    assert _alerts(RuleEngine(RULES), events) == _alerts(AsksEverybody(RULES), events)


def _fixture_events() -> list[Event]:
    """The events of every rule's own examples, one example after the other."""
    found: list[Event] = []
    for path in sorted(builtin_rules_dir().glob("*.tests.yml")):
        spec = RuleTestFile.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
        for index, case in enumerate(spec.cases):
            if case.events:
                found += build_events(spec, case, index)
    return sorted(found, key=lambda e: (e.timestamp, e.id))


@pytest.mark.parametrize("ordered", [False, True])
def test_the_same_alerts_for_the_examples_of_all_rules(ordered: bool) -> None:
    events = _fixture_events()
    assert len(events) > 1000
    fast = RuleEngine(RULES, ordered=ordered)
    alerts = _alerts(fast, events)
    slow = AsksEverybody(RULES, ordered=ordered)
    assert alerts == _alerts(slow, events)
    assert len({a.split('"detector_id":"')[1].split('"')[0] for a in alerts}) > 100
    assert fast.stats.as_dict() == slow.stats.as_dict()
    assert fast.state_size() == slow.state_size()


def test_made_up_kinds_do_not_fill_the_memory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine_module, "MAX_KINDS", 10)
    engine = RuleEngine(RULES)
    for number in range(50):
        event = {"action": f"made.up{number}", "category": "web", "outcome": "success"}
        engine.process(_event(number, number, event=event))
    engine.finish()
    assert len(engine._concerned) <= 10


def test_a_rule_no_event_concerns_still_forgets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine_module, "IDLE_EVERY", 5)
    rule = _rule(CONDITIONS[-1])
    engine = RuleEngine([rule], ordered=True)
    engine.process(_event(0, 0, user={"id": "u1"}))
    assert engine._evaluators[0].state_size() > 0
    for number in range(1, 7):
        other = {"action": "web.request", "category": "web", "outcome": "success"}
        engine.process(_event(number, 600 + number, event=other))
    assert engine._evaluators[0].state_size() == 0
