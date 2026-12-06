# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``RuleEngine(ordered=True)``: each event evaluated on arrival, for live in-order sources."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.rules import CompiledRule, RuleEngine, builtin_rules_dir, compile_rule, load_rules
from prohori.schema import Event, read_jsonl
from prohori.simulate import SCENARIOS, simulate, write
from tests.unit.rules.test_engine import count_rule, ev

ROOT = Path(__file__).resolve().parents[3]
SAMPLES = sorted((ROOT / "samples" / "logs").iterdir())
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
WHEN = datetime(2026, 10, 24, 9, 0, tzinfo=UTC)


def _builtin() -> list[CompiledRule]:
    return [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]


def _events(path: Path, year: int = 2026) -> list[Event]:
    result = runner.invoke(app, ["parse", str(path), "-f", "json", "--year", str(year)])
    return list(read_jsonl(Event, result.stdout.splitlines()))


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> list[list[Event]]:
    """Every sample log and every simulator scenario, parsed."""
    logs = [(path, 2026) for path in SAMPLES]
    out = tmp_path_factory.mktemp("simulated")
    for name in SCENARIOS:
        simulation = simulate(name, seed=7)
        write(simulation, out / name)
        logs.append((out / name / simulation.scenario.filename, simulation.year))
    parsed = [_events(path, year) for path, year in logs]
    return [events for events in parsed if events]


def test_ordered_mode_gives_the_same_alerts_on_sorted_input(corpus: list[list[Event]]) -> None:
    """Input in (timestamp, id) order: ordered mode must decide exactly like the default."""
    rules = _builtin()
    total = 0
    for events in corpus:
        ordered_input = sorted(events, key=lambda e: (e.timestamp, e.id))
        default = [a.id for a in RuleEngine(rules).run(ordered_input)]
        engine = RuleEngine(rules, ordered=True)
        live = [a.id for e in ordered_input for a in engine.process(e)] + [
            a.id for a in engine.finish()
        ]
        assert sorted(live) == sorted(default)
        assert engine.stats.late_events == 0
        total += len(default)
    assert len(corpus) >= 25
    assert total > 100  # the comparison covers real alerts


def _rule() -> CompiledRule:
    compiled = compile_rule(
        {
            "id": "TST-ORD-001",
            "title": "Any shell",
            "status": "test",
            "severity": "medium",
            "detection": {
                "selection": {"event.action": "process.created"},
                "condition": "selection",
            },
        }
    ).rule
    assert compiled is not None
    return compiled


def _event(raw: str, at: datetime = WHEN) -> Event:
    return Event.model_validate(
        {
            "timestamp": at,
            "log_source": "endpoint",
            "event": {"action": "process.created", "category": "process"},
            "raw": raw,
        }
    )


def test_ordered_mode_alerts_on_the_first_event() -> None:
    assert len(RuleEngine([_rule()]).process(_event("a"))) == 0  # held for reordering
    assert len(RuleEngine([_rule()], ordered=True).process(_event("a"))) == 1


def test_ordered_mode_keeps_ties_in_arrival_order() -> None:
    first, second = sorted([_event("a"), _event("b")], key=lambda e: e.id, reverse=True)
    assert second.id < first.id  # the second sorts before the first by id
    engine = RuleEngine([_rule()], ordered=True)
    assert len(engine.process(first)) == 1
    assert len(engine.process(second)) == 1
    assert engine.stats.late_events == 0


def test_ordered_mode_counts_earlier_events_as_late_and_still_runs_single_event_rules() -> None:
    engine = RuleEngine([_rule()], ordered=True)
    engine.process(_event("a"))
    (alert,) = engine.process(_event("b", WHEN - timedelta(microseconds=1)))
    assert alert.first_seen == WHEN - timedelta(microseconds=1)
    assert engine.stats.late_events == 1
    assert engine.stats.late_evaluated == 1
    assert engine.stats.events_evaluated == 1  # fully evaluated: only the first
    assert engine.stats.alerts == 2


def test_late_events_skip_threshold_rules_in_ordered_mode() -> None:
    engine = RuleEngine([count_rule(threshold=2)], ordered=True)
    assert engine.process(ev(10)) == []
    assert engine.process(ev(5)) == []  # late: a threshold counts only in time order
    assert engine.stats.late_events == 1
    assert engine.stats.late_evaluated == 1
    assert len(engine.process(ev(11))) == 1  # the late one was not counted


def test_late_events_are_still_dropped_whole_without_ordered_mode() -> None:
    engine = RuleEngine([_rule()])
    engine.process(_event("a"))
    engine.flush()
    assert engine.process(_event("b", WHEN - timedelta(seconds=1))) == []
    assert engine.stats.late_events == 1
    assert engine.stats.late_evaluated == 0


def test_ordered_mode_still_drops_future_events() -> None:
    engine = RuleEngine([_rule()], ordered=True, reference_time=WHEN)
    assert engine.process(_event("a", WHEN + timedelta(days=2))) == []
    assert engine.stats.future_events == 1
