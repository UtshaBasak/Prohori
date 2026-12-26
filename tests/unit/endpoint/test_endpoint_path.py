# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The low-latency endpoint path, the scenario harness and the latency benchmark."""

import json
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from prohori.endpoint.os import FakeOS, OSActionError
from prohori.endpoint.pipeline import EndpointPath
from prohori.endpoint.policy import Action, Outcome, parse_policy
from prohori.endpoint.scenario import (
    ScenarioError,
    builtin,
    load_scenario,
    parse_scenario,
    run_scenario,
)
from prohori.rules import CompiledRule
from prohori.schema import Event
from scripts import endpoint_latency, generate_results_table

ROOT = Path(__file__).resolve().parents[3]
SAMPLE = ROOT / "samples" / "endpoint" / "office-macro.yml"
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
SHELL = "C:\\Windows\\System32\\cmd.exe"


POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
#: Harmless: the encoded text is Write-Output.
HIDDEN = "powershell.exe -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA"


@pytest.fixture(scope="module")
def rules() -> list[CompiledRule]:
    return builtin()


def test_a_single_event_rule_alerts_on_the_event_itself(rules: list[CompiledRule]) -> None:
    machine = FakeOS()
    path = EndpointPath(machine, rules)
    word = machine.start_process(WORD)
    assert path.feed(machine.take_events()) == []
    machine.start_process(SHELL, parent=word.pid)
    responses = path.feed(machine.take_events())  # no later event needed to release it
    assert [r.alert.detector_id for r in responses] == ["PRH-PROC-002"]
    assert responses[0].decision.outcome is Outcome.NOTHING  # the default policy only observes
    assert path.counts.lost == 0
    assert machine.actions() == []


def test_decisions_use_the_policy(rules: list[CompiledRule]) -> None:
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": "enforce",
            "playbooks": [
                {
                    "id": "p",
                    "when": {"rule": "PRH-PROC-*"},
                    "do": ["isolate_host"],
                    "mode": "enforce",
                }
            ],
        }
    )
    assert policy is not None, errors
    machine = FakeOS()
    path = EndpointPath(machine, rules, policy)
    word = machine.start_process(WORD)
    machine.start_process(SHELL, parent=word.pid)
    (response,) = path.feed(machine.take_events())
    assert response.decision.outcome is Outcome.ENFORCE
    assert response.decision.actions == (Action.ISOLATE_HOST,)


def test_late_and_duplicate_events_are_counted(rules: list[CompiledRule]) -> None:
    machine = FakeOS()
    path = EndpointPath(machine, rules)
    word = machine.start_process(WORD)
    machine.advance(10)
    machine.start_process(SHELL, parent=word.pid)
    first, second = machine.take_events()
    path.feed([second])
    path.feed([first, second])  # first is 10 s older than what was evaluated; second is repeated
    counts = path.counts
    assert counts.late_events == 1
    assert counts.duplicates == 1
    assert counts.lost == 1


def test_future_events_are_counted(rules: list[CompiledRule]) -> None:
    machine = FakeOS()
    path = EndpointPath(machine, rules)
    ahead = FakeOS(start=machine.now() + timedelta(days=3))
    ahead.start_process(SHELL)
    path.feed(ahead.take_events())
    assert path.counts.future_events == 1


def test_sample_scenario_passes_and_replays_identically() -> None:
    scenario = load_scenario(SAMPLE)
    first = run_scenario(scenario)
    assert first.problems() == []
    again = run_scenario(load_scenario(SAMPLE))
    assert [r.alert for r in again.responses] == [r.alert for r in first.responses]
    assert [r.decision for r in again.responses] == [r.decision for r in first.responses]
    assert first.counts.events == 5


def test_the_suspend_and_ask_scenario_passes() -> None:
    result = run_scenario(load_scenario(SAMPLE.with_name("suspend-and-ask.yml")))
    assert result.problems() == []


def _document(**changes: object) -> dict[str, object]:
    document: dict[str, object] = yaml.safe_load(SAMPLE.read_text(encoding="utf-8"))
    document.update(changes)
    return document


def test_scenario_reports_every_difference() -> None:
    expect = {
        "alerts": ["PRH-PROC-001"],
        "decisions": [
            {"rule": "PRH-PROC-002", "outcome": "enforce", "actions": ["suspend_process"]}
        ],
    }
    scenario, errors = parse_scenario(_document(expect=expect))
    assert scenario is not None, errors
    problems = run_scenario(scenario).problems()
    assert problems[0] == "alerts: expected ['PRH-PROC-001'], got ['PRH-PROC-002']"
    assert any(p.startswith("decision 1: outcome: expected") for p in problems)
    assert any(p.startswith("decision 1: actions: expected") for p in problems)
    assert any(p.startswith("decision 1: dropped: expected") for p in problems)


@pytest.mark.parametrize(
    ("changes", "path", "words"),
    [
        (
            {
                "steps": [
                    {"at": 1, "do": "power", "state": "wake"},
                    {"at": 0, "do": "power", "state": "sleep"},
                ]
            },
            ("steps", 1, "at"),
            "back in time",
        ),
        ({"steps": [{"do": "format_disk"}]}, ("steps", 0), "does not match"),
        ({"steps": []}, ("steps",), "at least 1"),
        ({"policy": {"version": 9}}, ("policy", "version"), "not supported"),
        ({"name": "Bad Name"}, ("name",), "pattern"),
    ],
)
def test_invalid_scenarios_name_the_field(
    changes: dict[str, object], path: tuple[object, ...], words: str
) -> None:
    scenario, errors = parse_scenario(_document(**changes))
    assert scenario is None
    assert any(e.path[: len(path)] == path and words in e.message for e in errors), errors


def _held(actions: object, *, extra: str = "enforce") -> dict[str, object]:
    return {
        "name": "held",
        "description": "A hidden script is frozen.",
        "policy": {
            "version": 1,
            "mode": extra,
            "playbooks": [
                {"id": "b", "when": {"rule": "PRH-EXEC-006"}, "do": ["suspend_process"],
                 "mode": extra},
            ],
        },
        "steps": [
            {"at": 0, "do": "start_process", "name": "hidden", "executable": POWERSHELL,
             "command_line": HIDDEN},
        ],
        "expect": {"alerts": ["PRH-PROC-001", "PRH-EXEC-006"], "actions": actions},
    }  # fmt: skip


@pytest.mark.parametrize(
    ("actions", "wrong"),
    [
        ([{"action": "suspend_process", "target": "powershell.exe"}], None),
        ([], "actions: expected"),
        ([{"action": "kill_process"}], "actions: expected"),
        ([{"action": "suspend_process", "status": "proposed"}], "actions: expected"),
        ([{"action": "suspend_process", "target": "notepad"}], "action 1: target"),
    ],
)
def test_a_scenario_checks_what_was_done(actions: object, wrong: str | None) -> None:
    scenario, errors = parse_scenario(_held(actions))
    assert scenario is not None, errors
    result = run_scenario(scenario)
    problems = result.problems()
    assert (len(problems) == 1 and wrong in problems[0]) if wrong else problems == [], problems
    # Everything was taken back.
    assert not any(p.suspended for p in result.machine.processes())


def test_what_cannot_be_taken_back_is_a_problem(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_self: FakeOS, _ref: object) -> None:
        msg = "it does not wake up"
        raise OSActionError(msg)

    monkeypatch.setattr(FakeOS, "resume_process", refuse)
    scenario, _ = parse_scenario(_held([{"action": "suspend_process"}]))
    assert scenario is not None
    (problem,) = run_scenario(scenario).problems()
    assert "not taken back: suspend_process" in problem


def test_unknown_process_name_is_an_error() -> None:
    steps = [{"do": "write_file", "path": "C:\\a.txt", "by": "ghost"}]
    scenario, _ = parse_scenario(_document(steps=steps, expect={"alerts": []}))
    assert scenario is not None
    with pytest.raises(ValueError, match="no process named 'ghost'"):
        run_scenario(scenario)


def test_load_scenario_gives_lines(tmp_path: Path) -> None:
    file = tmp_path / "s.yml"
    file.write_text(
        "name: x\ndescription: d\nsteps:\n  - {at: 0, do: power, state: nap}\n"
        "expect: {alerts: []}\n",
        encoding="utf-8",
    )
    with pytest.raises(ScenarioError) as caught:
        load_scenario(file)
    assert caught.value.errors[0].line == 4


def test_every_activity_runs_through_the_path() -> None:
    steps = [
        {"at": 0, "do": "start_process", "name": "tool", "executable": "C:\\Users\\me\\tool.exe"},
        {
            "at": 0.1,
            "do": "write_file",
            "path": "C:\\Users\\me\\a.txt",
            "by": "tool",
            "entropy": 7.9,
        },
        {"at": 0.2, "do": "delete_file", "path": "C:\\Users\\me\\a.txt", "by": "tool"},
        {"at": 0.3, "do": "set_registry", "path": "HKCU\\Run\\x", "data": "y", "by": "tool"},
        {"at": 0.4, "do": "connect", "ip": "198.51.100.7", "port": 443, "by": "tool"},
        {"at": 0.5, "do": "resolve", "question": "a.example", "by": "tool"},
        {"at": 0.6, "do": "plug_device", "id": "USB\\1", "type": "storage", "vendor_id": "ABCD"},
        {"at": 0.7, "do": "unplug_device", "id": "USB\\1"},
        {"at": 0.8, "do": "power", "state": "lock"},
        {"at": 0.9, "do": "end_process", "process": "tool"},
    ]
    scenario, errors = parse_scenario(
        {"name": "all", "description": "d", "steps": steps, "expect": {"alerts": []}}
    )
    assert scenario is not None, errors
    result = run_scenario(scenario)
    assert result.counts.events == 10
    assert result.problems() == []


def test_latency_benchmark(tmp_path: Path) -> None:
    out = tmp_path / "latency.json"
    code = endpoint_latency.main(["--events", "50", "--warmup", "5", "--out", str(out)])
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["events"] == 50
    assert result["rules"] >= 50
    assert result["p50_ms"] <= result["p95_ms"] <= result["p99_ms"] <= result["max_ms"]
    # Generous bound: shared CI machines are noisy; the measured value is in the results file.
    assert result["p95_ms"] < 500
    assert code in (0, 1)
    table = generate_results_table.render_latency(result)
    assert "| p50 | p95 |" in table
    assert generate_results_table.render_latency(None) == "No latency results yet."


def test_percentile_nearest_rank() -> None:
    values = [float(v) for v in range(1, 101)]
    assert endpoint_latency.percentile(values, 0.95) == 95.0
    assert endpoint_latency.percentile(values, 0.5) == 50.0
    assert endpoint_latency.percentile([3.0], 0.99) == 3.0


def test_docs_are_current() -> None:
    assert generate_results_table.main(["--check"]) == 0


def test_feed_accepts_events_from_elsewhere(rules: list[CompiledRule]) -> None:
    """Any Event works, not only FakeOS ones."""
    machine = FakeOS()
    path = EndpointPath(machine, rules)
    event = Event.model_validate(
        {
            "timestamp": machine.now(),
            "log_source": "sysmon",
            "event": {"action": "process.created", "category": "process"},
            "process": {"name": "cmd.exe", "parent": {"name": "EXCEL.EXE"}},
            "raw": "x",
        }
    )
    assert [r.alert.detector_id for r in path.feed([event])] == ["PRH-PROC-002"]
