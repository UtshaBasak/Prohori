# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The ready-made policies (step 81a): valid, honest about what they do, and enough for what the
threat table of docs/ENDPOINT.md calls contained."""

import re
from functools import cache
from pathlib import Path

import pytest
import yaml

from prohori.endpoint.policy import Action, Mode, Outcome, Policy, decide, load_policy, parse_policy
from prohori.endpoint.policy.loader import policy_warnings
from prohori.endpoint.policy.templates import (
    ACTION_WORDS,
    BOOKS,
    Level,
    describe,
    document,
    honest_too,
    level_of,
)
from prohori.rules import CompiledRule, builtin_rules_dir, load_rules
from prohori.rules.engine import RuleEngine
from prohori.rules.testing import _load_spec, _log_events, build_events, fixture_file_for
from prohori.schema import Alert, Severity

ENDPOINT = Path(__file__).parents[3] / "docs" / "ENDPOINT.md"


@cache
def _rules() -> dict[str, tuple[CompiledRule, Path]]:
    return {
        r.rule.id: (r.rule, r.file) for r in load_rules([builtin_rules_dir()]) if r.rule is not None
    }


def _policy(level: Level) -> Policy:
    policy, errors = parse_policy(yaml.safe_load(document(level)))
    assert policy is not None, errors
    return policy


@cache
def _alerts(rule: str) -> tuple[Alert, ...]:
    """The alerts the rule raises in its own examples."""
    compiled, file = _rules()[rule]
    fixture = fixture_file_for(file)
    assert fixture is not None
    spec, problems = _load_spec(fixture)
    assert spec is not None, problems
    found: list[Alert] = []
    for index, case in enumerate(spec.cases):
        logged = case.log is not None
        events = _log_events(case, index, spec.start) if logged else build_events(spec, case, index)
        found += RuleEngine([compiled]).run(list(events))
    return tuple(found)


@pytest.mark.parametrize("level", list(Level))
def test_each_level_is_valid_and_known_again(level: Level, tmp_path: Path) -> None:
    file = tmp_path / "policy.yml"
    file.write_text(document(level), encoding="utf-8")
    policy = load_policy(file)
    assert level_of(policy) is level
    allowed = {"mode"} | ({b.id for b in BOOKS} if level is not Level.PROTECT else set())
    assert {w.item for w in policy_warnings(policy, _rules())} <= allowed
    assert max(map(len, document(level).splitlines())) < 200


def test_the_levels_differ_in_their_mode_only() -> None:
    texts = [document(level).splitlines() for level in Level]
    for lines in zip(*texts, strict=True):
        if len(set(lines)) > 1:
            assert all(line.startswith(("# ", "mode:")) for line in lines)


def test_folders_and_exceptions_keep_the_level_and_playbooks_do_not() -> None:
    data = yaml.safe_load(document(Level.ASK))
    data["vault"] = {"folders": ["C:\\Users\\me\\Documents"]}
    policy, _ = parse_policy(data)
    assert policy is not None
    assert level_of(policy) is Level.ASK
    data["playbooks"][0]["mode"] = "observe"
    policy, _ = parse_policy(data)
    assert policy is not None
    assert level_of(policy) is None


def _acting() -> list[str]:
    """Every rule a playbook of the templates acts on by itself."""
    policy = _policy(Level.PROTECT)
    found = []
    for rule_id, (rule, _file) in _rules().items():
        book = next((b for b in policy.playbooks if b.matches(rule_id, rule.meta.severity)), None)
        if book is not None and book.mode is Mode.ENFORCE:
            found.append(rule_id)
    return sorted(found)


@pytest.mark.parametrize("rule", _acting())
def test_what_is_promised_can_be_done(rule: str) -> None:
    """The alerts of the rule's own examples name what every action needs."""
    alerts = _alerts(rule)
    assert alerts
    policy = _policy(Level.PROTECT)
    # Some examples come from logs that name less than the live sensors do.
    whole = [a for a in alerts if not (d := decide(a, policy)).dropped and d.actions]
    assert whole, [decide(a, policy).dropped for a in alerts]
    for alert in whole:
        assert decide(alert, policy).outcome is Outcome.ENFORCE
        assert decide(alert, _policy(Level.WATCH)).outcome is Outcome.OBSERVE
        assert decide(alert, _policy(Level.ASK)).outcome is Outcome.ASK


#: Which rules stand behind a row of the threat table that says "N": at least one of them must be
#: acted on under ``protect``. A text says why no rule is needed.
CONTAINED: dict[str, tuple[str, ...] | str] = {
    "S1.1": ("PRH-SPREAD-001", "PRH-SPREAD-002"),
    "S1.2": ("PRH-WIN-018", "PRH-WIN-020"),
    "S1.3": ("PRH-RANSOM-001", "PRH-RANSOM-002", "PRH-RANSOM-005"),
    "S1.5": ("PRH-SPY-001",),
    "S1.8": ("PRH-C2-002",),
    "S1.9": ("PRH-C2-003",),
    "S1.10": ("PRH-EXEC-006", "PRH-EXEC-008", "PRH-EXEC-010", "PRH-INJ-001"),
    "S1.12": ("PRH-WIN-018", "PRH-EXEC-001"),
    "S2.1": ("PRH-STORY-001", "PRH-WIN-018"),
    "S2.2": ("PRH-SPREAD-002",),
    "S2.3": ("PRH-EXEC-003", "PRH-EXEC-004", "PRH-EXEC-009"),
    "S2.5": ("PRH-C2-002",),
    "S2.7": "Prohori's log is signed; a change is told, and nothing has to be stopped",
    "S3.1": ("PRH-WIN-013",),
    "S3.2": "the agent guard refuses it before it happens",
    "S3.3": "the agent guard refuses it before it happens",
    "S3.4": "the agent guard refuses it before it happens",
    "S3.6": "the agent guard asks before it happens",
    "S3.7": "the agent guard pauses the session",
    "S3.8": "the agent guard restores the approved copy",
    "S4.1": "the agent guard asks before the install",
    "S4.4": "an extension is blocked through `prohori extensions block`",
    "S5.1": ("PRH-SPY-001",),
    "S5.3": ("PRH-SPREAD-004", "PRH-WIN-001"),
    "S6.1": ("PRH-DEV-001",),
}


def _rows() -> dict[str, str]:
    text = ENDPOINT.read_text(encoding="utf-8")
    return dict(re.findall(r"^\| (S\d\.\d+) \|[^|]*\|[^|]*\| ([^|]*) \|$", text, re.MULTILINE))


def test_every_contained_threat_of_the_table_is_answered_by_the_template() -> None:
    contained = {code for code, how in _rows().items() if re.match(r"(D, )?N\b", how)}
    assert contained == set(CONTAINED)
    acting = set(_acting())
    for code, rules in CONTAINED.items():
        if isinstance(rules, tuple):
            assert set(rules) & acting, code


def test_a_policy_in_plain_words() -> None:
    known = {id_: (rule.meta.title, rule.meta.severity) for id_, (rule, _f) in _rules().items()}
    lines = describe(_policy(Level.PROTECT), known)
    text = "\n".join(lines)
    assert lines[0].startswith("Level protect.")
    assert "Prohori will freeze the program and cut the program off the network" in text
    assert "Prohori asks whether to cut this PC off the network, for 15m." in text
    # A rule is named once, under the playbook that answers it.
    assert text.count("A program that mines cryptocurrency") <= 1
    assert "Prohori would" in "\n".join(describe(_policy(Level.WATCH), known))
    assert set(ACTION_WORDS) == set(Action)


def test_a_policy_of_ones_own_in_plain_words() -> None:
    policy, errors = parse_policy(
        {
            "version": 1,
            "mode": "ask",
            "playbooks": [
                {"id": "x", "when": {"rule": "PRH-NONE-*"}, "do": ["alert"], "mode": "enforce"}
            ],
            "quotas": [
                {"id": "q", "process": "a.exe", "memory_mb": 9, "for": "1m", "do": ["alert"]}
            ],
            "messages": {"screen": False},
        }
    )
    assert policy is not None, errors
    text = "\n".join(describe(policy, {"PRH-A-001": ("A", Severity.LOW)}))
    assert "A policy of your own. Prohori asks before it does anything." in text
    assert "nothing: no other rule matches PRH-NONE-*" in text
    assert "a.exe takes 9 MB of memory for 1m" in text
    assert "Messages on the screen: off" in text
    empty, _ = parse_policy({"version": 1})
    assert empty is not None
    assert "No alert is answered with an action." in describe(empty, {})


def test_many_deleted_documents_are_asked_about() -> None:
    """An hour of ordinary work froze a clean-up for it (step 96): every build does the same."""
    book = next(b for b in BOOKS if "PRH-RANSOM-003" in b.rules)
    assert (book.do, book.mode) == ((Action.SUSPEND_PROCESS,), Mode.ASK)
    assert [b.id for b in BOOKS if "PRH-RANSOM-003" in b.rules] == ["many-deleted"]


def test_regular_reports_are_asked_about() -> None:
    """Backups, chat and monitoring report at regular times as well, and not all are signed."""
    book = next(b for b in BOOKS if "PRH-C2-001" in b.rules)
    assert book.mode is Mode.ASK
    assert [
        honest_too(r) for r in ("PRH-C2-001", "PRH-C2-003", "PRH-SPY-006", "PRH-RANSOM-001")
    ] == [
        True,
        False,
        True,
        False,
    ]
