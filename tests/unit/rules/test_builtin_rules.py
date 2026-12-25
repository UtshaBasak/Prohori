# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Checks every built-in rule ships complete: fixtures, a runbook and verified ATT&CK tags."""

import re
from pathlib import Path

import pytest
import yaml

from prohori.rules import builtin_rules_dir, builtin_runbook_path, load_rules
from prohori.rules.attack import TACTICS, TECHNIQUES, is_verified
from prohori.rules.loader import RuleReport, discover
from prohori.rules.testing import fixture_file_for, run_rule_tests

RUNBOOK_HEADINGS = [
    "## What it means",
    "## Triage",
    "## Recommended actions",
    "## False positives",
    "## ATT&CK",
]

EXPECTED_IDS = {
    "PRH-AUTH-001",
    "PRH-AUTH-002",
    "PRH-AUTH-003",
    "PRH-AUTH-004",
    "PRH-SESS-001",
    "PRH-ACCT-001",
    "PRH-AUTHZ-001",
    "PRH-ABUSE-001",
    "PRH-ADMIN-001",
    "PRH-WEB-001",
    "PRH-WEB-002",
    "PRH-WEB-003",
    "PRH-WEB-004",
    "PRH-SSH-001",
    "PRH-IDS-001",
    "PRH-IDS-002",
    "PRH-IDS-003",
    "PRH-NET-001",
    "PRH-NET-002",
    "PRH-NET-003",
}

#: Rules that pass another detector's alerts through. Their technique depends on the signature
#: that matched, so they carry no ATT&CK tags rather than an invented one (ADR-0044).
PASSTHROUGH_IDS = {"PRH-IDS-001", "PRH-IDS-002", "PRH-IDS-003"}
#: Rules on events the Prohori service makes itself (the daily checkup, the audit log's own
#: check) or tags (PRH-WIN-013 to PRH-WIN-016: events of an agent's process tree): no
#: log line through a parser can trigger them, so their fixtures give the events (ADR-0074).
GENERATED_IDS = {
    "PRH-WIN-008",
    "PRH-WIN-009",
    "PRH-WIN-010",
    "PRH-WIN-011",
    "PRH-WIN-012",
    "PRH-WIN-013",
    "PRH-WIN-014",
    "PRH-WIN-015",
    "PRH-WIN-016",
    "PRH-WIN-017",
    "PRH-WIN-018",
    "PRH-WIN-019",
    "PRH-WIN-020",
    "PRH-WIN-021",
    "PRH-WIN-022",
    "PRH-WIN-023",
    "PRH-WIN-025",
    "PRH-WIN-027",
    "PRH-WIN-028",
    "PRH-MAC-001",
    "PRH-LNX-010",
    "PRH-LNX-011",
    "PRH-RANSOM-004",
    "PRH-RANSOM-005",
    "PRH-RANSOM-006",
    "PRH-RANSOM-007",
    "PRH-SPREAD-006",
    "PRH-SPREAD-007",
    "PRH-SPREAD-004",
    "PRH-SPREAD-005",
    "PRH-C2-001",
    "PRH-LIMIT-001",
    "PRH-SPY-003",
    "PRH-SPY-004",
    "PRH-SPY-005",
    "PRH-SPY-006",
    "PRH-SPY-007",
    "PRH-C2-005",
    "PRH-C2-006",
    "PRH-C2-007",
    "PRH-NET-004",
    "PRH-LAN-004",
    "PRH-LAN-005",
    "PRH-SPREAD-008",
    "PRH-FILE-001",
    "PRH-INJ-002",
    "PRH-LAN-001",
    "PRH-LAN-002",
    "PRH-LAN-003",
    "PRH-BOOT-001",
    "PRH-BOOT-002",
    "PRH-BOOT-003",
    "PRH-BOOT-004",
    "PRH-DEV-001",
    "PRH-STORY-001",
    "PRH-SELF-002",
    "PRH-SELF-003",
    "PRH-SELF-004",
    "PRH-SELF-005",
    "PRH-DEV-002",
    "PRH-DEV-003",
    "PRH-DRV-002",
    "PRH-DRV-003",
    "PRH-DRV-004",
}

REPORTS = load_rules([builtin_rules_dir()])


def _id(report: RuleReport) -> str:
    return report.file.name


def test_expected_rules_are_shipped() -> None:
    assert {r.rule.meta.id for r in REPORTS if r.rule} >= EXPECTED_IDS


@pytest.mark.parametrize("report", REPORTS, ids=_id)
def test_rule_is_valid_and_stable(report: RuleReport) -> None:
    assert report.ok, report.errors
    assert report.rule is not None
    meta = report.rule.meta
    assert meta.id.startswith("PRH-")
    # New rules start as "test" ("experimental" when the simulator cannot measure their false
    # positives) until real logs have been run through them.
    assert meta.status in {"stable", "test", "experimental"}
    assert meta.description
    assert meta.falsepositives


@pytest.mark.parametrize("report", REPORTS, ids=_id)
def test_rule_has_fixtures(report: RuleReport) -> None:
    assert fixture_file_for(report.file) is not None


@pytest.mark.parametrize("report", REPORTS, ids=_id)
def test_rule_has_runbook_with_standard_sections(report: RuleReport) -> None:
    assert report.rule is not None
    meta = report.rule.meta
    assert meta.response is not None
    runbook = builtin_runbook_path(meta.response)
    assert runbook.is_file(), runbook
    text = runbook.read_text(encoding="utf-8")
    assert text.startswith("# ")
    assert meta.id in text.split("\n## ", 1)[0], "runbook header must name the rule"
    positions = [text.find(f"\n{heading}\n") for heading in RUNBOOK_HEADINGS]
    assert all(p >= 0 for p in positions), positions
    assert positions == sorted(positions), "sections must appear in the standard order"
    actions = text.split("\n## Recommended actions\n", 1)[1].split("\n## ", 1)[0]
    assert re.search(r"^- \S", actions, re.MULTILINE), "recommended actions must be a list"


@pytest.mark.parametrize("report", REPORTS, ids=_id)
def test_rule_attack_tags_are_verified_and_consistent(report: RuleReport) -> None:
    assert report.rule is not None
    tags = report.rule.meta.attack_tags
    if report.rule.meta.id in PASSTHROUGH_IDS:
        assert tags == ()
        return
    techniques = [t for t in tags if t in TECHNIQUES]
    tactics = [t for t in tags if t in TACTICS]
    assert techniques, "every built-in rule needs at least one technique id"
    assert tactics, "every built-in rule needs at least one tactic"
    assert all(is_verified(t) for t in tags), [t for t in tags if not is_verified(t)]
    covered = {tactic for t in techniques for tactic in TECHNIQUES[t].tactics}
    assert set(tactics) <= covered, "each tactic must belong to one of the rule's techniques"
    for technique in techniques:
        assert set(TECHNIQUES[technique].tactics) & set(tactics), technique


def test_all_builtin_fixtures_pass() -> None:
    reports = run_rule_tests([builtin_rules_dir()])
    assert len(reports) == len(REPORTS)
    assert all(r.passed for r in reports), [(r.rule_id, r.errors, r.cases) for r in reports]


def test_every_runbook_is_used() -> None:
    used = {Path(r.rule.meta.response).name for r in REPORTS if r.rule and r.rule.meta.response}
    shipped = {p.name for p in builtin_runbook_path("runbooks").glob("*.md")} - {"README.md"}
    assert shipped == used


def test_fixture_files_are_not_discovered_as_rules() -> None:
    assert all(not p.name.endswith(".tests.yml") for p in discover([builtin_rules_dir()]))


def test_verified_list_has_no_unused_techniques() -> None:
    used = {t for r in REPORTS if r.rule for t in r.rule.meta.attack_tags}
    assert set(TECHNIQUES) <= used


@pytest.mark.parametrize("report", REPORTS, ids=_id)
def test_fixture_runs_real_log_lines_through_a_parser(report: RuleReport) -> None:
    fixture = fixture_file_for(report.file)
    assert fixture is not None
    cases = yaml.safe_load(fixture.read_text(encoding="utf-8"))["cases"]
    if report.rule is not None and report.rule.meta.id in GENERATED_IDS:
        assert not any("log" in case for case in cases)
        return
    assert any("log" in case and case["expect"]["alerts"] > 0 for case in cases)


def test_alerts_made_in_code_have_ids_of_their_own() -> None:
    """The engine and the service raise alerts and records under ids that no rule may take."""
    from prohori.endpoint.response import BREAKER_RULE
    from prohori.endpoint.service.contain import USER_RULE

    assert not {BREAKER_RULE, USER_RULE} & {r.rule.id for r in REPORTS if r.rule is not None}
