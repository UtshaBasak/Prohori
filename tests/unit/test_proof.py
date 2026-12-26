# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Every rule and every threat has a proof or a stated reason (step 94, ``scripts/proof.py``)."""

import re

import pytest

from scripts import live_drills, proof

PROOFS = {p.rule: p for p in proof.rule_proofs()}


def test_no_rule_is_without_a_number_or_a_reason() -> None:
    assert [p.rule for p in PROOFS.values() if not p.words] == []


def test_no_reason_stands_where_there_is_a_proof() -> None:
    assert {r for r in proof.REASONS if PROOFS[r].kind != "examples"} == set()
    assert set(proof.REASONS) | set(proof.LIVE) <= set(PROOFS)
    assert not set(proof.REASONS) & set(proof.LIVE)


def test_every_live_drill_says_which_rule_it_waits_for() -> None:
    assert set(proof.DRILL_RULES) == set(live_drills.DRILLS)
    assert {r for rules in proof.DRILL_RULES.values() for r in rules} <= set(PROOFS)


@pytest.mark.parametrize(("rule", "file"), sorted(proof.LIVE.items()))
def test_the_live_test_is_there(rule: str, file: str) -> None:
    (path,) = (proof.ROOT / "tests_live").rglob(file)
    text = path.read_text(encoding="utf-8")
    if rule in proof.PC_DRILLS:
        assert '"drill", "pc"' in text
        assert "3 of 3 were alerted in time" in text
    else:
        assert re.search(rf'"{rule}"', text), "the test does not look for this rule"


def test_every_threat_of_the_table_has_a_row() -> None:
    assert set(proof.threat_rows()) == set(proof.THREATS)
    for code in proof.THREATS:
        assert proof.threat_proof(code), code


def test_names_keep_their_capitals() -> None:
    assert proof._small("Program that waits") == "program that waits"
    assert proof._small("PowerShell script") == "PowerShell script"
    assert proof._small("AI agent's program") == "AI agent's program"
