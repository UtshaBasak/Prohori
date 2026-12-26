# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Every lab can be solved from its own data, and says what is true."""

import re

import pytest
from pydantic import ValidationError

from prohori.incidents.runbooks import load_guidance
from prohori.learn.evidence import builtin, gather
from prohori.learn.lesson import lesson
from prohori.learn.model import Lab, LabError, all_labs, find_lab, is_right, solution
from prohori.simulate import simulate

LABS = {lab.id: lab for lab in all_labs()}
#: The answers as they are today. One that changes was changed by a rule or the simulator: read the
#: lab again before changing it here.
ANSWERS = {
    "ssh-guessing": ["203.0.113.174", "high"],
    "one-password-many-people": ["203.0.113.211"],
    "rattling-the-doors": ["203.0.113.111", "medium"],
    "helper-goes-wrong": ["3", "4"],
    "parcel-message": ["secure-login.example"],
    "leaked-passwords": ["2", "critical"],
    "account-taken-over": ["u-1039", "203.0.113.95"],
    "two-places-at-once": ["u-1039", "PRH-ACCT-001"],
    "questions-to-the-database": ["203.0.113.139", "T1190"],
    "other-peoples-orders": ["u-1039"],
    "files-in-danger": ["PRH-RANSOM-001"],
    "poisoned-readme": ["5"],
    "admin-at-night": ["u-0002"],
    "windows-server-opened": ["203.0.113.176", "critical"],
    "the-invoice": ["WINWORD.EXE", "critical"],
    "keys-to-the-cloud": ["it-admin"],
}


def test_there_are_enough_labs_of_every_level() -> None:
    assert len(LABS) == len(all_labs()) >= 12
    assert {lab.level for lab in all_labs()} == {"easy", "middle", "hard"}
    assert all_labs()[0].level == "easy"


@pytest.mark.parametrize("lab_id", LABS)
def test_a_lab_can_be_solved(lab_id: str) -> None:
    lab = LABS[lab_id]
    evidence = gather(lab)
    assert set(lab.rules) <= evidence.rules  # what it teaches is really found
    assert [solution(q, evidence.facts) for q in lab.questions if q.fact] == ANSWERS[lab_id]
    for question in lab.questions:
        answer = solution(question, evidence.facts)
        assert is_right(question, evidence.facts, f" {answer.upper()}. ")
        assert not is_right(question, evidence.facts, "")
        assert not is_right(question, evidence.facts, "something else")
        if question.options:
            assert answer in question.options
            assert len(set(question.options)) == len(question.options)
            assert is_right(question, evidence.facts, str(question.options.index(answer) + 1))
            assert not is_right(question, evidence.facts, "99")
        # a hint helps, it does not say it
        if len(answer) > 2 and answer not in ("high", "medium"):
            assert not [h for h in question.hints if answer.casefold() in h.casefold()]


@pytest.mark.parametrize("lab_id", [i for i, lab in LABS.items() if lab.simulate])
def test_the_answer_is_the_attack_and_nobody_honest(lab_id: str) -> None:
    """The simulator knows which lines are the attack; the answers have to be in those."""
    lab = LABS[lab_id]
    assert lab.simulate is not None
    simulation = simulate(lab.simulate.scenario, seed=lab.simulate.seed)
    attack = [text for text, attack_id in simulation.lines if attack_id]
    facts = gather(lab).facts
    for question in lab.questions:
        if question.fact in ("source", "account", "account_name", "parent"):
            assert any(facts[question.fact] in text for text in attack), question.ask


def test_the_evidence_is_the_same_every_time() -> None:
    lab = LABS["one-password-many-people"]
    assert lab.simulate is not None
    assert gather(lab).text == simulate(lab.simulate.scenario, seed=lab.simulate.seed).log_text()


def test_only_made_up_addresses() -> None:
    allowed = re.compile(r"(?:192\.0\.2|198\.51\.100|203\.0\.113)\.")
    for lab in all_labs():
        if lab.simulate is None:
            found = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", gather(lab).text)
            assert all(allowed.match(ip) for ip in found), lab.id


def test_the_lesson_is_made_from_the_rules() -> None:
    for lab in all_labs():
        told = lesson(lab)
        assert sorted(rule.id for rule in told) == sorted(lab.rules)
        assert all(rule.actions for rule in told), lab.id
    (rule,) = [r for r in lesson(LABS["ssh-guessing"]) if r.id == "PRH-SSH-001"]
    assert "T1110" in " ".join(rule.techniques)
    guidance = load_guidance([r for r in builtin() if r.id == rule.id])
    assert rule.actions == guidance[rule.id].actions[:3]


@pytest.mark.parametrize(
    "changes",
    [
        {"page": "x"},
        {"message": None},
        {"questions": [{"ask": "a", "hints": ["h"], "why": "w"}] * 2},
        {
            "questions": [{"ask": "a", "answer": "x", "options": ["y"], "hints": ["h"], "why": "w"}]
            * 2
        },
    ],
)
def test_a_lab_written_wrongly_is_refused(changes: dict[str, object]) -> None:
    good = {
        "id": "some-lab",
        "title": "t",
        "level": "easy",
        "minutes": 10,
        "story": ["s"],
        "message": "m",
        "questions": [{"ask": "a", "fact": "f", "hints": ["h"], "why": "w"}] * 2,
    }
    assert Lab.model_validate(good)
    with pytest.raises(ValidationError):
        Lab.model_validate({**good, **changes})


def test_a_lab_that_is_not_there() -> None:
    with pytest.raises(LabError, match="learn list"):
        find_lab("nothing")
    with pytest.raises(LabError, match="1 to 3"):
        LABS["ssh-guessing"].question(4)
