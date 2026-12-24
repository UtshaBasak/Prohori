# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Limits for one agent session (step 81b): tokens from the agent's own record, and changes."""

import json
from pathlib import Path

import pytest

from prohori.endpoint.guard import tokens
from prohori.endpoint.guard.hook import _transcript, settings_from_policy
from prohori.endpoint.guard.state import Breaker, Budget
from prohori.endpoint.policy import parse_policy


def _line(name: str, given: int = 100, made: int = 10, cached: int = 0, read: int = 9000) -> str:
    usage = {
        "input_tokens": given,
        "output_tokens": made,
        "cache_creation_input_tokens": cached,
        "cache_read_input_tokens": read,
    }
    return json.dumps({"type": "assistant", "message": {"id": name, "usage": usage}}) + "\n"


def test_each_answer_counts_once_and_the_cache_does_not(tmp_path: Path) -> None:
    file = tmp_path / "session.jsonl"
    file.write_text(_line("a") + _line("a", made=30) + '{"type": "user"}\n' + _line("b", cached=5))
    first = tokens.read(file, 0, "")
    assert first.tokens == 130 + 115
    assert tokens.read(file, first.offset, first.last).tokens == 0
    with file.open("a") as more:  # the last answer goes on, then a new one, half written
        more.write(_line("b", cached=5) + _line("c") + _line("d")[:20])
    second = tokens.read(file, first.offset, first.last)
    assert second.tokens == 110
    with file.open("a") as more:
        more.write(_line("d")[20:])
    assert tokens.read(file, second.offset, second.last).tokens == 110


@pytest.mark.parametrize(
    "line",
    [
        '{"usage": 1}',
        '{"message": {"id": "a", "usage": {"input_tokens": "many"}}}',
        '{"message": {"id": "a", "usage": {"input_tokens": -5}}}',
        '{"message": {"id": "a", "usage": {"output_tokens": 1e99}}}',
        '"usage"',
        "[" * 5000 + '"usage"',
    ],
)
def test_odd_lines_count_nothing(tmp_path: Path, line: str) -> None:
    file = tmp_path / "session.jsonl"
    file.write_text(line + "\n" + _line("a"))
    assert tokens.read(file, 0, "").tokens == 110


def test_a_file_that_is_missing_new_or_endless(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "session.jsonl"
    assert tokens.read(file, 7, "x") == tokens.Reading(0, 7, "x")
    assert tokens.read(tmp_path, 0, "").tokens == 0
    file.write_text(_line("a"))
    assert tokens.read(file, 10**6, "x").tokens == 110  # shorter than before: another file
    monkeypatch.setattr(tokens, "MAX_READ", 50)
    file.write_text("x" * 120 + "\n")
    assert tokens.read(file, 0, "").offset == 50


def _breaker(folder: Path, **limits: int) -> Breaker:
    return Breaker(folder / "breaker.db", 1000, 60, Budget(**limits))


def test_over_the_tokens_every_call_is_refused_until_the_user_says_so(tmp_path: Path) -> None:
    file = tmp_path / "session.jsonl"
    file.write_text(_line("a"))
    breaker = _breaker(tmp_path, tokens=150)
    assert breaker.check("s", changes=False, transcript=file) is None
    with file.open("a") as more:
        more.write(_line("b"))
    pause = breaker.check("s", changes=False, transcript=file)
    assert pause is not None
    assert pause.everything
    assert "220 used, 150 allowed" in pause.reason
    assert breaker.check("s", changes=False, transcript=file) == pause
    assert breaker.check("other", changes=True, transcript=None) is None
    assert breaker.resume("s") == 1
    assert breaker.check("s", changes=True, transcript=file) is None  # as much again


def test_over_the_changes_only_changes_are_refused(tmp_path: Path) -> None:
    breaker = _breaker(tmp_path, changes=3)
    for _ in range(3):
        assert breaker.check("s", changes=True) is None
        assert breaker.check("s", changes=False) is None
    pause = breaker.check("s", changes=True)
    assert pause is not None
    assert not pause.everything
    assert "3 changing calls a session may make" in pause.reason
    assert breaker.resume() == 1
    assert breaker.check("s", changes=True) is None


def test_without_limits_nothing_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def never(*_args: object) -> tokens.Reading:
        raise AssertionError

    monkeypatch.setattr(tokens, "read", never)
    assert _breaker(tmp_path).check("s", changes=True, transcript=tmp_path / "x.jsonl") is None
    limited = _breaker(tmp_path, changes=5)
    assert limited.check("s", changes=True, transcript=tmp_path / "x.jsonl") is None


def test_only_a_whole_path_to_a_record_is_read(tmp_path: Path) -> None:
    good = str(tmp_path / "a.jsonl")
    assert _transcript({"transcript_path": good}) == Path(good)
    for bad in (None, 5, "a.jsonl", str(tmp_path / "a.txt")):
        assert _transcript({"transcript_path": bad}) is None


def test_the_policy_sets_them() -> None:
    limits = {"changes": 500, "tokens": 2_000_000}
    policy, errors = parse_policy({"version": 1, "guard": {"budget": limits}})
    assert policy is not None, errors
    settings = settings_from_policy(policy)
    assert (settings.budget_changes, settings.budget_tokens) == (500, 2_000_000)
    assert parse_policy({"version": 1, "guard": {"budget": {"tokens": 5}}})[0] is None
