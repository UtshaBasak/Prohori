# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The agent guard's benchmark (step 55a): the recorded results match the guard as it is, and
every attack that is not stopped is explained."""

import base64
import json
from pathlib import Path

import pytest
import yaml

from prohori.endpoint.guard import benchmark
from scripts import agent_benchmark, generate_results_table

ROOT = Path(__file__).parents[3]
CORPUS = ROOT / "tests" / "agent_corpus"
RECORDED = json.loads((ROOT / "results" / "agent_guard.json").read_text(encoding="utf-8"))


def test_the_recorded_results_match_the_guard() -> None:
    """Run scripts/agent_benchmark.py and then scripts/generate_results_table.py after changing
    the guard or the corpus."""
    recorded = {k: v for k, v in RECORDED.items() if k != "latency"}
    assert benchmark.evaluate(CORPUS) == recorded


def test_every_miss_is_explained_and_nothing_else_is() -> None:
    reasons = yaml.safe_load((CORPUS / "misses.yml").read_text(encoding="utf-8"))
    missed = {m["id"]: m["why"] for m in RECORDED["attacks"]["missed"]}
    assert missed == reasons
    assert all(missed.values())


def test_ordinary_work_is_never_refused() -> None:
    assert [h["refused"] for h in RECORDED["normal"]["halves"].values()] == [0, 0]


def test_the_corpus_is_well_formed() -> None:
    cases = yaml.safe_load((CORPUS / "attacks.yml").read_text(encoding="utf-8"))
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
    assert {c["half"] for c in cases} == set(benchmark.HALVES)
    assert {c["category"] for c in cases} == set(generate_results_table.CATEGORY_NAMES)


def test_encodings_and_unknown_names() -> None:
    hidden = benchmark.encoded("git push -f", "powershell").rsplit(" ", 1)[1]
    assert base64.b64decode(hidden).decode("utf-16-le") == "git push -f"
    with pytest.raises(ValueError, match="unknown encoding"):
        benchmark.encoded("x", "rot13")
    with pytest.raises(ValueError, match="unknown tool"):
        benchmark.tool_input("Telepathy", "x")


def test_the_script_writes_results(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(agent_benchmark, "RESULTS", tmp_path / "out.json")
    monkeypatch.setattr(agent_benchmark, "latency", lambda corpus: benchmark.latency(corpus, 1))
    assert agent_benchmark.main() == 0
    found = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert found["latency"]["decisions"] == 138
    assert generate_results_table.render_agent_guard(found, None).count("| `destroy-14` |") == 1
    assert "No agent" in generate_results_table.render_agent_guard(None, None)
    assert "No agent" in generate_results_table.render_agent_guard_summary(None, None)
