# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The committed account-baseline results and their table in docs/SIMULATOR.md."""

import json
from pathlib import Path

import pytest

from prohori.simulate import SCENARIOS
from prohori.simulate.baseline_eval import RESULTS_FORMAT, SIGNALS
from scripts.evaluate_baselines import DOCUMENT, END, RESULTS, START, table


def test_committed_results_cover_every_scenario() -> None:
    results = json.loads(RESULTS.read_text(encoding="utf-8"))
    assert results["format"] == RESULTS_FORMAT
    assert results["scenarios"] == sorted(SCENARIOS)
    assert results["signals"] == sorted(SIGNALS)
    default = results["variants"]["default"]["impossible-travel"]
    assert default["attack_incidents_with"]["impossible_travel"] == default["attack_incidents"]


def test_table_is_current() -> None:
    results = json.loads(RESULTS.read_text(encoding="utf-8"))
    text = DOCUMENT.read_text(encoding="utf-8")
    section = text.split(START, 1)[1].split(END, 1)[0].strip()
    assert section == table(results)


def test_mislocating_provider_moves_a_share_of_addresses() -> None:
    from ipaddress import ip_address

    from prohori.simulate.baseline_eval import GATEWAY, MislocatingProvider

    nobody, everyone = MislocatingProvider(0.0, 1), MislocatingProvider(1.0, 1)
    address = ip_address("192.0.2.99")
    kept, moved = nobody.locate(address), everyone.locate(address)
    assert kept is not None
    assert moved is not None
    assert kept.country == "BD"
    assert (moved.latitude, moved.country, moved.asn) == (GATEWAY.latitude, "SG", kept.asn)
    assert everyone.locate(ip_address("10.0.0.1")) is None  # nothing to move
    share = MislocatingProvider(0.5, 3)
    moved_count = sum(
        1
        for n in range(1, 200)
        if (loc := share.locate(ip_address(f"192.0.2.{n}"))) and loc.country == "SG"
    )
    assert 60 < moved_count < 140


def test_evaluate_baselines_on_one_scenario() -> None:
    from prohori.rules import builtin_rules_dir, load_rules
    from prohori.simulate.baseline_eval import LOCATION_ERRORS, evaluate_baselines

    rules = [r.rule for r in load_rules([builtin_rules_dir()]) if r.rule is not None]
    results = evaluate_baselines(rules, seeds=[1], scenarios=["impossible-travel"])
    default = results["variants"]["default"]["impossible-travel"]  # type: ignore[index]
    assert default["attack_incidents_with"]["impossible_travel"] == 1
    shares = results["location_error"]["shares"]  # type: ignore[index]
    assert list(shares) == [f"{s:g}" for s in LOCATION_ERRORS]


def test_script_writes_the_results_and_the_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from scripts import evaluate_baselines as script

    saved = json.loads(RESULTS.read_text(encoding="utf-8"))
    document = tmp_path / "SIMULATOR.md"
    document.write_text(f"before\n{START}\nold\n{END}\nafter\n", encoding="utf-8")
    monkeypatch.setattr(script, "evaluate_baselines", lambda rules, seeds: saved)
    monkeypatch.setattr(script, "RESULTS", tmp_path / "results.json")
    monkeypatch.setattr(script, "DOCUMENT", document)
    monkeypatch.setattr(script, "ROOT", tmp_path)
    assert script.main(["--seeds", "1"]) == 0
    assert json.loads((tmp_path / "results.json").read_text(encoding="utf-8")) == saved
    text = document.read_text(encoding="utf-8")
    assert text.startswith("before\n")
    assert text.endswith("after\n")
    assert table(saved) in text
