# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The committed account-baseline results and their table in docs/SIMULATOR.md."""

import json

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
