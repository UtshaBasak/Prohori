# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The results of the live drills: written, put together, and shown."""

import json
import re
from pathlib import Path

import pytest

from scripts import generate_results_table, live_drills

ROOT = Path(__file__).parents[3]


def test_a_measurement_is_noted_and_the_limit_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "live-drills.jsonl"
    monkeypatch.setenv("PROHORI_MEASURED", str(target))
    monkeypatch.setenv("GITHUB_RUN_ID", "7")
    live_drills.measured("decoy", 1.234)
    with pytest.raises(AssertionError, match="the limit is 10 s"):
        live_drills.measured("decoy", 11)
    rows = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
    assert [(r["drill"], r["seconds"], r["run"]) for r in rows] == [
        ("decoy", 1.23, "7"),
        ("decoy", 11, "7"),
    ]
    live_drills.lost("decoy", 12, 300)
    last = json.loads(target.read_text(encoding="utf-8").splitlines()[-1])
    assert (last["drill"], last["lost"], last["of"], last["run"]) == ("decoy", 12, 300, "7")
    monkeypatch.delenv("PROHORI_MEASURED")
    live_drills.measured("decoy", 1)
    assert len(target.read_text(encoding="utf-8").splitlines()) == 3


def test_runs_are_put_together_and_shown(tmp_path: Path) -> None:
    files = []
    for run, seconds in (("1", 2.0), ("2", 4.0)):
        file = tmp_path / f"{run}.jsonl"
        rows: list[dict[str, object]] = [
            {"drill": d, "seconds": seconds, "run": run} for d in live_drills.DRILLS
        ]
        rows.append({"drill": "decoy", "lost": 10 * int(run), "of": 300, "run": run})
        file.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
        files.append(file)
    out = tmp_path / "out.json"
    assert live_drills.main([*map(str, files), "--out", str(out)]) == 0
    results = json.loads(out.read_text(encoding="utf-8"))
    assert results["runs"] == ["1", "2"]
    assert results["drills"]["decoy"]["median"] == 3.0
    table = generate_results_table.render_drills(results)
    assert "| S1.3 | Program that rewrites a folder | frozen | 3.0 s | 4.0 s | 10 s | 2 |" in table
    assert "| Program that rewrites a folder | 300 | 15 | 20 | 2 |" in table
    assert "No results" in generate_results_table.render_drills(None)
    files[0].write_text("", encoding="utf-8")
    files[1].write_text(json.dumps(rows[0]), encoding="utf-8")
    with pytest.raises(SystemExit, match="no measurement of"):
        live_drills.combine(files)


def test_every_drill_is_measured_by_a_live_test_and_covers_a_row() -> None:
    tests = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "tests_live").glob("test_*.py"))
    rows = set(
        re.findall(
            r"^\| (S\d\.\d+) ", (ROOT / "docs/ENDPOINT.md").read_text(encoding="utf-8"), re.M
        )
    )
    for name, drill in live_drills.DRILLS.items():
        assert f'"{name}"' in tests, name
        assert drill.sector in rows
