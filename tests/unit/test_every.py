# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The scripts that try an installed Prohori: nothing is forgotten, and they judge rightly."""

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPTS = Path(__file__).parents[2] / "scripts"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


every, traces, week = _load("every_command"), _load("traces"), _load("ordinary_week")


def test_every_command_is_tried() -> None:
    assert {case.command for case in every.CASES} == set(every.commands_of_checkout())
    assert {case.command for case in every.SERVICE_CASES} <= {c.command for c in every.CASES}


@pytest.mark.parametrize(
    ("code", "answer", "bare", "result"),
    [
        (0, "fine", False, "ok"),
        (3, "fine", False, "failed"),
        (0, "other", False, "failed"),
        (0, "fine\nTraceback (most recent call last):\n  x\nValueError: x", False, "failed"),
        (2, "error: this command needs a part of\nProhori that is not installed", True, None),
        (1, "error: the DuckDB sink needs the 'pipeline' extra: pip install ...", True, None),
        (2, "error: this command needs a part of\nProhori that is not installed", False, "failed"),
    ],
)
def test_how_an_answer_is_judged(code: int, answer: str, bare: bool, result: str | None) -> None:
    case = every.Case("version", says="fine")
    assert every._judge(case, code, answer, bare=bare)[0] == (result or "needs a part")


def test_a_service_is_never_installed_here(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    with pytest.raises(SystemExit, match="throw-away"):
        every.run("prohori", service=True)


def test_the_results_are_joined(tmp_path: Path) -> None:
    files = []
    for system, result in (("macos", "ok"), ("windows", "failed")):
        files.append(tmp_path / f"{system}.json")
        rows = [{"command": "version", "args": "", "result": result}]
        files[-1].write_text(json.dumps({"system": system, "variant": "x", "rows": rows}))
    out = tmp_path / "all.json"
    assert every.table(files, out) == 1
    runs = json.loads(out.read_text())["runs"]
    assert [r["system"] for r in runs] == ["windows", "macos"]
    assert every.show(runs).splitlines()[0] == "| Command | Windows, x | Macos, x |"
    assert every.show(runs).splitlines()[2] == "| `version` | **no** | yes |"


def test_what_is_left_behind_is_told() -> None:
    before: dict[str, Any] = {"services": ["a"], "audit policy": ["x=1"], traces.HOME: []}
    after = {"services": ["a", "Prohori", "b"], "audit policy": ["x=1"], traces.HOME: [".prohori"]}
    assert traces.compare(before, after) == ["services: Prohori"]
    assert traces.compare(before, {**before, "audit policy": ["x=2"]})
    assert traces.compare(before, before) == []


def test_a_day_of_ordinary_work_raises_nothing_and_keeps_nothing() -> None:
    result = week.measure(1)
    assert result["alerts"] == {}
    assert result["actions"] == {}
    assert result["days"][0]["events"] > 1000
