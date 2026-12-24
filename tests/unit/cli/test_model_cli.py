# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori model scan``."""

import json
import pickle
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import model
from prohori.cli.app import app
from prohori.supply.findings import Finding, Level
from prohori.supply.models import ModelReport

runner = CliRunner()


@pytest.fixture
def harmless(tmp_path: Path) -> Path:
    file = tmp_path / "numbers.pkl"
    file.write_bytes(pickle.dumps([1, 2, 3]))
    return file


def test_a_harmless_file_and_its_hash(harmless: Path) -> None:
    result = runner.invoke(app, ["model", "scan", str(harmless), "-f", "json"])
    (report,) = json.loads(result.output)
    assert (result.exit_code, report["unsafe"], report["findings"]) == (0, False, [])
    right = runner.invoke(
        app, ["model", "scan", str(harmless), "--sha256", report["sha256"].upper()]
    )
    assert (right.exit_code, "runs no code" in right.output) == (0, True)
    wrong = runner.invoke(app, ["model", "scan", str(harmless), "--sha256", "0" * 64])
    assert (wrong.exit_code, "was changed" in wrong.output) == (3, True)


def test_usage_errors(harmless: Path, tmp_path: Path) -> None:
    two = ["model", "scan", str(harmless), str(harmless), "--sha256", "0"]
    assert runner.invoke(app, two).exit_code == 2
    assert runner.invoke(app, ["model", "scan", str(tmp_path / "none")]).exit_code == 2


def test_quarantine_renames_only_unsafe_files(
    harmless: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    args = ["model", "scan", str(harmless), "--quarantine"]
    assert runner.invoke(app, args).exit_code == 0
    assert harmless.exists()
    found = (Finding(Level.HIGH, "runs-code", "it runs code", "data.pkl"),)
    report = ModelReport(str(harmless), "pickle", "0" * 64, found)
    monkeypatch.setattr(model, "scan_model", lambda _path: report)
    result = runner.invoke(app, args)
    aside = harmless.with_name("numbers.pkl.unsafe")
    assert (result.exit_code, harmless.exists(), aside.exists()) == (3, False, True)
    assert "rename it back" in result.output
    assert "not renamed" in runner.invoke(app, args).output  # a file of that name is there
    aside.unlink()
    assert "not renamed" in runner.invoke(app, args).output  # and now there is none to rename


def test_a_folder_is_searched_for_model_files(harmless: Path, tmp_path: Path) -> None:
    inner = tmp_path / "a" / "b"
    inner.mkdir(parents=True)
    (inner / "Weights.PT").write_bytes(pickle.dumps({"a": 1}))
    (inner / "readme.txt").write_text("no model")
    result = runner.invoke(app, ["model", "scan", str(tmp_path), "-f", "json"])
    assert result.exit_code == 0, result.output
    assert len(json.loads(result.output)) == 2
    (tmp_path / "empty").mkdir()
    empty = runner.invoke(app, ["model", "scan", str(tmp_path / "empty")])
    assert "No model files" in empty.output


def test_too_many_files_in_a_folder(
    harmless: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(model, "MAX_FILES", 0)
    assert runner.invoke(app, ["model", "scan", str(tmp_path)]).exit_code == 2
