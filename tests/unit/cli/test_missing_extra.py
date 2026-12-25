# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A command whose optional part is not installed says what to install instead of crashing."""

import tomllib
from pathlib import Path

import pytest

from prohori.cli.app import EXTRAS, main

PROJECT = Path(__file__).parents[3] / "pyproject.toml"


def _run_with(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    def app(**_options: object) -> None:
        raise ModuleNotFoundError(f"No module named {missing!r}", name=missing)

    monkeypatch.setitem(main.__globals__, "app", app)
    main()


@pytest.mark.parametrize("missing", ["pywintypes", "psutil", "duckdb", "keyring.errors"])
def test_the_part_to_install_is_named(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    with pytest.raises(SystemExit) as ended:
        _run_with(monkeypatch, missing)
    assert ended.value.code == 2
    assert f"prohori[{EXTRAS[missing.split('.')[0]]}]" in capsys.readouterr().err


def test_another_missing_module_is_a_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ModuleNotFoundError):
        _run_with(monkeypatch, "prohori.nothing")


def test_the_parts_exist() -> None:
    project = tomllib.loads(PROJECT.read_text(encoding="utf-8"))["project"]
    assert set(EXTRAS.values()) <= set(project["optional-dependencies"])
