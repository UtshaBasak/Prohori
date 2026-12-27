# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the standalone programs are built from, and that they run Prohori's own parts only."""

import runpy
import sys
from pathlib import Path

import pytest

from scripts.build_app import PROGRAMS, ROOT, specification, version

CLI = ROOT / "packaging" / "prohori_cli.py"


def test_every_program_has_its_entry() -> None:
    assert [name for name, _, _ in PROGRAMS] == ["prohori-desktop", "prohori", "prohori-shell"]
    for _, entry, _ in PROGRAMS:
        assert (ROOT / "packaging" / entry).is_file()


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
def test_the_specification_is_a_program(platform: str) -> None:
    text = specification(platform)
    compile(text, "prohori.spec", "exec")
    assert ("if True:" in text) == (platform == "darwin")
    assert repr(version()) in text
    assert ("'PySide6'" in text) == (platform != "linux")  # left out where it is not needed


def _run(monkeypatch: pytest.MonkeyPatch, *words: str) -> list[list[str]]:
    """What the standalone ``prohori`` does with these words."""
    seen: list[list[str]] = []

    def module(name: str, **_: object) -> None:
        seen.append(["module", name, *sys.argv[1:]])

    main = runpy.run_path(str(CLI))["main"]
    monkeypatch.setattr(runpy, "run_module", module)
    monkeypatch.setattr("prohori.cli.main", lambda: seen.append(["cli", *sys.argv[1:]]))
    monkeypatch.setattr(sys, "argv", ["prohori", *words])
    main()
    return seen


def test_it_answers_to_the_words_of_a_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    hook = "prohori.endpoint.guard.hook"
    assert _run(monkeypatch, "-P", "-m", hook) == [["module", hook]]
    proxy = "prohori.endpoint.mcp"
    assert _run(monkeypatch, "-m", proxy, "--", "x") == [["module", proxy, "--", "x"]]


@pytest.mark.parametrize(
    "words",
    [("-m", "os"), ("-m", "prohori.."), ("-m", "prohoriX"), ("-c", "1"), ("-m",), ("version",), ()],
)
def test_it_is_no_way_to_run_other_code(
    monkeypatch: pytest.MonkeyPatch, words: tuple[str, ...]
) -> None:
    assert _run(monkeypatch, *words) == [["cli", *words]]


def test_the_folder_of_the_checkout() -> None:
    assert (Path(ROOT) / "pyproject.toml").is_file()
