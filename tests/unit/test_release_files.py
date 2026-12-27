# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a release needs, and what GitHub tried of the end products."""

import re
from pathlib import Path

import pytest

from scripts import end_products, release_files

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    for name in (*release_files.WANTED, release_files.FIREFOX[0]):
        (tmp_path / name.format(version="2.0.0")).write_text("x", encoding="utf-8")
    return tmp_path


def test_every_file_is_there(folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert release_files.main([str(folder), "2.0.0"]) == 0
    assert "every file is there" in capsys.readouterr().out


def test_a_missing_empty_or_strange_file_stops_it(
    folder: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (folder / "prohori-setup-windows-x64.exe").write_bytes(b"")
    (folder / "prohori-firefox.xpi").unlink()
    (folder / "notes.md").write_text("x", encoding="utf-8")
    assert release_files.main([str(folder), "2.0.0"]) == 1
    said = capsys.readouterr().out
    assert "missing: prohori-setup-windows-x64.exe" in said
    assert "missing: prohori-firefox.xpi or prohori-firefox.zip" in said
    assert "not expected: notes.md" in said


def test_the_documents_promise_only_these() -> None:
    known = {n.format(version="0") for n in (*release_files.WANTED, *release_files.FIREFOX)}
    name = re.compile(r"\bprohori-(?:[a-z0-9]+-)*[a-z0-9]+\.(?:exe|dmg|AppImage|vsix|xpi|zip)\b")
    for page in ("docs/APP.md", "docs/EXTENSIONS.md", "website/pages/guide/install.md"):
        named = set(name.findall((ROOT / page).read_text(encoding="utf-8")))
        assert named <= known, page


def test_the_steps_of_the_workflows_have_these_names() -> None:
    for workflow, _, _, _, steps in end_products.ROWS:
        text = (ROOT / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        for step in steps:
            assert f"name: {step}\n" in text, (workflow, step)


def test_a_step_that_did_not_run_is_not_called_tried() -> None:
    job = {
        "steps": [
            {"name": end_products.WINDOW, "conclusion": "success"},
            {"name": end_products.EVERY, "conclusion": "failure"},
        ]
    }
    rows = end_products.judge({("app.yml", "Build and try (linux-x64)"): job})
    linux = next(r for r in rows if (r["product"], r["system"]) == ("The app", "Linux"))
    assert linux["tried"] == ["the window opens"]
    assert linux["missing"] == ["every command", "AppImage and archive"]
    assert all(r["missing"] for r in rows)
