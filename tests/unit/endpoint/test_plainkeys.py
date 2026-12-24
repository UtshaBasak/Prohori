# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Keys in ordinary files (step 69b). Every key is made up and put together here."""

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.endpoint import plainkeys

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
KEY = "".join(["gh", "p_", "R7kQ2mZx9LbT4vWc", "8NsY1dHf6JgP3aEuKq0M"])


def git(folder: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603 - fixed arguments
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],  # noqa: S607
        cwd=folder,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def project(tmp_path: Path) -> Path:
    folder = tmp_path / "project"
    (folder / "src").mkdir(parents=True)
    (folder / "node_modules").mkdir()
    (folder / ".env").write_text(f"GITHUB_TOKEN={KEY}\n", encoding="utf-8")
    (folder / "src" / "settings.py").write_text(f'TOKEN = "{KEY}"\n', encoding="utf-8")
    (folder / "node_modules" / "x.js").write_text(KEY, encoding="utf-8")
    (folder / "photo.png").write_text(KEY, encoding="utf-8")
    (folder / "README.md").write_text("GITHUB_TOKEN=your-token-here\n", encoding="utf-8")
    (folder / "big.txt").write_text(KEY + "x" * plainkeys.MAX_BYTES, encoding="utf-8")
    return folder


def names(found: list[plainkeys.Found]) -> dict[str, bool | None]:
    return {f.path.name: f.in_git for f in found}


def test_keys_are_found_with_what_git_keeps(project: Path) -> None:
    git(project, "init", "-q")
    (project / ".gitignore").write_text(".env\n", encoding="utf-8")
    git(project, "add", ".")
    result = plainkeys.search(project)
    assert names(result.found) == {".env": False, "settings.py": True}
    assert not result.cut
    assert all(KEY not in repr(f) for f in result.found)


def test_a_loose_guess_counts_only_in_settings(tmp_path: Path) -> None:
    random = "".join(["q7Zp2", "Lw9Xk4", "Vt8Rm1"])
    (tmp_path / "app.ini").write_text(f"password = {random}\n", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        f'password = "{random}"\ntoken = settings.get_token_of(user)\n', encoding="utf-8"
    )
    (tmp_path / "code.json").write_text('{"token": "settings.tokenProvider"}', encoding="utf-8")
    assert names(plainkeys.search(tmp_path).found).keys() == {"app.ini"}


def test_the_limits(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plainkeys, "MAX_FILES", 1)
    result = plainkeys.search(project)
    assert (result.looked_at, result.cut) == (1, True)


def test_without_git_it_is_not_known(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(*_args: object, **_options: object) -> None:
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    assert names(plainkeys.search(project).found) == {".env": None, "settings.py": None}


def test_the_command_never_shows_a_key(project: Path) -> None:
    git(project, "init", "-q")
    git(project, "add", ".")
    shown = runner.invoke(app, ["credentials", "find", str(project)])
    assert shown.exit_code == 3
    assert "settings.py" in shown.output
    assert "Git keeps this file" in shown.output
    assert KEY not in shown.output
    data = runner.invoke(app, ["credentials", "find", str(project), "-f", "json"])
    assert KEY not in data.output
    assert len(json.loads(data.stdout)["found"]) == 2
    (project / ".env").unlink()
    (project / "src" / "settings.py").unlink()
    clean = runner.invoke(app, ["credentials", "find", str(project)])
    assert clean.exit_code == 0
    assert "No key" in clean.output
    assert runner.invoke(app, ["credentials", "find", str(project / "no")]).exit_code == 2
