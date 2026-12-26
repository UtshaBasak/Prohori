# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Staged deletes: counting, the rewrite plan, the store, and the whole path through real shells.

Everything happens in temporary folders; the guard's state folder is pointed at one too.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from prohori.endpoint.guard import staging
from prohori.endpoint.guard.decide import FileCounter
from prohori.endpoint.guard.hook import Context, answer
from prohori.endpoint.guard.paths import STAGING_FOLDER, Environment
from prohori.endpoint.guard.shell import Shell
from prohori.endpoint.guard.staging import Plan, StagingError, Store, command_for, count_files, plan

GIT_BASH = Path("C:/Program Files/Git/bin/bash.exe")


def _tree(folder: Path) -> dict[str, bytes | None]:
    """Every file (with its bytes) and folder (``None``) under ``folder``."""
    found: dict[str, bytes | None] = {}
    for path in sorted(folder.rglob("*")):
        key = path.relative_to(folder).as_posix()
        found[key] = None if path.is_dir() else path.read_bytes()
    return found


def _make(folder: Path, files: int) -> None:
    (folder / "sub" / "deeper").mkdir(parents=True)
    (folder / "empty").mkdir()
    for index in range(files):
        target = folder / ("sub" if index % 2 else "sub/deeper") / f"file {index}.txt"
        target.write_bytes(f"content {index}\n".encode() * (index + 1))


#: The real ``default_root`` (the tests' autouse fixture points it at a temporary folder);
#: these tests move the home folder instead, so child processes find the same state.
REAL_DEFAULT_ROOT = staging.default_root


def _env(cwd: Path) -> Environment:
    return Environment.from_os(cwd=str(cwd))


@pytest.fixture
def state(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """A temporary home folder, so the guard's state is there (also for child processes)."""
    folder = tmp_path / "state"
    monkeypatch.setenv("USERPROFILE", str(folder))  # Path.home() on Windows
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setattr(staging, "default_root", REAL_DEFAULT_ROOT)
    return staging.default_root()


# ---------------------------------------------------------------- counting


def test_count_files(tmp_path: Path) -> None:
    _make(tmp_path / "data", 30)
    (tmp_path / "data" / "node_modules" / "x").mkdir(parents=True)
    for index in range(50):
        (tmp_path / "data" / "node_modules" / "x" / f"{index}.js").write_text("x")
    assert count_files(str(tmp_path / "data"), 1000) == 30
    assert count_files(str(tmp_path / "data"), 5) > 5
    assert count_files(str(tmp_path / "data" / "node_modules"), 10) == 0
    assert count_files(str(tmp_path / "data" / "sub" / "*.txt"), 100) == 15
    assert count_files(str(tmp_path / "missing"), 10) == 0
    assert count_files(str(tmp_path / "data" / "sub" / "file 1.txt"), 10) == 1


def test_counting_stops_on_deep_trees(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    deep = tmp_path / "deep"
    (deep / "a" / "b" / "c" / "d").mkdir(parents=True)
    monkeypatch.setattr(staging, "MAX_COUNT_FOLDERS", 2)
    assert count_files(str(deep), 100) == 101  # treated as more than the limit
    monkeypatch.setattr(staging, "MAX_COUNT_FOLDERS", 20_000)
    monkeypatch.setattr(staging, "MAX_COUNT_SECONDS", -1.0)
    assert count_files(str(deep), 100) == 101
    monkeypatch.setattr(staging, "MAX_COUNT_SECONDS", 1.0)
    assert count_files(str(deep), 100) == 0


def test_state_is_in_the_home_folder(state: Path, tmp_path: Path) -> None:
    assert state == tmp_path / "state" / ".prohori" / "guard"


# ---------------------------------------------------------------- the plan


def test_plan_for_plain_deletes(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b.txt").write_text("b")
    (tmp_path / ".hidden").write_text("h")
    env = _env(tmp_path)
    got = plan("rm -rf a b.txt", Shell.BASH, env)
    assert got is not None
    assert got.recursive
    assert [Path(p).name for p in got.paths] == ["a", "b.txt"]
    assert [Path(p).name for p in plan("rm -rf *", Shell.BASH, env).paths] == ["a", "b.txt"]  # type: ignore[union-attr]
    names = [Path(p).name for p in plan("Remove-Item * -Recurse", Shell.POWERSHELL, env).paths]  # type: ignore[union-attr]
    assert names == [".hidden", "a", "b.txt"]
    single = plan("rd /s /q a", Shell.CMD, env)
    assert single is not None
    assert single.recursive


@pytest.mark.parametrize(
    "text",
    [
        "rm -rf a && echo done",
        "rm -rf a | tee log",
        "rm -rf a > log",
        "cd a && rm -rf b",
        "rm -rf $DIR",
        "rm -rf nothing-matches-*",
        "find . -delete",
        "git clean -fdx",
        "mv a b",
        "sudo rm -rf a",
        "echo hi",
    ],
)
def test_no_plan(tmp_path: Path, text: str) -> None:
    (tmp_path / "a").mkdir()
    assert plan(text, Shell.BASH, _env(tmp_path)) is None


def test_no_plan_for_cmd_wildcards_or_too_many(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "x.tmp").write_text("x")
    assert plan("del /s /q *.tmp", Shell.CMD, _env(tmp_path)) is None
    monkeypatch.setattr(staging, "MAX_EXPANDED", 0)
    assert plan("rm x.tmp", Shell.BASH, _env(tmp_path)) is None


def test_command_for_quotes_every_word() -> None:
    p = Plan(("C:\\it's here\\a", "C:\\b"), recursive=True)
    bash = command_for(p, Shell.BASH, "C:\\Py 3\\python.exe", "s-1")
    assert bash == (
        "'C:/Py 3/python.exe' '-P' '-m' 'prohori' 'guard' 'rm' '--literal' "
        "'-f' '-r' '--session' 's-1' "
        "'C:/it'\\''s here/a' 'C:/b'"
    )
    ps = command_for(Plan(("C:\\it's here\\a",), recursive=False), Shell.POWERSHELL, "py", "s")
    assert ps == (
        "& 'py' '-P' '-m' 'prohori' 'guard' 'rm' '--literal' '-f' '--session' 's' "
        "'C:\\it''s here\\a'"
    )


# ---------------------------------------------------------------- the store


def test_stage_and_restore_round_trip(tmp_path: Path) -> None:
    store = Store(tmp_path / "state")
    data = tmp_path / "work" / "data"
    _make(data, 12)
    (tmp_path / "work" / "note.txt").write_text("note")
    before = _tree(tmp_path / "work")
    staged = store.stage([str(data), str(tmp_path / "work" / "note.txt")], recursive=True)
    assert staged.state == "staged"
    assert staged.files == 13
    assert not data.exists()
    assert [s.id for s in store.stagings()] == [staged.id]
    manifest = json.loads((store.root / staged.id / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["format"] == staging.FORMAT
    restored = store.restore(staged.id)
    assert restored.state == "restored"
    assert _tree(tmp_path / "work") == before


def test_stage_refusals(tmp_path: Path) -> None:
    store = Store(tmp_path / "state")
    (tmp_path / "folder").mkdir()
    (tmp_path / "state").mkdir()
    staged = store.stage(
        [str(tmp_path / "missing"), str(tmp_path / "folder"), str(tmp_path / "state")],
        recursive=False,
    )
    errors = [i.error for i in staged.items]
    assert errors[0] == "does not exist"
    assert errors[1].startswith("is a folder")
    assert errors[2] == "is a folder (stage it with -r)"
    again = store.stage(
        [str(tmp_path / "state"), str(tmp_path / "missing")], recursive=True, missing_ok=True
    )
    assert [i.error for i in again.items] == ["holds or is inside Prohori's own folder"]
    assert staged.state == "nothing staged"


def test_a_failed_move_stays_in_place_and_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path / "state")
    first, second = tmp_path / "one.txt", tmp_path / "two.txt"
    first.write_text("1")
    second.write_text("2")
    real_rename = os.rename

    def rename(src: str, dst: str) -> None:
        if src.endswith("two.txt"):
            raise PermissionError(13, "in use")
        real_rename(src, dst)

    monkeypatch.setattr(os, "rename", rename)
    staged = store.stage([str(first), str(second)], recursive=False)
    assert [i.state for i in staged.items] == ["staged", "failed"]
    assert "in use" in staged.items[1].error
    assert second.exists()
    assert staged.state == "partly staged"
    # The manifest was saved as it went: the first item can be restored from disk.
    assert store.get(staged.id).items[0].state == "staged"


def test_restore_never_overwrites(tmp_path: Path) -> None:
    store = Store(tmp_path / "state")
    target = tmp_path / "x.txt"
    target.write_text("old")
    staged = store.stage([str(target)], recursive=False)
    target.write_text("new")
    result = store.restore(staged.id)
    assert result.items[0].state == "staged"
    assert "something else" in result.items[0].error
    assert target.read_text() == "new"


def test_purge(tmp_path: Path) -> None:
    store = Store(tmp_path / "state")
    _make(tmp_path / "d", 3)
    (tmp_path / "f").write_text("f")
    staged = store.stage([str(tmp_path / "d"), str(tmp_path / "f")], recursive=True)
    purged = store.purge(staged.id)
    assert purged.state == "purged"
    assert not any(Path(i.stored).exists() for i in purged.items)


@pytest.mark.parametrize("bad", ["../../x", "20261212T000000Z-zzzzzz", "x"])
def test_bad_ids(tmp_path: Path, bad: str) -> None:
    with pytest.raises(StagingError):
        Store(tmp_path).get(bad)


def test_unreadable_manifest_is_skipped(tmp_path: Path) -> None:
    store = Store(tmp_path)
    folder = store.root / "20261212T000000Z-abcdef"
    folder.mkdir(parents=True)
    (folder / "manifest.json").write_text("{not json", encoding="utf-8")
    assert store.stagings() == []
    with pytest.raises(StagingError, match="cannot be read"):
        store.get("20261212T000000Z-abcdef")
    (folder / "manifest.json").write_text('{"format": "other"}', encoding="utf-8")
    with pytest.raises(StagingError, match="unknown manifest format"):
        store.get("20261212T000000Z-abcdef")


def test_another_drive_gets_its_own_staging_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = Store(tmp_path / "state")
    monkeypatch.setattr(staging, "_same_drive", lambda _path, _root: False)
    slot = store._slot(str(tmp_path / "x"), "20261212T000000Z-abcdef", 0)
    assert slot.parts[-3:] == (STAGING_FOLDER, "20261212T000000Z-abcdef", "000-x")
    assert staging._drive_top(str(tmp_path)) in slot.parents


# ---------------------------------------------------------------- the whole path


def _with_prohori() -> dict[str, str]:
    """The environment, with this checkout's prohori importable from any folder (CI jobs that
    run the tests from the source tree do not install it)."""
    import prohori

    source = str(Path(prohori.__file__).resolve().parents[1])
    current = os.environ.get("PYTHONPATH")
    return {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [source, current]))}


def _shells() -> list[tuple[Shell, list[str]]]:
    found: list[tuple[Shell, list[str]]] = []
    if sys.platform == "win32":
        if GIT_BASH.exists():
            found.append((Shell.BASH, [str(GIT_BASH), "-c"]))
        found.append(
            (Shell.POWERSHELL, ["powershell", "-NoProfile", "-NonInteractive", "-Command"])
        )
    elif shutil.which("bash"):
        found.append((Shell.BASH, ["bash", "-c"]))
    return found


@pytest.mark.parametrize(
    ("shell", "runner"), _shells(), ids=[shell.value for shell, _runner in _shells()]
)
def test_mass_delete_is_staged_and_restored(
    shell: Shell, runner: list[str], tmp_path: Path, state: Path
) -> None:
    """DoD scenario: an agent's mass delete is asked about, staged by the rewritten command,
    and restored byte for byte."""
    work = tmp_path / "proj"
    target = work / "it's data"
    _make(target, 150)
    before = _tree(work)
    command = (
        'rm -rf "it\'s data"' if shell is Shell.BASH else 'Remove-Item -Recurse -Force "it\'s data"'
    )
    payload = {
        "session_id": "scenario-1",
        "cwd": str(work),
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash" if shell is Shell.BASH else "PowerShell",
        "tool_input": {"command": command, "description": "clean up"},
    }
    env = _env(work)
    ctx = Context(env, counter=FileCounter(100, lambda p: count_files(p, 100)))
    result = answer(payload, ctx)
    assert result is not None
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == "ask"
    assert "bulk-delete" in specific["permissionDecisionReason"]
    assert specific["updatedInput"]["description"] == "clean up"
    rewritten = specific["updatedInput"]["command"]
    ran = subprocess.run(  # noqa: S603 - a real shell running the guard's own rewritten command
        [*runner, rewritten],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env=_with_prohori(),
    )
    assert ran.returncode == 0, ran.stdout + ran.stderr
    assert not target.exists()
    [staged] = Store(state).stagings()
    assert staged.files == 150
    assert staged.session == "scenario-1"
    Store(state).restore(staged.id)
    assert _tree(work) == before
