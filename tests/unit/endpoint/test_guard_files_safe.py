# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The guard's own file work never moves, overwrites or loses more than the command would: links
and junctions, filtered deletes, quoted names, and folders that became links after a copy was
taken. Everything happens in temporary folders; no command text is run."""

import os
import stat
import sys
import time
from pathlib import Path

import pytest

from prohori.endpoint.guard import staging
from prohori.endpoint.guard.decide import check_command
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.shell import Shell, parse
from prohori.endpoint.guard.snapshot import SnapshotStore
from prohori.endpoint.guard.staging import Store, plan
from prohori.endpoint.guard.touches import Touch, TouchKind, shell_touches


def _link(target: Path, link: Path) -> None:
    """A folder link any user may make: a junction on Windows, a symbolic link elsewhere."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def _env(cwd: Path) -> Environment:
    return Environment.from_os(cwd=str(cwd))


def _planned(text: str, shell: Shell, cwd: Path) -> list[str] | None:
    found = plan(text, shell, _env(cwd))
    return None if found is None else sorted(os.path.normcase(p) for p in found.paths)


def _touched(text: str, shell: Shell, cwd: Path) -> list[str]:
    found = shell_touches(text, shell, _env(cwd)).found
    return sorted(os.path.normcase(t.target) for t in found if t.kind is TouchKind.FILE)


def _paths(*paths: Path) -> list[str]:
    return sorted(os.path.normcase(str(p)) for p in paths)


@pytest.fixture
def work(tmp_path: Path) -> Path:
    folder = tmp_path / "work"
    (folder / "app" / "[id]").mkdir(parents=True)
    (folder / "app" / "[id]" / "page.tsx").write_text("page")
    return folder


# ---------------------------------------------------------------- links


def test_a_staged_delete_of_a_link_takes_the_link_not_what_it_points_to(tmp_path: Path) -> None:
    kept = tmp_path / "kept"
    kept.mkdir()
    (kept / "data.txt").write_text("data")
    link = tmp_path / "work" / "link"
    link.parent.mkdir()
    _link(kept, link)
    assert _planned("rm -rf link", Shell.BASH, link.parent) == _paths(link)


# ---------------------------------------------------------------- filtered deletes


@pytest.mark.parametrize(
    ("text", "shell"),
    [
        ("Remove-Item -Recurse .\\* -Include *.tmp", Shell.POWERSHELL),
        ("Remove-Item -Recurse .\\* -Exclude *.py", Shell.POWERSHELL),
        ("Remove-Item -Recurse app -Filter *.log", Shell.POWERSHELL),
        ("Remove-Item app *.log", Shell.POWERSHELL),
        ("Remove-Item app/a.txt -Stream secret", Shell.POWERSHELL),
        ("del /a:h app", Shell.CMD),
        ("del /s app/page.tsx", Shell.CMD),
    ],
)
def test_a_delete_that_takes_only_part_is_not_staged(work: Path, text: str, shell: Shell) -> None:
    (work / "app" / "a.txt").write_text("a")
    assert plan(text, shell, _env(work)) is None


@pytest.mark.parametrize(
    ("text", "shell"),
    [
        ("Remove-Item -Recurse -Force app -ErrorAction SilentlyContinue", Shell.POWERSHELL),
        ("Remove-Item -Recurse -Force app -ea 0", Shell.POWERSHELL),
        ("rd /s /q app", Shell.CMD),
    ],
)
def test_a_plain_delete_is_still_staged(work: Path, text: str, shell: Shell) -> None:
    assert _planned(text, shell, work) == _paths(work / "app")


def test_a_powershell_list_over_spaces_is_one_list(work: Path) -> None:
    (work / "one").write_text("1")
    (work / "two").write_text("2")
    assert [c.argv for c in parse("Remove-Item one, two", Shell.POWERSHELL)] == [
        ("Remove-Item", "one,two")
    ]
    found = _planned("Remove-Item one , two", Shell.POWERSHELL, work)
    assert found == _paths(work / "one", work / "two")


# ---------------------------------------------------------------- quoted names


@pytest.mark.parametrize(
    ("text", "shell"),
    [
        ('rm -rf "app/[id]"', Shell.BASH),
        ("rm -rf app/\\[id\\]", Shell.BASH),
        ("Remove-Item -Recurse -LiteralPath 'app/[id]'", Shell.POWERSHELL),
        ("Remove-Item -Recurse -LiteralPath:app/[id]", Shell.POWERSHELL),
        ('rd /s /q "app/[id]"', Shell.CMD),
    ],
)
@pytest.mark.parametrize("sibling", [False, True])
def test_a_quoted_pattern_is_the_name_written(
    work: Path, text: str, shell: Shell, sibling: bool
) -> None:
    if sibling:
        (work / "app" / "i").mkdir()
    assert _planned(text, shell, work) == _paths(work / "app" / "[id]")
    assert _touched(text, shell, work) == _paths(work / "app" / "[id]")


def test_an_unquoted_pattern_still_matches(work: Path) -> None:
    (work / "app" / "i").mkdir()
    assert _planned("rm -rf app/[id]", Shell.BASH, work) == _paths(work / "app" / "i")
    # PowerShell reads a quoted -Path as a pattern too.
    text = "Remove-Item -Recurse 'app/[id]'"
    assert _planned(text, Shell.POWERSHELL, work) == _paths(work / "app" / "i")


def test_a_quoted_folder_with_an_unquoted_star(work: Path) -> None:
    (work / "app" / "i").mkdir()
    (work / "app" / "i" / "other").write_text("other")
    page = work / "app" / "[id]" / "page.tsx"
    assert _planned('rm "app/[id]"/*', Shell.BASH, work) == _paths(page)


@pytest.mark.parametrize(
    ("text", "shell"),
    [('rm "a,b"', Shell.BASH), ("rm a,b", Shell.BASH), ("Remove-Item 'a,b'", Shell.POWERSHELL)],
)
def test_a_comma_in_a_name_is_no_list(work: Path, text: str, shell: Shell) -> None:
    for name in ("a", "b", "a,b"):
        (work / name).write_text(name)
    assert _planned(text, shell, work) == _paths(work / "a,b")
    assert _touched(text, shell, work) == _paths(work / "a,b")


def test_bash_braces_are_each_name(work: Path) -> None:
    for name in ("a", "b"):
        (work / name).write_text(name)
    assert _planned("rm {a,b}", Shell.BASH, work) == _paths(work / "a", work / "b")
    assert check_command("rm -rf ~/{notes,.ssh}", Shell.BASH, _env(work)).verdict.value == "deny"


def test_guard_rm_takes_its_paths_as_written(
    work: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from prohori.cli import main

    (work / "app" / "i").mkdir()
    (work / "app" / "i" / "keep.txt").write_text("keep")
    monkeypatch.setattr(staging, "default_root", lambda: tmp_path / "state")
    target = str(work / "app" / "[id]")
    words = ["prohori", "guard", "rm", "--literal", "-r", "-f", target]
    monkeypatch.setattr(sys, "argv", words)
    with pytest.raises(SystemExit) as ended:
        main()
    assert ended.value.code == 0
    assert (work / "app" / "i" / "keep.txt").exists()
    assert not (work / "app" / "[id]").exists()


# ---------------------------------------------------------------- folders that became links


def _swap(folder: Path, elsewhere: Path) -> None:
    """``folder`` moves away and a link to ``elsewhere`` takes its place."""
    for left in reversed(range(20)):
        try:
            folder.rename(folder.with_name(folder.name + "-old"))
            break
        except PermissionError:  # a virus scanner may still look at the new file
            if not left:
                raise
            time.sleep(0.1)
    _link(elsewhere, folder)


@pytest.fixture
def elsewhere(tmp_path: Path) -> Path:
    folder = tmp_path / "elsewhere"
    folder.mkdir()
    (folder / "file.txt").write_text("newer, somebody's")
    return folder


@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("what", ["file", "folder"])
def test_a_rollback_never_writes_through_a_link(
    tmp_path: Path, elsewhere: Path, what: str, force: bool
) -> None:
    folder = tmp_path / "work" / "data"
    folder.mkdir(parents=True)
    (folder / "file.txt").write_text("old")
    store = SnapshotStore(tmp_path / "state")
    target = folder / "file.txt" if what == "file" else folder
    taken = store.take([Touch(TouchKind.FILE, str(target))])
    _swap(folder, elsewhere)
    done = store.rollback(taken.id, force=force)
    assert (elsewhere / "file.txt").read_text() == "newer, somebody's"
    assert all(o.result != "restored" for o in done.outcomes)


def test_a_rollback_never_removes_through_a_link(tmp_path: Path, elsewhere: Path) -> None:
    folder = tmp_path / "work" / "data"
    folder.mkdir(parents=True)
    store = SnapshotStore(tmp_path / "state")
    taken = store.take([Touch(TouchKind.FILE, str(folder / "file.txt"))])
    (folder / "file.txt").write_text("made by the agent")
    _swap(folder, elsewhere)
    done = store.rollback(taken.id, force=True)
    assert (elsewhere / "file.txt").exists()
    assert all(o.result != "restored" for o in done.outcomes)


def test_a_rollback_below_a_link_that_was_there_before_still_works(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "file.txt").write_text("old")
    link = tmp_path / "home"
    _link(real, link)
    store = SnapshotStore(tmp_path / "state")
    taken = store.take([Touch(TouchKind.FILE, str(link / "file.txt"))])
    (real / "file.txt").write_text("new")
    store.rollback(taken.id, force=True)
    assert (real / "file.txt").read_text() == "old"


def test_a_staged_restore_never_goes_through_a_link(tmp_path: Path, elsewhere: Path) -> None:
    folder = tmp_path / "work" / "data"
    folder.mkdir(parents=True)
    (folder / "gone.txt").write_text("staged")
    store = Store(tmp_path / "state")
    staged = store.stage([str(folder / "gone.txt")], recursive=False)
    _swap(folder, elsewhere)
    restored = store.restore(staged.id)
    assert restored.state == "staged"
    assert "link" in restored.items[0].error
    assert not (elsewhere / "gone.txt").exists()


# ---------------------------------------------------------------- permissions


@pytest.mark.skipif(sys.platform == "win32", reason="Windows files have no such bits")
def test_a_rollback_keeps_the_permissions(tmp_path: Path) -> None:
    folder = tmp_path / "work"
    folder.mkdir()
    for name, mode in (("run.sh", 0o755), ("key", 0o600)):
        (folder / name).write_text(name)
        (folder / name).chmod(mode)
    store = SnapshotStore(tmp_path / "state")
    taken = store.take(
        [Touch(TouchKind.FILE, str(folder / "run.sh")), Touch(TouchKind.FILE, str(folder / "key"))]
    )
    for name in ("run.sh", "key"):
        (folder / name).unlink()
    store.rollback(taken.id)
    assert stat.S_IMODE((folder / "run.sh").stat().st_mode) == 0o755
    assert stat.S_IMODE((folder / "key").stat().st_mode) == 0o600
