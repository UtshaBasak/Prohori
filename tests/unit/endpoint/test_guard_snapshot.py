# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Snapshots before agent changes and rollback round trips (step 49a).

Files and folders on a temporary folder, git state in a temporary repository (with the real
``git``), registry keys and environment variables on :class:`FakeRegistry`: no test here reads
or changes the real registry (``tests_live`` has the real round trip, on CI runners only).
"""

import json
import os
import shutil
import subprocess
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.guard import Environment, staging
from prohori.endpoint.guard.decide import FileCounter
from prohori.endpoint.guard.hook import Context, after_content, answer
from prohori.endpoint.guard.paths import native_path
from prohori.endpoint.guard.registry import (
    REG_BINARY,
    REG_DWORD,
    REG_EXPAND_SZ,
    REG_MULTI_SZ,
    REG_SZ,
    FakeRegistry,
    Value,
    decode,
    encode,
    parse_key,
)
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS, GuardSettings
from prohori.endpoint.guard.snapshot import (
    Limits,
    Snapshot,
    SnapshotError,
    SnapshotStore,
    diff_counts,
    sha256_bytes,
    unified_diff,
)
from prohori.endpoint.guard.touches import Touch, TouchKind

SESSION = "session-49a"
GIT = shutil.which("git")


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        self.now += timedelta(seconds=1)  # every snapshot gets its own time
        return self.now


@pytest.fixture
def registry() -> FakeRegistry:
    return FakeRegistry()


@pytest.fixture
def store(tmp_path: Path, registry: FakeRegistry) -> SnapshotStore:
    return SnapshotStore(tmp_path / "state", registry=registry, clock=Clock())


#: The records the hook sent in the current test.
SENT: list[dict[str, Any]] = []


@pytest.fixture(autouse=True)
def _no_records_yet() -> None:
    SENT.clear()


def _send(record: Mapping[str, Any]) -> bool:
    SENT.append(dict(record))
    return True


def _ctx(cwd: Path, store: SnapshotStore, **settings: Any) -> Context:
    env = Environment.from_os(cwd=str(cwd))
    chosen = GuardSettings(**settings) if settings else DEFAULT_SETTINGS
    limit = chosen.bulk_delete_files
    return Context(
        env,
        settings=chosen,
        counter=FileCounter(limit, lambda path: staging.count_files(path, limit)),
        snapshots=store,
        report=_send,
    )


def _payload(tool: str, cwd: Path, **tool_input: Any) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": SESSION,
        "cwd": str(cwd),
        "permission_mode": "default",
        "tool_name": tool,
        "tool_input": tool_input,
    }


def _only(store: SnapshotStore) -> Snapshot:
    found = store.snapshots()
    assert len(found) == 1, [s.id for s in found]
    return found[0]


def _shell() -> str:
    return "PowerShell" if os.name == "nt" else "Bash"


# ---------------------------------------------------------------- file tools


def test_write_round_trip_and_the_rollback_of_the_rollback(
    tmp_path: Path, store: SnapshotStore
) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    target = project / "app.py"
    target.write_bytes(b"print('one')\n")
    ctx = _ctx(project, store)

    result = answer(
        _payload("Write", project, file_path=str(target), content="print('two')\n"), ctx
    )

    assert result is None  # no objection: the snapshot is taken quietly
    snapshot = _only(store)
    item = snapshot.items[0]
    assert item.kept
    assert item.data["sha256"] == sha256_bytes(b"print('one')\n")
    assert item.data["after_sha256"] == sha256_bytes(b"print('two')\n")
    assert (item.data["added"], item.data["removed"]) == (1, 1)
    record = SENT[0]
    assert record["snapshot"] == snapshot.id
    assert record["items"][0]["after"] == item.data["after_sha256"]
    assert record["items"][0]["diff_sha256"] == item.data["diff_sha256"]

    target.write_bytes(b"print('two')\n")  # the tool runs
    assert store.status(snapshot.id)[0].state == "as recorded"

    done = store.rollback(snapshot.id)
    assert [o.result for o in done.outcomes] == ["restored"]
    assert target.read_text(encoding="utf-8") == "print('one')\n"
    assert store.status(snapshot.id)[0].state == "as before"
    assert done.undo_id is not None

    again = store.rollback(done.undo_id)  # roll the rollback back
    assert [o.result for o in again.outcomes] == ["restored"]
    assert target.read_text(encoding="utf-8") == "print('two')\n"
    assert len(store.get(snapshot.id).rollbacks) == 1


def test_a_new_file_is_removed_by_rollback(tmp_path: Path, store: SnapshotStore) -> None:
    target = tmp_path / "new.txt"
    answer(_payload("Write", tmp_path, file_path=str(target), content="hi"), _ctx(tmp_path, store))
    snapshot = _only(store)
    assert snapshot.items[0].data["type"] == "missing"
    target.write_bytes(b"hi")
    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "restored"
    assert not target.exists()
    assert store.rollback(snapshot.id).outcomes[0].result == "unchanged"


def test_a_file_changed_after_the_agent_is_not_overwritten_unless_forced(
    tmp_path: Path, store: SnapshotStore
) -> None:
    target = tmp_path / "notes.md"
    target.write_bytes(b"mine\n")
    answer(
        _payload("Write", tmp_path, file_path=str(target), content="agent\n"),
        _ctx(tmp_path, store),
    )
    snapshot = _only(store)
    target.write_bytes(b"agent\nand my later edit\n")

    refused = store.rollback(snapshot.id)
    assert [o.result for o in refused.outcomes] == ["conflict"]
    assert refused.undo_id is None
    assert target.read_text(encoding="utf-8") == "agent\nand my later edit\n"

    forced = store.rollback(snapshot.id, force=True)
    assert [o.result for o in forced.outcomes] == ["restored"]
    assert target.read_text(encoding="utf-8") == "mine\n"
    assert forced.undo_id is not None
    kept = store.get(forced.undo_id).items[0]
    assert kept.data["sha256"] == sha256_bytes(b"agent\nand my later edit\n")


def test_edit_and_multiedit_after_states(tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    target.write_bytes(b"alpha\r\nbeta\r\nbeta\r\n")
    path = target.read_bytes()
    edit = {"old_string": "alpha\nbeta", "new_string": "ALPHA\nBETA"}
    assert after_content("Edit", edit, path) == b"ALPHA\r\nBETA\r\nbeta\r\n"
    ambiguous = {"old_string": "beta", "new_string": "x"}
    assert after_content("Edit", ambiguous, path) is None  # the tool would refuse
    assert after_content("Edit", {**ambiguous, "replace_all": True}, path) == b"alpha\r\nx\r\nx\r\n"
    edits = [
        {"old_string": "alpha", "new_string": "a"},
        {"old_string": "a\r\nbeta", "new_string": "z"},
    ]
    assert after_content("MultiEdit", {"edits": edits}, path) == b"z\r\nbeta\r\n"
    assert after_content("Edit", {"old_string": "", "new_string": "new"}, None) == (b"new")
    assert after_content("Edit", {"old_string": "zzz", "new_string": "y"}, path) is None
    assert after_content("NotebookEdit", {"new_source": "x"}, path) is None
    assert after_content("Write", {"content": 3}, path) is None
    assert after_content("MultiEdit", {"edits": "no"}, path) is None
    assert after_content("Edit", {"old_string": 1, "new_string": "y"}, path) is None


def test_edit_records_the_diff(tmp_path: Path, store: SnapshotStore) -> None:
    target = tmp_path / "f.py"
    target.write_bytes(b"x = 1\ny = 2\n")
    payload = _payload(
        "Edit", tmp_path, file_path=str(target), old_string="y = 2", new_string="y = 3"
    )
    answer(payload, _ctx(tmp_path, store))
    snapshot = _only(store)
    item = snapshot.items[0]
    diff = (store.folder(snapshot.id) / item.data["diff"]).read_text(encoding="utf-8")
    assert "-y = 2" in diff
    assert "+y = 3" in diff
    assert sha256_bytes(diff.encode()) == item.data["diff_sha256"]


def test_diffs() -> None:
    diff = unified_diff(b"a\nb\n", b"a\nc", "f")
    assert diff is not None
    assert diff_counts(diff) == (1, 1)
    assert diff.endswith("\n")
    assert unified_diff(None, b"new\n", "f") is not None
    assert unified_diff(b"\0binary", b"x", "f") is None
    assert unified_diff(b"\xff\xfe", b"x", "f") is None


# ---------------------------------------------------------------- shell commands


def test_a_deleted_folder_comes_back(tmp_path: Path, store: SnapshotStore) -> None:
    project = tmp_path / "proj"
    (project / "docs" / "deep").mkdir(parents=True)
    (project / "docs" / "a.md").write_bytes(b"A")
    (project / "docs" / "deep" / "b.md").write_bytes(b"B")
    (project / "docs" / "empty").mkdir()
    command = "Remove-Item -Recurse docs" if os.name == "nt" else "rm -r docs"
    answer(_payload(_shell(), project, command=command), _ctx(project, store))
    snapshot = _only(store)
    assert snapshot.items[0].data["type"] == "folder"
    shutil.rmtree(project / "docs")

    assert store.status(snapshot.id)[0].state == "changed"
    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "restored"
    assert (project / "docs" / "deep" / "b.md").read_text(encoding="utf-8") == "B"
    assert (project / "docs" / "empty").is_dir()
    assert store.status(snapshot.id)[0].state == "as before"


def test_a_redirection_and_a_copy_are_snapshotted(tmp_path: Path, store: SnapshotStore) -> None:
    (tmp_path / "out.txt").write_bytes(b"old")
    answer(_payload("Bash", tmp_path, command="echo new > out.txt"), _ctx(tmp_path, store))
    snapshot = _only(store)
    assert [Path(i.target).name for i in snapshot.items] == ["out.txt"]
    assert snapshot.summary == "echo new > out.txt"


def test_what_cannot_be_known_is_listed_not_asked(tmp_path: Path, store: SnapshotStore) -> None:
    ctx = _ctx(tmp_path, store)
    result = answer(_payload("Bash", tmp_path, command='echo x > "$(mktemp)"; ls'), ctx)
    assert result is None
    assert store.snapshots() == []  # nothing that could be named


def test_too_large_is_asked_about(tmp_path: Path, store: SnapshotStore) -> None:
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 4096)
    ctx = _ctx(tmp_path, store, snapshot_file_bytes=1024)
    result = answer(_payload("Write", tmp_path, file_path=str(big), content="y"), ctx)
    assert result is not None
    out = result["hookSpecificOutput"]
    assert out["permissionDecision"] == "ask"
    assert "[no-snapshot]" in out["permissionDecisionReason"]
    assert _only(store).items[0].asks


def test_a_change_whose_copies_are_too_large_together(tmp_path: Path, store: SnapshotStore) -> None:
    for name in ("a", "b"):
        (tmp_path / name).write_bytes(b"x" * 600)
    limits = Limits(file_bytes=1000, action_bytes=1000)
    touches = [Touch(TouchKind.FILE, str(tmp_path / n)) for n in ("a", "b")]
    snapshot = store.take(touches, limits=limits)
    assert [i.kept for i in snapshot.items] == [True, False]
    assert "more than" in snapshot.items[1].reason


def test_folders_too_big_rebuildable_or_with_too_many_files(
    tmp_path: Path, store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    from prohori.endpoint.guard import snapshot as module

    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_bytes(b"x")
    many = tmp_path / "many"
    many.mkdir()
    for index in range(4):
        (many / f"{index}.txt").write_bytes(b"x")
    big = tmp_path / "big"
    big.mkdir()
    (big / "huge.bin").write_bytes(b"x" * 2000)
    monkeypatch.setattr(module, "MAX_FOLDER_FILES", 3)
    snapshot = store.take(
        [Touch(TouchKind.FILE, str(tmp_path / n)) for n in ("node_modules", "many", "big")],
        limits=Limits(file_bytes=1000, action_bytes=10_000),
    )
    rebuildable, too_many, too_big = snapshot.items
    assert (rebuildable.kept, rebuildable.asks) == (False, False)
    assert (too_many.kept, too_many.asks) == (False, True)
    assert (too_big.kept, too_big.asks) == (False, True)
    assert store.status(snapshot.id)[0].state == "not kept"


def test_links_are_left_alone(tmp_path: Path, store: SnapshotStore) -> None:
    real = tmp_path / "real.txt"
    real.write_bytes(b"r")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    item = store.take([Touch(TouchKind.FILE, str(link))]).items[0]
    assert (item.kept, item.asks) == (False, False)


def test_a_staged_delete_is_not_copied_as_well(tmp_path: Path, store: SnapshotStore) -> None:
    project = tmp_path / "proj"
    data = project / "data"
    data.mkdir(parents=True)
    for index in range(120):  # over the bulk limit: asked about, and staged
        (data / f"{index}.txt").write_bytes(b"x")
    command = "Remove-Item -Recurse data" if os.name == "nt" else "rm -r data"
    result = answer(_payload(_shell(), project, command=command), _ctx(project, store))
    assert result is not None
    assert "updatedInput" in result["hookSpecificOutput"]
    assert store.snapshots() == []


def test_a_refused_call_is_recorded_but_not_snapshotted(
    tmp_path: Path, store: SnapshotStore
) -> None:
    ctx = _ctx(tmp_path, store)
    result = answer(_payload("Bash", tmp_path, command="git push --force origin main"), ctx)
    assert result is not None
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert store.snapshots() == []
    record = SENT[0]
    assert record["verdict"] == "deny"
    assert record["programs"] == ["git"]
    assert record["command_sha256"] == sha256_bytes(b"git push --force origin main")
    assert "history-rewrite" in record["checks"]


def test_a_read_sends_nothing(tmp_path: Path, store: SnapshotStore) -> None:
    ctx = _ctx(tmp_path, store)
    assert answer(_payload("Read", tmp_path, file_path=str(tmp_path / "x")), ctx) is None
    assert SENT == []


def test_a_snapshot_that_cannot_be_written_is_asked_about(
    tmp_path: Path, store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(store, "take", broken)
    target = tmp_path / "f.txt"
    result = answer(
        _payload("Write", tmp_path, file_path=str(target), content="x"), _ctx(tmp_path, store)
    )
    assert result is not None
    assert "could not keep a copy" in result["hookSpecificOutput"]["permissionDecisionReason"]


# ---------------------------------------------------------------- the store


def test_damaged_copies_are_refused(tmp_path: Path, store: SnapshotStore) -> None:
    target = tmp_path / "f.txt"
    target.write_bytes(b"one")
    snapshot = store.take([Touch(TouchKind.FILE, str(target))])
    blob = store.folder(snapshot.id) / "blobs" / snapshot.items[0].data["sha256"]
    blob.write_bytes(b"tampered")
    target.write_bytes(b"two")
    assert store.status(snapshot.id)[0].state == "cannot compare"
    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "failed"
    assert "damaged" in done.outcomes[0].detail
    assert target.read_text(encoding="utf-8") == "two"


def test_ids_and_manifests(store: SnapshotStore) -> None:
    with pytest.raises(SnapshotError, match="not a snapshot id"):
        store.get("../../etc")
    with pytest.raises(SnapshotError, match="no snapshot"):
        store.get("20261212T090000Z-abcdef")
    folder = store.folder("20261212T090000Z-abcdef")
    folder.mkdir(parents=True)
    (folder / "manifest.json").write_bytes(b"{")
    with pytest.raises(SnapshotError, match="cannot be read"):
        store.get("20261212T090000Z-abcdef")
    (folder / "manifest.json").write_text(json.dumps({"format": "other"}), encoding="utf-8")
    with pytest.raises(SnapshotError, match="not a Prohori snapshot"):
        store.get("20261212T090000Z-abcdef")
    assert store.snapshots() == []


def test_pruning_by_age_and_size(tmp_path: Path, store: SnapshotStore) -> None:
    files = []
    for index in range(4):
        file = tmp_path / f"{index}.txt"
        file.write_bytes(bytes([65 + index]) * 100)
        files.append(file)
    taken = [store.take([Touch(TouchKind.FILE, str(f))]) for f in files]
    assert [s.bytes for s in taken] == [100] * 4
    assert store.prune(keep_days=14, total_bytes=250, keep=[taken[0].id]) == [
        taken[1].id,
        taken[2].id,
    ]
    assert store.clock is not None
    store.clock.now += timedelta(days=30)  # type: ignore[attr-defined]
    assert store.prune(keep_days=14, total_bytes=10**9) == [taken[0].id, taken[3].id]
    assert store.snapshots() == []


def test_pruning_now_and_then(tmp_path: Path, store: SnapshotStore) -> None:
    settings = GuardSettings(snapshot_total_bytes=0)
    file = tmp_path / "f"
    file.write_bytes(b"x")
    first = store.take([Touch(TouchKind.FILE, str(file))])
    store.prune_now_and_then(settings)
    assert store.snapshots() == []
    store.take([Touch(TouchKind.FILE, str(file))])
    store.prune_now_and_then(settings)  # pruned less than an hour ago: not again
    assert len(store.snapshots()) == 1
    assert first.id not in [s.id for s in store.snapshots()]


def test_native_path_keeps_the_letter_case_on_disk(tmp_path: Path) -> None:
    folder = tmp_path / "MixedCase"
    folder.mkdir()
    (folder / "File.TXT").write_bytes(b"x")
    lowered = str(folder / "File.TXT").lower() if os.name == "nt" else str(folder / "File.TXT")
    assert native_path(lowered).endswith(str(Path("MixedCase") / "File.TXT"))
    missing = str(folder / "nope" / "x.txt").lower() if os.name == "nt" else str(folder / "x")
    assert native_path(missing).lower() == missing.lower()


# ---------------------------------------------------------------- registry and environment


def test_registry_key_round_trip(
    tmp_path: Path, store: SnapshotStore, registry: FakeRegistry
) -> None:
    key = "HKEY_CURRENT_USER\\Software\\ProhoriTest"
    registry.set_value(key, "Mode", Value(REG_SZ, "safe"))
    registry.set_value(key, "Count", Value(REG_DWORD, 3))
    registry.set_value(key + "\\Sub", "Blob", Value(REG_BINARY, b"\x00\x01"))
    registry.set_value(key + "\\Sub", "List", Value(REG_MULTI_SZ, ["a", "b"]))
    command = "reg add HKCU\\Software\\ProhoriTest /v Mode /d unsafe /f"
    answer(_payload("PowerShell", tmp_path, command=command), _ctx(tmp_path, store))
    snapshot = _only(store)
    assert snapshot.items[0].kind == "registry"
    assert snapshot.items[0].target == key

    registry.set_value(key, "Mode", Value(REG_SZ, "unsafe"))
    registry.delete_value(key, "Count")
    registry.set_value(key, "Extra", Value(REG_SZ, "new"))
    registry.set_value(key + "\\Added\\Deeper", "X", Value(REG_SZ, "1"))
    registry.delete_value(key + "\\Sub", "Blob")
    lines = store.status(snapshot.id)[0].lines
    assert "changed value: Mode" in lines
    assert "missing value: Count" in lines
    assert "new value: Extra" in lines
    assert "new subkey: Added" in lines

    assert store.rollback(snapshot.id).outcomes[0].result == "restored"
    assert registry.values(key) == {"Mode": Value(REG_SZ, "safe"), "Count": Value(REG_DWORD, 3)}
    assert registry.values(key + "\\Sub") == {
        "Blob": Value(REG_BINARY, b"\x00\x01"),
        "List": Value(REG_MULTI_SZ, ["a", "b"]),
    }
    assert registry.subkeys(key) == ["Sub"]
    assert store.status(snapshot.id)[0].state == "as before"
    assert store.rollback(snapshot.id).outcomes[0].result == "unchanged"


def test_a_registry_key_the_agent_created_is_removed(
    tmp_path: Path, store: SnapshotStore, registry: FakeRegistry
) -> None:
    command = (
        r"New-Item -Path HKCU:\Software\Made -Force; "
        r"Set-ItemProperty HKCU:\Software\Made -Name a -Value 1"
    )
    answer(_payload("PowerShell", tmp_path, command=command), _ctx(tmp_path, store))
    snapshot = _only(store)
    assert [i.target for i in snapshot.items] == ["HKEY_CURRENT_USER\\Software\\Made"]
    registry.set_value("HKEY_CURRENT_USER\\Software\\Made\\Sub", "a", Value(REG_SZ, "1"))
    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "restored"
    assert registry.values("HKEY_CURRENT_USER\\Software\\Made") is None


@pytest.mark.parametrize(
    ("command", "shell", "scope"),
    [
        ("setx PROHORI_TEST changed", "PowerShell", "user"),
        (
            "[Environment]::SetEnvironmentVariable('PROHORI_TEST', 'changed', 'User')",
            "PowerShell",
            "user",
        ),
        ("setx PROHORI_TEST changed /M", "PowerShell", "machine"),
    ],
)
def test_environment_variable_round_trip(
    tmp_path: Path,
    store: SnapshotStore,
    registry: FakeRegistry,
    command: str,
    shell: str,
    scope: str,
) -> None:
    from prohori.endpoint.guard.registry import ENVIRONMENT_KEYS

    key = ENVIRONMENT_KEYS[scope]
    registry.set_value(key, "Prohori_Test", Value(REG_EXPAND_SZ, "%USERPROFILE%\\old"))
    answer(_payload(shell, tmp_path, command=command), _ctx(tmp_path, store))
    snapshot = _only(store)
    assert snapshot.items[0].target == f"{scope}:PROHORI_TEST"
    registry.set_value(key, "Prohori_Test", Value(REG_SZ, "changed"))
    assert store.status(snapshot.id)[0].state == "changed"
    assert store.rollback(snapshot.id).outcomes[0].result == "restored"
    assert registry.values(key) == {"Prohori_Test": Value(REG_EXPAND_SZ, "%USERPROFILE%\\old")}
    assert store.rollback(snapshot.id).outcomes[0].result == "unchanged"


def test_an_environment_variable_the_agent_created_is_removed(
    tmp_path: Path, store: SnapshotStore, registry: FakeRegistry
) -> None:
    answer(_payload("PowerShell", tmp_path, command="setx NEWVAR 1"), _ctx(tmp_path, store))
    snapshot = _only(store)
    registry.set_value("HKEY_CURRENT_USER\\Environment", "NEWVAR", Value(REG_SZ, "1"))
    assert store.rollback(snapshot.id).outcomes[0].detail.startswith("removed")
    assert registry.values("HKEY_CURRENT_USER\\Environment") == {}
    assert store.rollback(snapshot.id).outcomes[0].result == "unchanged"


def test_without_a_registry_nothing_is_kept_and_nothing_is_asked(tmp_path: Path) -> None:
    store = SnapshotStore(tmp_path / "state", registry=None)
    snapshot = store.take(
        [
            Touch(TouchKind.REGISTRY, "HKEY_CURRENT_USER\\Software\\X"),
            Touch(TouchKind.ENVIRONMENT, "user:X"),
        ]
    )
    assert [(i.kept, i.asks) for i in snapshot.items] == [(False, False), (False, False)]


def test_registry_names_and_values() -> None:
    assert parse_key("HKCU:\\Software\\App\\") == "HKEY_CURRENT_USER\\Software\\App"
    assert parse_key("Registry::HKEY_LOCAL_MACHINE\\SOFTWARE") == "HKEY_LOCAL_MACHINE\\SOFTWARE"
    assert parse_key("Microsoft.PowerShell.Core\\Registry::hku\\S-1") == "HKEY_USERS\\S-1"
    assert parse_key("'HKCR/.txt'") == "HKEY_CLASSES_ROOT\\.txt"
    assert parse_key("C:\\Windows") is None
    assert parse_key("Env:PATH") is None
    assert decode(REG_BINARY, encode(REG_BINARY, b"\x00\xff")) == b"\x00\xff"
    assert decode(REG_MULTI_SZ, encode(REG_MULTI_SZ, ["a"])) == ["a"]
    assert encode(REG_DWORD, 5) == 5


def test_fake_registry() -> None:
    registry = FakeRegistry()
    registry.create_key("HKEY_CURRENT_USER\\A\\B")
    assert registry.subkeys("HKEY_CURRENT_USER") == ["A"]
    with pytest.raises(OSError, match="subkeys"):
        registry.delete_key("HKEY_CURRENT_USER\\A")
    registry.delete_key("hkey_current_user\\a\\b")
    registry.delete_key("HKEY_CURRENT_USER\\Missing")
    registry.delete_value("HKEY_CURRENT_USER\\Missing", "x")
    assert registry.values("HKEY_CURRENT_USER\\A") == {}


# ---------------------------------------------------------------- git


def _git(repo: Path, *args: str) -> str:
    assert GIT is not None
    result = subprocess.run(  # noqa: S603 - test helper, fixed program
        [GIT, "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        },
    )
    return result.stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    if GIT is None:
        pytest.skip("git is not installed")
    folder = tmp_path / "repo"
    folder.mkdir()
    _git(folder, "init", "-q", "-b", "main")
    _git(folder, "config", "commit.gpgsign", "false")
    (folder / "a.txt").write_bytes(b"one\n")
    _git(folder, "add", "a.txt")
    _git(folder, "commit", "-q", "-m", "one")
    _git(folder, "tag", "v1")
    _git(folder, "pack-refs", "--all")
    return folder


def test_git_round_trip(repo: Path, store: SnapshotStore) -> None:
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "b.txt").write_bytes(b"staged\n")
    _git(repo, "add", "b.txt")
    answer(_payload("Bash", repo, command="git commit -m two"), _ctx(repo, store))
    snapshot = _only(store)
    item = snapshot.items[0]
    assert item.kind == "git"
    assert item.data["refs"]["refs/heads/main"] == first
    assert item.data["refs"]["refs/tags/v1"] == first
    assert item.data["head"] == "ref: refs/heads/main"

    _git(repo, "commit", "-q", "-m", "two")
    _git(repo, "branch", "extra")
    _git(repo, "checkout", "-q", "--detach")
    assert any("refs/heads/main" in line for line in store.status(snapshot.id)[0].lines)

    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "restored", done.outcomes
    assert _git(repo, "rev-parse", "main") == first
    assert _git(repo, "symbolic-ref", "HEAD") == "refs/heads/main"
    assert "extra" not in _git(repo, "branch", "--list")
    assert _git(repo, "diff", "--cached", "--name-only") == "b.txt"  # the index is back
    assert store.status(snapshot.id)[0].state == "as before"


def test_git_reset_hard_with_c_is_undone(repo: Path, store: SnapshotStore, tmp_path: Path) -> None:
    (repo / "a.txt").write_bytes(b"two\n")
    _git(repo, "commit", "-q", "-am", "two")
    second = _git(repo, "rev-parse", "HEAD")
    command = f"git -C {repo.name} reset --hard HEAD~1"
    result = answer(_payload("Bash", tmp_path, command=command), _ctx(tmp_path, store))
    assert result is not None  # git reset --hard is asked about
    snapshot = _only(store)
    _git(repo, "reset", "-q", "--hard", "HEAD~1")
    store.rollback(snapshot.id)
    assert _git(repo, "rev-parse", "HEAD") == second


def test_git_rollback_refuses_when_the_commit_is_gone(repo: Path, store: SnapshotStore) -> None:
    answer(_payload("Bash", repo, command="git commit --amend -m x"), _ctx(repo, store))
    snapshot = _only(store)
    manifest = store.folder(snapshot.id) / "manifest.json"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["items"][0]["data"]["refs"]["refs/heads/main"] = "0" * 40
    manifest.write_text(json.dumps(data), encoding="utf-8")
    done = store.rollback(snapshot.id)
    assert done.outcomes[0].result == "failed"
    assert "no longer in the repository" in done.outcomes[0].detail


def test_outside_a_repository_git_is_not_kept(tmp_path: Path, store: SnapshotStore) -> None:
    lonely = tmp_path / "lonely"
    lonely.mkdir()
    if (
        GIT is not None
        and subprocess.run(  # noqa: S603
            [GIT, "-C", str(lonely), "rev-parse"], capture_output=True, check=False
        ).returncode
        == 0
    ):
        pytest.skip("the temporary folder is inside a git repository")
    item = store.take([Touch(TouchKind.GIT, str(lonely))]).items[0]
    assert (item.kept, item.asks) == (False, False)


def test_a_bom_file_edit(tmp_path: Path) -> None:
    target = tmp_path / "bom.txt"
    target.write_bytes(b"\xef\xbb\xbfalpha\nbeta\n")
    edit = {"old_string": "alpha", "new_string": "ALPHA"}
    # what the file tools write: the byte-order mark stays
    assert after_content("Edit", edit, target.read_bytes()) == b"\xef\xbb\xbfALPHA\nbeta\n"


def test_a_rollback_whose_own_copy_cannot_be_kept_skips_that_item(
    tmp_path: Path, store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    from prohori.endpoint.guard import snapshot as module

    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "a.md").write_bytes(b"A")
    snapshot = store.take([Touch(TouchKind.FILE, str(folder))])
    (folder / "a.md").write_bytes(b"changed")
    for index in range(5):
        (folder / f"new-{index}.md").write_bytes(b"x")
    monkeypatch.setattr(module, "MAX_FOLDER_FILES", 3)  # now too many to keep first

    done = store.rollback(snapshot.id)
    assert [o.result for o in done.outcomes] == ["skipped"]
    assert "--force" in done.outcomes[0].detail
    assert (folder / "a.md").read_bytes() == b"changed"
    forced = store.rollback(snapshot.id, force=True)
    assert [o.result for o in forced.outcomes] == ["restored"]
    assert (folder / "a.md").read_bytes() == b"A"


def test_a_rollback_that_cannot_write_its_own_snapshot(
    tmp_path: Path, store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "f.txt"
    target.write_bytes(b"one")
    snapshot = store.take([Touch(TouchKind.FILE, str(target))])

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store, "take", broken)
    with pytest.raises(SnapshotError, match="cannot keep a copy"):
        store.rollback(snapshot.id)


def test_unsupported_repositories_are_not_asked_about(repo: Path, store: SnapshotStore) -> None:
    (repo / ".git" / "reftable").mkdir()
    item = store.take([Touch(TouchKind.GIT, str(repo))]).items[0]
    assert (item.kept, item.asks) == (False, False)
    assert "reftable" in item.reason


def test_a_large_snapshot_prunes_at_once(tmp_path: Path, store: SnapshotStore) -> None:
    settings = GuardSettings(snapshot_total_bytes=1000)
    first = tmp_path / "first"
    first.write_bytes(b"x" * 600)
    old = store.take([Touch(TouchKind.FILE, str(first))])
    store.prune_now_and_then(settings, keep=[old.id])  # stamps the time
    second = tmp_path / "second"
    second.write_bytes(b"y" * 600)
    new = store.take([Touch(TouchKind.FILE, str(second))])
    store.prune_now_and_then(settings, keep=[new.id], added=new.bytes)
    assert [s.id for s in store.snapshots()] == [new.id]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes in folders are POSIX only")
def test_pipes_and_devices_are_not_opened(tmp_path: Path, store: SnapshotStore) -> None:
    fifo = tmp_path / "fifo"
    mkfifo = getattr(os, "mkfifo")  # noqa: B009 - POSIX only, so mypy on Windows accepts it
    mkfifo(fifo)
    item = store.take([Touch(TouchKind.FILE, str(fifo))]).items[0]
    assert (item.kept, item.asks) == (False, False)
    folder = tmp_path / "with-fifo"
    folder.mkdir()
    mkfifo(folder / "inner")
    (folder / "plain").write_bytes(b"p")
    kept = store.take([Touch(TouchKind.FILE, str(folder))]).items[0]
    assert [e["path"] for e in kept.data["entries"]] == ["plain"]


def test_an_ask_refused_for_a_session_without_prompts_is_recorded_as_refused(
    tmp_path: Path, store: SnapshotStore
) -> None:
    payload = _payload("Bash", tmp_path, command="git push origin main")
    payload["permission_mode"] = "bypassPermissions"
    result = answer(payload, _ctx(tmp_path, store))
    assert result is not None
    assert result["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert SENT[0]["verdict"] == "deny"
