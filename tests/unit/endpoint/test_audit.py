# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The tamper-evident audit log: writing, tampering at every position, crashes, rotation."""

import base64
import importlib
import json
import os
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint import moving
from prohori.endpoint.audit import (
    CURRENT,
    HEAD,
    AuditError,
    AuditLockedError,
    AuditLog,
    KeyringKeyStore,
    KeyStoreError,
    MemoryKeyStore,
    key_id,
    log_files,
    read_records,
    verify,
)
from prohori.endpoint.audit import keys as keys_module
from prohori.endpoint.audit import log as log_module
from prohori.endpoint.os import FakeOS
from tests.conftest import MemoryKeyring

verify_module: Any = importlib.import_module("prohori.endpoint.audit.verify")
KEY = MemoryKeyStore(b"k" * 32)


def _write(
    directory: Path,
    notes: int,
    *,
    every: int = 5,
    max_bytes: int = 16 * 1024 * 1024,
    copy_dir: Path | None = None,
) -> int:
    """A log with ``notes`` note records; returns the last seq (after the closing checkpoint)."""
    machine = FakeOS()
    with AuditLog(
        directory,
        clock=machine.now,
        keys=KEY,
        checkpoint_every=every,
        max_bytes=max_bytes,
        copy_dir=copy_dir,
        fsync=False,  # speed; the crash tests keep fsync on
    ) as log:
        for index in range(notes):
            machine.advance(1)
            log.append("note", {"index": index})
    return log.seq


def _lines(directory: Path) -> list[bytes]:
    return (directory / CURRENT).read_bytes().split(b"\n")[:-1]


def _put(directory: Path, lines: list[bytes]) -> None:
    (directory / CURRENT).write_bytes(b"".join(line + b"\n" for line in lines))


def test_a_fresh_log_verifies(tmp_path: Path) -> None:
    last = _write(tmp_path, 12)
    report = verify(tmp_path, key=KEY.get())
    assert report.ok, report.problems
    assert report.records == last
    assert report.checkpoints >= 3
    assert report.checkpoints_verified == report.checkpoints
    assert report.warnings == []
    first = json.loads(_lines(tmp_path)[0])
    assert first["kind"] == "open"
    assert first["prev"] == "0" * 64


def test_without_a_key_only_the_chain_is_checked(tmp_path: Path) -> None:
    _write(tmp_path, 3)
    report = verify(tmp_path)
    assert report.ok
    assert report.checkpoints_verified == 0
    assert any("no key" in w for w in report.warnings)


#: A line and a paragraph separator, NEL, newline, carriage return and a quote.
AWKWARD = "a" + chr(0x2028) + "b" + chr(0x2029) + "c" + chr(0x85) + 'd\ne\r"f'


def test_records_stay_one_line_whatever_the_data(tmp_path: Path) -> None:
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now, keys=KEY) as log:
        log.append("note", {"command": AWKWARD})
    data = (tmp_path / CURRENT).read_bytes()
    assert data.isascii()
    assert verify(tmp_path, key=KEY.get()).ok
    record = json.loads(_lines(tmp_path)[1])
    assert record["data"]["command"] == AWKWARD


def test_unknown_kinds_and_huge_records_are_refused(tmp_path: Path) -> None:
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now) as log:
        with pytest.raises(ValueError, match="unknown audit record kind"):
            log.append("gossip", {})
        with pytest.raises(AuditError, match="limited"):
            log.append("note", {"x": "y" * 70_000})
    assert verify(tmp_path).ok


# ---------------------------------------------------------------- tampering at every position

LAST = 14  # open, 10 notes, 3 checkpoints with every=5... computed below


@pytest.fixture(scope="module")
def pristine(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, int]:
    directory = tmp_path_factory.mktemp("pristine")
    return directory, _write(directory, 10)


def _copy(pristine: tuple[Path, int], target: Path) -> int:
    source, last = pristine
    for name in (CURRENT, HEAD):
        (target / name).write_bytes((source / name).read_bytes())
    return last


def _problem(directory: Path) -> tuple[int | None, int | None, int | None]:
    report = verify(directory)  # chain semantics; signatures are tested separately
    assert not report.ok
    problem = report.problems[0]
    return problem.seq, problem.last_good, problem.line


def test_deleting_any_record_is_reported_where_it_was(
    pristine: tuple[Path, int], tmp_path: Path
) -> None:
    last = _copy(pristine, tmp_path)
    original = _lines(tmp_path)
    assert len(original) == last
    for seq in range(1, last + 1):
        lines = original[: seq - 1] + original[seq:]
        _put(tmp_path, lines)
        if seq < last:
            assert _problem(tmp_path) == (seq, seq - 1, seq), seq
        else:
            assert _problem(tmp_path)[:2] == (last, last - 1)


def _edit(line: bytes) -> bytes:
    record = json.loads(line)
    record["time"] = record["time"].replace("2026", "2025")
    return log_module.encode(record)


def test_editing_any_record_is_reported_at_the_next_link(
    pristine: tuple[Path, int], tmp_path: Path
) -> None:
    last = _copy(pristine, tmp_path)
    original = _lines(tmp_path)
    for seq in range(1, last + 1):
        lines = list(original)
        lines[seq - 1] = _edit(lines[seq - 1])
        _put(tmp_path, lines)
        if seq < last:
            assert _problem(tmp_path) == (seq + 1, seq, seq + 1), seq
        else:  # the last record has no successor: the signed head catches it
            assert _problem(tmp_path)[:2] == (last, last - 1)


def test_swapping_any_two_neighbours_is_reported(
    pristine: tuple[Path, int], tmp_path: Path
) -> None:
    last = _copy(pristine, tmp_path)
    original = _lines(tmp_path)
    for seq in range(1, last):
        lines = list(original)
        lines[seq - 1], lines[seq] = lines[seq], lines[seq - 1]
        _put(tmp_path, lines)
        assert _problem(tmp_path) == (seq, seq - 1, seq), seq


def test_cutting_off_the_end_is_reported(pristine: tuple[Path, int], tmp_path: Path) -> None:
    last = _copy(pristine, tmp_path)
    original = _lines(tmp_path)
    for keep in range(1, last):
        _put(tmp_path, original[:keep])
        assert _problem(tmp_path)[:2] == (keep + 1, keep), keep


def test_an_edited_checkpoint_fails_its_signature(
    pristine: tuple[Path, int], tmp_path: Path
) -> None:
    _copy(pristine, tmp_path)
    lines = _lines(tmp_path)
    index = next(i for i, line in enumerate(lines) if b'"kind":"checkpoint"' in line)
    record = json.loads(lines[index])
    record["data"]["mac"] = "0" * 64
    lines[index] = log_module.encode(record)
    _put(tmp_path, lines)
    problem = verify(tmp_path, key=KEY.get()).problems[0]
    assert problem.message == "checkpoint signature does not match"
    assert problem.seq == index + 1


def test_the_head_is_signed(tmp_path: Path) -> None:
    _write(tmp_path, 3)
    head = json.loads((tmp_path / HEAD).read_text(encoding="utf-8"))
    assert head["key_id"] == key_id(b"k" * 32)
    head["mac"] = "f" * 64
    (tmp_path / HEAD).write_text(json.dumps(head), encoding="utf-8")
    report = verify(tmp_path, key=KEY.get())
    assert "signature does not match" in report.problems[0].message
    other = verify(tmp_path, key=b"x" * 32)
    assert "another key" in other.problems[0].message


def test_a_log_without_signatures_is_not_fine_when_there_is_a_key(tmp_path: Path) -> None:
    """Whoever can write into the folder could otherwise leave a log of their own."""
    with AuditLog(tmp_path, clock=FakeOS().now) as log:
        log.append("note", {"n": 1})
    assert verify(tmp_path).ok
    assert "not signed" in verify(tmp_path, key=KEY.get()).problems[0].message
    (tmp_path / HEAD).unlink()
    assert not verify(tmp_path, key=KEY.get()).ok


def test_a_missing_head_is_a_problem(tmp_path: Path) -> None:
    _write(tmp_path, 3)
    (tmp_path / HEAD).unlink()
    assert "missing" in verify(tmp_path).problems[0].message


def test_a_rolled_back_head_is_caught_by_the_copy(tmp_path: Path) -> None:
    copy = tmp_path / "usb"
    log_dir = tmp_path / "log"
    machine = FakeOS()
    with AuditLog(log_dir, clock=machine.now, keys=KEY, checkpoint_every=3, copy_dir=copy) as log:
        log.append("note", {"n": 1})
        old_head = (log_dir / HEAD).read_bytes()
        old_lines = _lines(log_dir)
        for n in range(2, 9):
            log.append("note", {"n": n})
    # The attacker removes the newer records and puts back the older, genuinely signed head.
    _put(log_dir, old_lines)
    (log_dir / HEAD).write_bytes(old_head)
    assert verify(log_dir, key=KEY.get()).ok  # the log and its head agree
    report = verify(log_dir, key=KEY.get(), copy_dir=copy)
    assert "rolled back" in report.problems[0].message


def test_the_copy_must_match_the_log(tmp_path: Path) -> None:
    copy = tmp_path / "usb"
    _write(tmp_path / "log", 6, every=2, copy_dir=copy)
    head = json.loads((copy / HEAD).read_text(encoding="utf-8"))
    head["hash"] = "a" * 64
    head["mac"] = None
    (copy / HEAD).write_text(json.dumps(head), encoding="utf-8")
    report = verify(tmp_path / "log", copy_dir=copy)
    assert "differs from the checkpoint copy" in report.problems[0].message
    assert any(
        "no checkpoint copy" in w
        for w in verify(tmp_path / "log", copy_dir=tmp_path / "x").warnings
    )


# ---------------------------------------------------------------- rotation


def test_rotation_keeps_the_chain(tmp_path: Path) -> None:
    last = _write(tmp_path, 400, every=50, max_bytes=8192)
    files = log_files(tmp_path)
    assert len(files) >= 3
    report = verify(tmp_path, key=KEY.get())
    assert report.ok, report.problems
    assert report.records == last
    first_lines = [json.loads(p.read_bytes().split(b"\n")[0]) for p in files[1:]]
    assert all(r["kind"] in {"rotate", "open"} for r in first_lines)


def test_files_are_ordered_by_content_not_name(tmp_path: Path) -> None:
    _write(tmp_path, 300, every=50, max_bytes=8192)
    archives = sorted(tmp_path.glob("audit-*.jsonl"))
    first, second = archives[0], archives[1]
    holding = tmp_path / "holding"
    first.rename(holding)
    second.rename(first)
    holding.rename(second)
    assert verify(tmp_path, key=KEY.get()).ok


def test_a_deleted_file_is_reported(tmp_path: Path) -> None:
    _write(tmp_path, 300, every=50, max_bytes=8192)
    archives = sorted(tmp_path.glob("audit-*.jsonl"))
    middle = archives[1]
    first_seq = json.loads(middle.read_bytes().split(b"\n")[0])["seq"]
    middle.unlink()
    problem = verify(tmp_path).problems[0]
    assert problem.seq == first_seq
    assert "missing" in problem.message
    archives[0].unlink()
    assert verify(tmp_path).problems[0].last_good == 0


# ---------------------------------------------------------------- crashes


def _abandon(log: AuditLog) -> None:
    """What a crash leaves: the files as they are, the lock released by the OS."""
    if log._handle is not None:
        log._handle.close()
    log._lock_handle.close()


def test_a_crash_mid_write_leaves_a_verifiable_log(tmp_path: Path) -> None:
    _write(tmp_path, 4)
    with (tmp_path / CURRENT).open("ab") as handle:
        handle.write(b'{"seq":99,"ti')  # the write was cut short
    report = verify(tmp_path, key=KEY.get())
    assert report.ok
    assert any("unfinished" in w for w in report.warnings)
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now, keys=KEY) as log:
        log.append("note", {"after": "crash"})
    report = verify(tmp_path, key=KEY.get())
    assert report.ok, report.problems
    assert report.warnings == []
    kinds = [json.loads(line)["kind"] for line in _lines(tmp_path)]
    assert "recovered" in kinds
    recovered = next(json.loads(x) for x in _lines(tmp_path) if b'"recovered"' in x)
    assert recovered["data"]["dropped_bytes"] == 13


def test_a_crash_before_the_head_moves(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    machine = FakeOS()
    log = AuditLog(tmp_path, clock=machine.now, keys=KEY)
    log.append("note", {"n": 1})

    def crash(self: AuditLog, time: str) -> None:
        raise RuntimeError("power cut")

    monkeypatch.setattr(AuditLog, "_write_head", crash)
    with pytest.raises(RuntimeError):
        log.append("note", {"n": 2})
    monkeypatch.undo()
    _abandon(log)
    report = verify(tmp_path, key=KEY.get())
    assert report.ok
    assert any("not in the head yet" in w for w in report.warnings)
    with AuditLog(tmp_path, clock=machine.now, keys=KEY):
        pass
    assert verify(tmp_path, key=KEY.get()).warnings == []


@pytest.mark.parametrize("where", ["before_rename", "after_rename", "before_first_record"])
def test_a_crash_during_rotation_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    machine = FakeOS()
    log = AuditLog(tmp_path, clock=machine.now, keys=KEY, max_bytes=4096)

    def boom(*_: object, **__: object) -> None:
        raise RuntimeError(where)

    if where == "before_rename":
        monkeypatch.setattr(log_module, "archive_name", boom)
    elif where == "after_rename":
        monkeypatch.setattr(log_module, "fsync_directory", boom)
    else:
        original = AuditLog._write

        def write(self: AuditLog, kind: str, data: dict[str, object], **kw: object) -> object:
            if kind == "rotate":
                raise RuntimeError(where)
            return original(self, kind, data, **kw)  # type: ignore[arg-type]

        monkeypatch.setattr(AuditLog, "_write", write)

    def fill() -> None:
        for n in range(1000):
            machine.advance(1)
            log.append("note", {"n": n, "pad": "x" * 100})

    with pytest.raises(RuntimeError, match=where):
        fill()
    monkeypatch.undo()
    _abandon(log)
    report = verify(tmp_path, key=KEY.get())
    assert report.ok, report.problems
    with AuditLog(tmp_path, clock=machine.now, keys=KEY, max_bytes=4096) as again:
        for n in range(60):
            again.append("note", {"n": n, "pad": "x" * 100})
    report = verify(tmp_path, key=KEY.get())
    assert report.ok, report.problems
    assert len(log_files(tmp_path)) >= 2


# ---------------------------------------------------------------- refused renames (Windows)


class Refusals:
    """``os.replace`` refusing to touch the file ``name``, as Windows does while it is open."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.name = ""
        self.left = 0
        self.refused = 0
        self._real = os.replace
        monkeypatch.setattr(os, "replace", self._replace)
        monkeypatch.setattr(moving, "WAIT_SECONDS", 0.05)
        monkeypatch.setattr(moving, "PAUSE_SECONDS", 0.001)

    def refuse(self, name: str, times: int) -> None:
        self.name, self.left, self.refused = name, times, 0

    def _replace(self, source: Path, target: Path) -> None:
        if self.left and self.name in {Path(source).name, Path(target).name}:
            self.left -= 1
            self.refused += 1
            error = PermissionError(13, "Access is denied")
            error.winerror = 5  # type: ignore[assignment,attr-defined,unused-ignore]
            raise error
        self._real(source, target)


FOREVER = 1_000_000


@pytest.fixture
def refusals(monkeypatch: pytest.MonkeyPatch) -> Refusals:
    return Refusals(monkeypatch)


def _notes(directory: Path) -> list[int]:
    return [r["data"]["n"] for r in read_records(directory) if r["kind"] == "note"]


@pytest.mark.parametrize("times", [1, 3])
def test_a_head_refused_for_a_moment_is_waited_out(
    tmp_path: Path, refusals: Refusals, times: int
) -> None:
    with AuditLog(tmp_path, clock=FakeOS().now, keys=KEY) as log:
        refusals.refuse(HEAD, times)
        log.append("note", {"n": 1})
        assert refusals.refused == times
        report = verify(tmp_path, key=KEY.get())
        assert (report.problems, report.warnings) == ([], [])
    assert _notes(tmp_path) == [1]


@pytest.mark.parametrize("reopen", [False, True])
def test_a_head_that_stays_refused_is_no_error_and_heals(
    tmp_path: Path, refusals: Refusals, monkeypatch: pytest.MonkeyPatch, reopen: bool
) -> None:
    machine = FakeOS()
    log = AuditLog(tmp_path, clock=machine.now, keys=KEY)
    refusals.refuse(HEAD, FOREVER)
    log.append("note", {"n": 1})
    assert refusals.refused > 1
    assert log.problem is not None
    before = refusals.refused
    for n in range(2, 12):
        log.append("note", {"n": n})
    assert refusals.refused == before  # events do not queue behind a file somebody holds
    # Every record is there, once; a signed checkpoint covers what the head does not.
    assert _notes(tmp_path) == list(range(1, 12))
    report = verify(tmp_path, key=KEY.get())
    assert report.ok, report.problems
    assert any("could not be replaced" in w for w in report.warnings)
    refusals.refuse(HEAD, 0)
    monkeypatch.setattr(log_module, "HEAD_AGAIN", 0.0)
    log._head_not_before = 0.0
    if reopen:
        _abandon(log)
        log = AuditLog(tmp_path, clock=machine.now, keys=KEY)
    log.append("note", {"n": 12})
    assert log.problem is None
    report = verify(tmp_path, key=KEY.get())
    assert (report.problems, report.warnings) == ([], [])
    log.close()
    assert _notes(tmp_path) == list(range(1, 13))


def test_a_record_written_during_the_check_is_no_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The head is read last. Seen on GitHub: a running service, and "records were removed"."""
    real: Callable[[Path], dict[str, Any] | None] = verify_module._load_head
    with AuditLog(tmp_path, clock=FakeOS().now, keys=KEY) as log:
        log.append("note", {"n": 1})
        late = [2]

        def load(path: Path) -> dict[str, Any] | None:
            if late:
                log.append("note", {"n": late.pop()})
            return real(path)

        monkeypatch.setattr(verify_module, "_load_head", load)
        monkeypatch.setattr(verify_module, "PAUSE_SECONDS", 0.0)
        report = verify(tmp_path, key=KEY.get())
    assert (report.problems, report.warnings) == ([], [])
    assert not late


def test_records_added_behind_the_head_are_still_a_problem(tmp_path: Path) -> None:
    _write(tmp_path, 3)
    lines = _lines(tmp_path)
    for n in range(3):
        last = json.loads(lines[-1])
        made = {**last, "seq": last["seq"] + 1, "kind": "note", "data": {"n": n}}
        lines.append(log_module.encode({**made, "prev": log_module.line_hash(lines[-1])}))
    _put(tmp_path, lines)
    assert "after the head" in verify(tmp_path, key=KEY.get()).problems[0].message


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows refuses while a file is open")
def test_a_program_that_holds_the_files_open_stops_nothing(tmp_path: Path) -> None:
    """Users may read the installed log. The lock lies in a folder where they may not."""
    folder, lock = tmp_path / "audit", tmp_path / "private" / "audit.lock"
    with AuditLog(folder, clock=FakeOS().now, keys=KEY, lock_file=lock) as log:
        log.append("note", {"n": 1})
    with (folder / HEAD).open("rb"), (folder / CURRENT).open("rb"):
        for n in (2, 3):  # also a start of the service meanwhile
            with AuditLog(
                folder, clock=FakeOS().now, keys=KEY, max_bytes=4096, lock_file=lock
            ) as log:
                for _ in range(40):
                    log.append("note", {"n": n, "pad": "x" * 100})
                assert log.problem is not None
    assert not (folder / "audit.lock").exists()
    assert verify(folder, key=KEY.get()).ok
    assert len(_notes(folder)) == 81


def test_several_threads_write_one_chain(tmp_path: Path) -> None:
    with AuditLog(tmp_path, clock=FakeOS().now, keys=KEY, checkpoint_every=7) as log:

        def write(start: int) -> None:
            for n in range(start, start + 60):
                log.append("note", {"n": n})

        threads = [threading.Thread(target=write, args=(at,)) for at in (0, 100, 200)]
        for one in threads:
            one.start()
        for one in threads:
            one.join()
    assert verify(tmp_path, key=KEY.get()).ok
    assert len(_notes(tmp_path)) == 180


def test_half_a_line_does_not_stay_before_the_next_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with AuditLog(tmp_path, clock=FakeOS().now, keys=KEY) as log:
        log.append("note", {"n": 1})

        def full(_number: int) -> None:
            raise OSError(28, "No space left on device")

        with monkeypatch.context() as patched:
            patched.setattr(os, "fsync", full)
            with pytest.raises(OSError, match="No space"):
                log.append("note", {"n": 2})
        log.append("note", {"n": 3})
    assert verify(tmp_path, key=KEY.get()).ok
    assert _notes(tmp_path) == [1, 3]


def _fill(log: AuditLog, start: int) -> int:
    """Append until the log rotates (or raises); returns the next number."""
    for n in range(start, start + 100):
        log.append("note", {"n": n, "pad": "x" * 100})
        if len(log_files(log.directory)) > 1:
            return n + 1
    raise AssertionError("the log never rotated")


def test_a_rotation_refused_for_a_moment_is_waited_out(tmp_path: Path, refusals: Refusals) -> None:
    with AuditLog(tmp_path, clock=FakeOS().now, keys=KEY, max_bytes=4096) as log:
        refusals.refuse(CURRENT, 2)
        written = _fill(log, 0)
    assert refusals.refused == 2
    report = verify(tmp_path, key=KEY.get())
    assert (report.problems, report.warnings) == ([], [])
    assert _notes(tmp_path) == list(range(written))


def test_a_rotation_that_stays_refused_is_tried_later_and_the_log_goes_on(
    tmp_path: Path, refusals: Refusals
) -> None:
    with AuditLog(tmp_path, clock=FakeOS().now, keys=KEY, max_bytes=4096) as log:
        refusals.refuse(CURRENT, FOREVER)
        with pytest.raises(AssertionError, match="never rotated"):
            _fill(log, 0)
        written = len(_notes(tmp_path)) - 1
        assert log.problem is not None
        assert verify(tmp_path, key=KEY.get()).ok
        refusals.refuse(CURRENT, 0)
        log._rotate_not_before = 0.0
        log.append("note", {"n": written + 1})
        assert len(log_files(tmp_path)) == 2
    report = verify(tmp_path, key=KEY.get())
    assert (report.problems, report.warnings) == ([], [])
    assert _notes(tmp_path) == list(range(written + 2))


# ---------------------------------------------------------------- one writer, keys


def test_only_one_writer(tmp_path: Path) -> None:
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now), pytest.raises(AuditLockedError):
        AuditLog(tmp_path, clock=machine.now)
    with AuditLog(tmp_path, clock=machine.now):  # free again once closed
        pass
    assert verify(tmp_path).ok


def test_checkpoints_also_come_with_time(tmp_path: Path) -> None:
    machine = FakeOS()
    with AuditLog(tmp_path, clock=machine.now, checkpoint_every=1000) as log:
        log.checkpoint()
        machine.advance(299)
        log.append("note", {})
        machine.advance(2)
        log.append("note", {})
    kinds = [json.loads(line)["kind"] for line in _lines(tmp_path)]
    assert kinds == ["open", "checkpoint", "note", "note", "checkpoint", "checkpoint"]


def test_keyring_store_creates_once_and_never_on_read(memory_keyring: object) -> None:
    store = KeyringKeyStore()
    assert store.get() is None
    key = store.get_or_create()
    assert len(key) == 32
    assert store.get() == key
    assert KeyringKeyStore().get_or_create() == key
    assert len(key_id(key)) == 12


def test_keyring_store_rejects_a_changed_key(memory_keyring: MemoryKeyring) -> None:
    entry = (keys_module.SERVICE, keys_module.ACCOUNT)
    memory_keyring.secrets[entry] = "not base64!"
    with pytest.raises(KeyStoreError, match="not valid"):
        KeyringKeyStore().get()
    memory_keyring.secrets[entry] = base64.b64encode(b"abc").decode()
    with pytest.raises(KeyStoreError, match="wrong length"):
        KeyringKeyStore().get()


def test_invalid_settings(tmp_path: Path) -> None:
    clock: Callable[[], object] = FakeOS().now
    with pytest.raises(ValueError, match="checkpoint_every"):
        AuditLog(tmp_path, clock=clock, checkpoint_every=0)  # type: ignore[arg-type]
