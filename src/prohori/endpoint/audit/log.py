# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The tamper-evident audit log: append-only JSON Lines, each record chained to the one before.

Layout of an audit folder:

- ``audit.jsonl``: the current file. Each line is one record, written as ASCII-only JSON with
  sorted keys: ``seq`` (1, 2, 3, ... across every file), ``time``, ``kind``, ``data`` and
  ``prev``, the SHA-256 of the exact bytes of the previous line (64 zeros for the first record
  ever). Changing, removing or reordering a line breaks the chain at the next one.
- ``audit-<first seq>.jsonl``: earlier files, closed by rotation. A file's first record chains
  to the last line of the file before.
- ``audit.head.json``: the anchor. Replaced atomically after every record, it holds the last
  record's ``seq`` and hash, signed with the checkpoint key, so removing records from the end
  is detected too.
- ``audit.lock``: held by the one writer. The service keeps it in its private folder: whoever may
  read a file may lock it.

Users may read the installed log, and a program that only holds a file open keeps Windows from
replacing or renaming it. That must not stop the writer: the head and the rotation are then tried
again later, a signed checkpoint covers what the head does not, and :attr:`AuditLog.problem` says
what is going on. Only a record that cannot be written at all is an error.

Every ``checkpoint_every`` records or ``checkpoint_interval`` of time, a signed ``checkpoint``
record is written into the log and the head is copied to ``copy_dir`` (a USB drive or a synced
folder), so that deleting the log and its head together still shows: the copy remembers how far
the log went. ``docs/ENDPOINT.md#the-audit-log`` describes the guarantees and their limits.
"""

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time as clocks
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any

from prohori.endpoint import moving
from prohori.endpoint.audit.keys import KeyStore, key_id
from prohori.version import __version__

CURRENT = "audit.jsonl"
HEAD = "audit.head.json"
LOCK = "audit.lock"
HEAD_FORMAT = "prohori.audit.head/1"
GENESIS = "0" * 64
#: The kinds of record. ``open``, ``checkpoint``, ``rotate`` and ``recovered`` are written by the
#: log itself; the others by what it records.
KINDS = frozenset(
    {
        "open",
        "alert",
        "decision",
        "action",
        "undo",
        "agent",
        "agent_network",
        "breaker",
        "proposal",
        "hardening",
        "checkup",
        "agent_files",
        "extensions",
        "downloads",
        "programs",
        "vault",
        "shadows",
        "remote_access",
        "startup",
        "listeners",
        "senses",
        "network",
        "boot",
        "drivers",
        "devices",
        "self",
        "story",
        "mcp",
        "heartbeat",
        "note",
        "checkpoint",
        "rotate",
        "recovered",
    }
)
MAX_RECORD_BYTES = 64 * 1024
DEFAULT_CHECKPOINT_EVERY = 100
DEFAULT_CHECKPOINT_INTERVAL = timedelta(minutes=5)
DEFAULT_MAX_BYTES = 16 * 1024 * 1024
#: How long a file that somebody holds open is left alone before it is tried again: each attempt
#: waits half a second, and events must not queue behind it.
HEAD_AGAIN = 5.0
ROTATE_AGAIN = 60.0


class AuditError(Exception):
    """The audit log cannot be written."""


class AuditLockedError(AuditError):
    """Another writer holds the log."""


def archive_name(first_seq: int) -> str:
    return f"audit-{first_seq:012d}.jsonl"


def line_hash(line: bytes) -> str:
    """The SHA-256 of one line's exact bytes, without its newline."""
    return hashlib.sha256(line).hexdigest()


def encode(record: Mapping[str, Any]) -> bytes:
    """One record as stored: ASCII-only, sorted keys, no spaces, no newline.

    ASCII-only matters: a line separator such as U+2028 in a logged command line would otherwise
    appear raw in the file, and a reader that splits on more than ``\\n`` would see two records.
    """
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def _time(when: datetime) -> str:
    return when.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def checkpoint_mac(key: bytes, seq: int, prev: str, time: str) -> str:
    message = f"prohori-audit-v1|checkpoint|{seq}|{prev}|{time}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def head_mac(key: bytes, seq: int, hash_: str, file: str, time: str) -> str:
    message = f"prohori-audit-v1|head|{seq}|{hash_}|{file}|{time}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def fsync_directory(directory: Path) -> None:
    """Make a rename in ``directory`` durable (POSIX only: Windows cannot open a directory)."""
    if sys.platform != "win32":
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_new(path: Path, data: bytes) -> None:
    """Replace ``path`` in a folder others may write to: the file beside it is made new, so that a
    link somebody left under its name is never followed."""
    temporary = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    with temporary.open("xb") as handle:
        handle.write(data)
    try:
        moving.replace(temporary, path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def write_atomic(path: Path, data: bytes, *, fsync: bool = True) -> None:
    """Replace ``path`` with ``data`` so a reader sees the old file or the new one, never half.

    On Windows a refusal because another program has ``path`` open is waited out for up to
    :data:`~prohori.endpoint.moving.WAIT_SECONDS`; one that lasts longer is raised.
    """
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as handle:
        handle.write(data)
        handle.flush()
        if fsync:
            os.fsync(handle.fileno())
    moving.replace(temporary, path)
    if fsync:
        fsync_directory(path.parent)


def _lock(handle: IO[bytes]) -> None:
    """An exclusive lock on ``handle``, released by the OS when the process ends."""
    try:
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        msg = "another program is writing this audit log"
        raise AuditLockedError(msg) from None


def log_files(directory: Path) -> list[Path]:
    """The archived files and the current one, in the order their names give."""
    files = sorted(directory.glob("audit-*.jsonl"))
    current = directory / CURRENT
    if current.exists():
        files.append(current)
    return files


def read_records(directory: Path) -> list[dict[str, Any]]:
    """Every readable record in the folder, ordered by ``seq``. Lines that do not parse are
    skipped: :func:`~prohori.endpoint.audit.verify.verify` reports them, so check the log with it
    before trusting what this returns."""
    records: list[dict[str, Any]] = []
    for path in log_files(directory):
        for raw in path.read_bytes().split(b"\n"):
            if not raw:
                continue
            try:
                record = json.loads(raw)
            except ValueError:
                continue
            if isinstance(record, dict) and isinstance(record.get("seq"), int):
                records.append(record)
    records.sort(key=lambda r: r["seq"])
    return records


def _is_record(line: bytes) -> bool:
    try:
        record = json.loads(line)
        return isinstance(record, dict) and isinstance(record.get("seq"), int)
    except ValueError:
        return False


def _last_line(path: Path) -> bytes | None:
    data = path.read_bytes()
    lines = [line for line in data.split(b"\n") if line]
    return lines[-1] if lines else None


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    time: str
    kind: str
    data: dict[str, Any]
    prev: str
    line: bytes

    @property
    def hash(self) -> str:
        return line_hash(self.line)


class AuditLog:
    """The one writer of an audit folder. Use as a context manager, or call :meth:`close`."""

    def __init__(
        self,
        directory: Path,
        *,
        clock: Callable[[], datetime],
        keys: KeyStore | None = None,
        copy_dir: Path | None = None,
        checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY,
        checkpoint_interval: timedelta = DEFAULT_CHECKPOINT_INTERVAL,
        max_bytes: int = DEFAULT_MAX_BYTES,
        fsync: bool = True,
        lock_file: Path | None = None,
    ) -> None:
        if checkpoint_every < 1 or max_bytes < 4096:
            msg = "checkpoint_every must be at least 1 and max_bytes at least 4096"
            raise ValueError(msg)
        self.directory = directory
        self.clock = clock
        self.copy_dir = copy_dir
        self.checkpoint_every = checkpoint_every
        self.checkpoint_interval = checkpoint_interval
        self.max_bytes = max_bytes
        self.fsync = fsync
        #: Told of every record after it was written.
        self.listener: Callable[[AuditRecord], None] | None = None
        #: One more folder for the signed state, on another disk or synced (step 81b). Unlike
        #: ``copy_dir`` it may be missing: a stick is not always plugged in.
        self.second_copy: Path | None = None
        #: Whether ``second_copy`` may be written to now; the service refuses links on the way.
        self.second_allowed: Callable[[Path], bool] = lambda _folder: True
        #: What became of the last copy: "written", or why not.
        self.second_state: str | None = None
        self.key = keys.get_or_create() if keys is not None else None
        directory.mkdir(parents=True, exist_ok=True)
        #: The service writes from several threads.
        self._writing = threading.RLock()
        #: Why the head, its copy or the rotation is behind; ``None`` when all is well.
        self.problem: str | None = None
        self._head_not_before = self._rotate_not_before = 0.0
        lock = lock_file or directory / LOCK
        lock.parent.mkdir(parents=True, exist_ok=True)
        self._lock_handle = lock.open("a+b")
        self._lock_handle.seek(0)
        try:
            _lock(self._lock_handle)
        except AuditLockedError:
            self._lock_handle.close()
            raise
        self._handle: IO[bytes] | None = None
        self._closed = False
        self._seq = 0
        self._prev = GENESIS
        self._since_checkpoint = 0
        self._checkpoint_time: datetime | None = None
        self._first_seq_in_file = 1
        dropped = self._recover()
        self._handle = (directory / CURRENT).open("ab")
        self.append("open", {"version": __version__})
        if dropped is not None:
            self.append("recovered", dropped)

    # ------------------------------------------------------------------ opening

    def _recover(self) -> dict[str, Any] | None:
        """Find where the chain ends; cut an unfinished last line (a crash mid-write)."""
        current = self.directory / CURRENT
        dropped: dict[str, Any] | None = None
        if current.exists():
            data = current.read_bytes()
            if data and not data.endswith(b"\n"):
                cut = data.rfind(b"\n") + 1
                tail = data[cut:]
                dropped = {"dropped_bytes": len(tail), "sha256": hashlib.sha256(tail).hexdigest()}
                with current.open("r+b") as handle:
                    handle.truncate(cut)
                    handle.flush()
                    if self.fsync:
                        os.fsync(handle.fileno())
        if current.exists():
            dropped = self._cut_damaged(current) or dropped
        for path in reversed(log_files(self.directory)):
            last = _last_line(path)
            if last is None:
                continue
            record = json.loads(last)
            self._seq = int(record["seq"])
            self._prev = line_hash(last)
            break
        first = _last_line_first(current) if current.exists() else None
        self._first_seq_in_file = first if first is not None else self._seq + 1
        return dropped

    def _cut_damaged(self, current: Path) -> dict[str, Any] | None:
        """Lines at the end that are no records (a fault of the disk) must not keep the log, and
        with it the service, from starting. They are put beside it, not thrown away."""
        data = current.read_bytes()
        end = len(data)
        while end:
            start = data.rfind(b"\n", 0, end - 1) + 1
            line = data[start:end].strip()
            if line and _is_record(line):
                break
            end = start
        tail = data[end:]
        if not tail.strip():
            return None
        found = hashlib.sha256(tail).hexdigest()
        (self.directory / f"damaged-{found[:16]}.txt").write_bytes(tail)
        with current.open("r+b") as handle:
            handle.truncate(end)
        return {"dropped_bytes": len(tail), "sha256": found}

    # ------------------------------------------------------------------ writing

    def append(self, kind: str, data: Mapping[str, Any]) -> AuditRecord:
        """Write one record, durably, then move the head; rotate or checkpoint when due.

        A head that cannot be replaced or a file that cannot be renamed is no error of the record:
        see :attr:`problem`.
        """
        if kind not in KINDS:
            msg = f"unknown audit record kind {kind!r}"
            raise ValueError(msg)
        with self._writing:
            return self._append(kind, dict(data))

    def _append(self, kind: str, data: dict[str, Any]) -> AuditRecord:
        behind = self.problem is not None
        record = self._write(kind, data)
        if self.listener is not None:
            self.listener(record)
        if kind != "checkpoint":
            self._since_checkpoint += 1
            now = self.clock()
            due_by_time = (
                self._checkpoint_time is not None
                and now - self._checkpoint_time >= self.checkpoint_interval
            )
            newly_behind = self.problem is not None and not behind
            if self._since_checkpoint >= self.checkpoint_every or due_by_time or newly_behind:
                self.checkpoint()
            elif (
                self._handle is not None
                and self._handle.tell() >= self.max_bytes
                and clocks.monotonic() >= self._rotate_not_before
            ):
                try:
                    self.rotate()
                except OSError as error:
                    self._rotate_not_before = clocks.monotonic() + ROTATE_AGAIN
                    self.problem = f"{CURRENT} could not be closed: {type(error).__name__}"
        return record

    def _write(self, kind: str, data: dict[str, Any], *, time: str | None = None) -> AuditRecord:
        if self._closed:
            msg = "the audit log is closed"
            raise AuditError(msg)
        if self._handle is None:  # it could not be opened again after a rotation
            self._handle = (self.directory / CURRENT).open("ab")
        when = time or _time(self.clock())
        seq = self._seq + 1
        fields: dict[str, Any] = {"seq": seq, "time": when, "kind": kind, "data": data}
        fields["prev"] = self._prev
        line = encode(fields)
        if len(line) > MAX_RECORD_BYTES:
            msg = f"an audit record is limited to {MAX_RECORD_BYTES} bytes"
            raise AuditError(msg)
        before = self._handle.tell()
        try:
            self._handle.write(line + b"\n")
            self._handle.flush()
            if self.fsync:
                os.fsync(self._handle.fileno())
        except OSError:
            self._take_back(before)
            raise
        self._seq = seq
        self._prev = line_hash(line)
        self._write_head(when)
        return AuditRecord(seq, when, kind, data, fields["prev"], line)

    def _take_back(self, size: int) -> None:
        """Half a line (a full disk) must not stand before the next record."""
        assert self._handle is not None  # noqa: S101 - set while open
        with contextlib.suppress(OSError):
            self._handle.close()  # it tries to write the rest once more
        self._handle = (self.directory / CURRENT).open("ab")
        self._handle.truncate(size)

    def copy_second(self, time: str | None = None) -> None:
        """Copy the signed state to :attr:`second_copy`; a failure is kept, never raised."""
        folder = self.second_copy
        if folder is None:
            self.second_state = None
            return
        try:
            if not folder.is_dir():
                self.second_state = "the folder is not there"
            elif not self.second_allowed(folder):
                self.second_state = "a link leads to the folder"
            else:
                write_new(folder / HEAD, self._head(time or _time(self.clock())))
                self.second_state = "written"
        except OSError as error:
            self.second_state = f"not written: {type(error).__name__}"

    def _head(self, time: str) -> bytes:
        head: dict[str, Any] = {
            "format": HEAD_FORMAT,
            "seq": self._seq,
            "hash": self._prev,
            "file": CURRENT,
            "time": time,
            "key_id": None,
            "mac": None,
        }
        if self.key is not None:
            head["key_id"] = key_id(self.key)
            head["mac"] = head_mac(self.key, self._seq, self._prev, CURRENT, time)
        return json.dumps(head, indent=2).encode() + b"\n"

    def _write_head(self, time: str) -> None:
        if clocks.monotonic() < self._head_not_before:
            return
        try:
            write_atomic(self.directory / HEAD, self._head(time), fsync=self.fsync)
        except OSError as error:
            self._head_not_before = clocks.monotonic() + HEAD_AGAIN
            self.problem = f"{HEAD} could not be replaced: {type(error).__name__}"
        else:
            self._head_not_before = 0.0
            if clocks.monotonic() >= self._rotate_not_before:
                self.problem = None

    def checkpoint(self) -> AuditRecord:
        """A signed checkpoint record; the head is then copied to ``copy_dir``, if set."""
        with self._writing:
            return self._checkpoint()

    def _checkpoint(self) -> AuditRecord:
        now = self.clock()
        time = _time(now)
        data: dict[str, Any] = {"key_id": None, "mac": None}
        if self.key is not None:
            data = {
                "key_id": key_id(self.key),
                "mac": checkpoint_mac(self.key, self._seq + 1, self._prev, time),
            }
        record = self._write("checkpoint", data, time=time)
        self._since_checkpoint = 0
        self._checkpoint_time = now
        if self.copy_dir is not None:
            try:
                self.copy_dir.mkdir(parents=True, exist_ok=True)
                write_atomic(self.copy_dir / HEAD, self._head(time), fsync=self.fsync)
            except OSError as error:  # the next checkpoint copies it
                self.problem = f"the copy of {HEAD} was not written: {type(error).__name__}"
        self.copy_second(time)
        return record

    def rotate(self) -> None:
        """Close the current file under its first seq and start a new one, chained to it."""
        with self._writing:
            self._rotate()

    def _rotate(self) -> None:
        self.checkpoint()
        assert self._handle is not None  # noqa: S101 - set while open
        self._handle.close()  # Windows cannot rename an open file
        self._handle = None
        archived = archive_name(self._first_seq_in_file)
        try:
            moving.replace(self.directory / CURRENT, self.directory / archived)
        except OSError:
            # Nothing was renamed: go on in the same file, so later records are not lost.
            self._handle = (self.directory / CURRENT).open("ab")
            raise
        if self.fsync:
            fsync_directory(self.directory)
        self._handle = (self.directory / CURRENT).open("ab")
        self._first_seq_in_file = self._seq + 1
        self._write("rotate", {"previous": archived})

    def close(self) -> None:
        """Write a final checkpoint and release the log."""
        with self._writing:
            try:
                if self._handle is not None:
                    self.checkpoint()
            finally:
                self._closed = True
                if self._handle is not None:
                    self._handle.close()
                    self._handle = None
                if not self._lock_handle.closed:
                    self._lock_handle.close()

    def __enter__(self) -> "AuditLog":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def seq(self) -> int:
        """The last record's seq."""
        return self._seq


def _last_line_first(path: Path) -> int | None:
    """The seq of the first record in ``path``, if it has one."""
    with path.open("rb") as handle:
        first = handle.readline().rstrip(b"\n")
    if not first:
        return None
    try:
        return int(json.loads(first)["seq"])
    except (ValueError, KeyError, TypeError):
        return None
