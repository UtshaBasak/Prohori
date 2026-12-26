# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What programs do to documents on Linux, from the kernel's ``fanotify`` (step 91b, ADR-0180).

``fanotify`` tells which process changed a file, which ``inotify`` cannot, so a program that
encrypts can be frozen. It needs root and Linux 5.17 or later, and loads nothing into the kernel.

- **Only folders with documents are marked:** each user's Desktop, Documents, Pictures and so on
  with what lies in them (:mod:`prohori.endpoint.homes`). Folders of programs, hidden folders and
  the rest of the disk are not.
- **Only documents, pictures and the like are told,** by the ending of the name before the change.
  Nothing of a file is read.
- **Reading is told of the false passwords only** (:mod:`prohori.endpoint.decoys`).
- **Nothing is held up.** The kernel tells and does not ask, so a slow service slows no program.
"""

import contextlib
import ctypes
import errno
import itertools
import json
import os
import select
import struct
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from prohori.endpoint.documents import DOCUMENTS, ending
from prohori.endpoint.sensors.channels import Channel
from prohori.endpoint.sensors.hub import ChannelState, RenderedEvent, SubscribeError
from prohori.endpoint.sensors.poller import ProcessInfo
from prohori.parsers.sysmon import base_name, split_user
from prohori.schema import Event, event_id

FILE_CHANNEL = "documents"
LOG_SOURCE = "linux-files"
CHANNEL = Channel(FILE_CHANNEL, "*", "documents changed, renamed or deleted")

# From linux/fanotify.h
CLOEXEC, NONBLOCK, UNLIMITED_MARKS = 0x1, 0x2, 0x20
REPORT_DIR_FID, REPORT_NAME = 0x400, 0x800
MARK_ADD, MARK_DONT_FOLLOW, MARK_ONLYDIR = 0x1, 0x4, 0x8
ACCESS, CLOSE_WRITE, OVERFLOW = 0x1, 0x8, 0x4000
MOVED_TO, CREATE, DELETE, RENAME = 0x80, 0x100, 0x200, 0x10000000
ON_CHILD, ONDIR = 0x08000000, 0x40000000
INFO_NAME, INFO_OLD, INFO_NEW = 2, 10, 12
CHANGES = CLOSE_WRITE | CREATE | DELETE | RENAME | MOVED_TO | ON_CHILD | ONDIR

_META = struct.Struct("=IBBHQii")
_INFO = struct.Struct("=BxH")
_HANDLE = struct.Struct("=8sIi")
_AT_FDCWD = -100
MAX_HANDLE = 128
#: Folders marked in all; more would cost memory of the kernel.
MAX_FOLDERS = 20_000
MAX_DEPTH = 12
#: Folders of programs and their parts, whose files are nobody's documents.
SKIPPED = frozenset({"node_modules", "__pycache__", "venv", "site-packages", "target"})
#: How long a process stays known: a program that changes files does it many times a second.
KNOWN_SECONDS = 2.0
MAX_KNOWN = 500
#: How often the folders are looked for again, and the shortest time after a new one.
AGAIN_SECONDS = 300.0
SOON_SECONDS = 1.0
MAX_EVENTS = 1000
WATCHED = DOCUMENTS | {"wav", "m4a"}


@dataclass(frozen=True)
class Told:
    """One message of the kernel, with the folder as it names it."""

    mask: int
    pid: int
    folder: bytes = b""
    name: str = ""
    new_folder: bytes = b""
    new_name: str = ""


def read_messages(data: bytes) -> Iterator[Told]:
    """The messages in what one read returned."""
    offset = 0
    while offset + _META.size <= len(data):
        length, version, _, meta, mask, _fd, pid = _META.unpack_from(data, offset)
        if version != 3 or length < _META.size or offset + length > len(data):
            return
        names: dict[int, tuple[bytes, str]] = {}
        at, end = offset + meta, offset + length
        while at + _INFO.size <= end:
            kind, size = _INFO.unpack_from(data, at)
            if size < _INFO.size or at + size > end:
                break
            if kind in (INFO_NAME, INFO_OLD, INFO_NEW) and size >= _INFO.size + _HANDLE.size:
                _fsid, held, handle_type = _HANDLE.unpack_from(data, at + _INFO.size)
                start = at + _INFO.size + _HANDLE.size
                handle = struct.pack("=i", handle_type) + data[start : start + held]
                name = data[start + held : at + size].split(b"\0", 1)[0]
                names[kind] = handle, name.decode("utf-8", "replace")
            at += size
        folder, name_ = names.get(INFO_OLD) or names.get(INFO_NAME) or (b"", "")
        new_folder, new_name = names.get(INFO_NEW, (b"", ""))
        yield Told(mask, pid, folder, name_, new_folder, new_name)
        offset += length


class Kernel(Protocol):
    """The calls of the kernel that are used; replaced in the tests."""

    def mark(self, path: str, mask: int, *, folder: bool) -> None:
        """Have the kernel tell what happens to a file, or in a folder."""

    def handle(self, path: str) -> bytes:
        """What the kernel calls a folder in its messages."""

    def read(self, timeout: float) -> bytes:
        """The messages that wait; ``b""`` when none came."""

    def close(self) -> None:
        """End it, with every mark."""


@dataclass(frozen=True)
class Watched:
    """What to watch now: folders with everything in them, and single files that nobody reads."""

    folders: tuple[str, ...] = ()
    lures: tuple[str, ...] = ()


@dataclass
class _Marks:
    folders: dict[bytes, str] = field(default_factory=dict)
    lures: set[str] = field(default_factory=set)
    cut: bool = False


def below(folder: str) -> Iterator[str]:
    """``folder`` and the folders in it, the nearest first, without following links."""
    level = [folder]
    for _ in range(MAX_DEPTH):
        deeper: list[str] = []
        for path in level:
            yield path
            with contextlib.suppress(OSError), os.scandir(path) as entries:
                deeper += [
                    entry.path
                    for entry in entries
                    if entry.is_dir(follow_symlinks=False)
                    and not entry.name.startswith(".")
                    and entry.name not in SKIPPED
                ]
        if not deeper:
            return
        level = deeper


class DocumentChanges:
    """The kernel's messages about documents, as rendered events."""

    def __init__(
        self,
        kernel: Kernel,
        watched: Callable[[], Watched],
        *,
        read: Callable[[int], ProcessInfo | None],
        now: Callable[[], datetime],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.kernel = kernel
        self.watched = watched
        self.read = read
        self.now = now
        self.clock = clock
        self._marks = _Marks()
        self._known: OrderedDict[int, tuple[float, ProcessInfo | None]] = OrderedDict()
        self._count = 0
        self._lost = 0
        self._next = 0.0
        self.look()
        if self._problem is not None and not self._marks.folders:
            raise self._problem

    def look(self) -> None:
        """Mark the folders that are there now. Marking one twice changes nothing."""
        self._problem: OSError | None = None
        wanted = self.watched()
        marks = _Marks()
        # Each folder has its share, so that somebody with very many cannot use up all.
        share = max(1, MAX_FOLDERS // max(1, len(wanted.folders)))
        parts = [list(itertools.islice(below(f), share + 1)) for f in wanted.folders]
        marks.cut = any(len(part) > share for part in parts)
        for path in (p for part in parts for p in part[:share]):
            try:
                handle = self.kernel.handle(path)
                self.kernel.mark(path, CHANGES, folder=True)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError as error:  # another kind of file system may lie below
                self._problem = error
                continue
            marks.folders[handle] = path
        for path in wanted.lures:
            with contextlib.suppress(OSError):
                handle = self.kernel.handle(os.path.dirname(path))  # noqa: PTH120
                self.kernel.mark(path, ACCESS, folder=False)
                marks.lures.add(path)
                marks.folders.setdefault(handle, os.path.dirname(path))  # noqa: PTH120
        self._marks = marks
        self._next = self.clock() + AGAIN_SECONDS

    def wait(self, timeout: float) -> list[RenderedEvent]:
        if self.clock() >= self._next:
            self.look()
        found: list[RenderedEvent] = []
        data = self.kernel.read(timeout)
        while data and len(found) < MAX_EVENTS:
            for told in read_messages(data):
                if told.mask & OVERFLOW:
                    self._lost += 1  # the kernel does not say how many
                    continue
                found += [self._rendered(facts, told.pid) for facts in self._facts(told)]
            data = self.kernel.read(0)
        return found

    def _facts(self, told: Told) -> Iterator[dict[str, Any]]:
        folder = self._marks.folders.get(told.folder)
        if told.mask & ONDIR:
            if told.mask & (CREATE | RENAME | MOVED_TO):  # look into it, and know its new name
                self._next = min(self._next, self.clock() + SOON_SECONDS)
            return
        if folder is None or not told.name:
            return
        path = os.path.join(folder, told.name)  # noqa: PTH118
        if told.mask & ACCESS and path in self._marks.lures:
            yield {"action": "file.accessed", "path": path}
        if ending(told.name) not in WATCHED:
            return
        if told.mask & RENAME:
            yield {"action": "file.renamed", "path": path, "new_name": told.new_name}
        if told.mask & DELETE:
            yield {"action": "file.deleted", "path": path}
        elif told.mask & CREATE:
            yield {"action": "file.created", "path": path}
        elif told.mask & CLOSE_WRITE:
            yield {"action": "file.modified", "path": path}

    def _program(self, pid: int) -> ProcessInfo | None:
        at = self.clock()
        known = self._known.get(pid)
        if known is not None and at - known[0] < KNOWN_SECONDS:
            return known[1]
        info = self.read(pid)
        if info is None and known is not None:
            info = known[1]  # it ended just now; its last changes are its own
        self._known[pid] = at, info
        self._known.move_to_end(pid)
        while len(self._known) > MAX_KNOWN:
            self._known.popitem(last=False)
        return info

    def _rendered(self, facts: dict[str, Any], pid: int) -> RenderedEvent:
        info = self._program(pid)
        self._count += 1
        program = vars(info) if info is not None else {"pid": pid}
        text = json.dumps({"seen": self.now().isoformat(), **facts, "process": program})
        return RenderedEvent(FILE_CHANNEL, self._count, text)

    def take_lost(self) -> int:
        lost, self._lost = self._lost, 0
        return lost

    @property
    def marked(self) -> int:
        return len(self._marks.folders)

    @property
    def note(self) -> str | None:
        if self._marks.cut:
            return f"only the first {MAX_FOLDERS} folders with documents are watched"
        if self._problem is not None:
            return f"some folders are not watched: {missing(self._problem)}"
        return None if self._marks.folders else "no folder with documents was found"

    def close(self) -> None:
        self.kernel.close()


def event_of(text: str, host: str) -> Event:
    """The event of one rendered message (``ValueError``, ``KeyError``, ``TypeError`` if none)."""
    data = json.loads(text)
    seen = datetime.fromisoformat(data["seen"])
    path, program = str(data["path"]), dict(data["process"])
    user, domain = split_user(program.get("user"))
    started = program.get("started")
    extra = {
        "new_name": data.get("new_name"),
        "access_mask": "0x1" if data["action"] == "file.accessed" else None,
        "started": datetime.fromtimestamp(started, tz=UTC).isoformat() if started else None,
        "user_domain": domain,
    }
    parent = {
        key: program[name]
        for key, name in (
            ("pid", "parent"), ("name", "parent_name"), ("executable", "parent_executable"),
        )
        if program.get(name) is not None
    }  # fmt: skip
    return Event.model_validate(
        {
            "id": event_id(LOG_SOURCE, seen, text, FILE_CHANNEL),
            "timestamp": seen,
            "log_source": LOG_SOURCE,
            "event": {"action": data["action"], "category": "file", "outcome": "success"},
            "user": {"name": user},
            "host": host,
            "process": {
                "pid": program["pid"],
                "name": program.get("name") or base_name(program.get("executable")),
                "executable": program.get("executable"),
                "command_line": program.get("command_line"),
                "parent": parent or None,
            },
            "file": {
                "path": path,
                "name": path.rpartition("/")[2],
                "extension": ending(path.rpartition("/")[2]) or None,
            },
            "raw": text,
            "extra": {key: value for key, value in extra.items() if value is not None},
        }
    )


# ---------------------------------------------------------------------- the kernel itself


def missing(error: OSError) -> SubscribeError:
    """Why the kernel does not tell."""
    if error.errno in {errno.EPERM, errno.EACCES}:
        return SubscribeError(ChannelState.DENIED, "the kernel tells file changes to root only")
    reasons = {
        errno.EINVAL: "this kernel is older than 5.17 and does not tell who changes files",
        errno.ENOSYS: "this kernel was built without fanotify",
        errno.ENODEV: "this kind of file system does not tell who changes files",
        errno.EOPNOTSUPP: "this kind of file system does not tell who changes files",
        errno.EXDEV: "this kind of file system does not tell who changes files",
    }
    text = reasons.get(error.errno or 0, f"fanotify: {error.strerror}")
    return SubscribeError(ChannelState.MISSING, text)


class RealKernel:  # pragma: no cover - Linux as root; live tests
    def __init__(self) -> None:
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.fanotify_mark.argtypes = [
            ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p,
        ]  # fmt: skip
        flags = CLOEXEC | NONBLOCK | UNLIMITED_MARKS | REPORT_DIR_FID | REPORT_NAME
        self.fd = self._checked(self.libc.fanotify_init(flags, os.O_RDONLY))

    def _checked(self, result: int) -> int:
        if result < 0:
            number = ctypes.get_errno()
            raise OSError(number, os.strerror(number))
        return result

    def mark(self, path: str, mask: int, *, folder: bool) -> None:
        flags = MARK_ADD | MARK_DONT_FOLLOW | (MARK_ONLYDIR if folder else 0)
        self._checked(self.libc.fanotify_mark(self.fd, flags, mask, _AT_FDCWD, os.fsencode(path)))

    def handle(self, path: str) -> bytes:
        room = ctypes.create_string_buffer(struct.pack("=Ii", MAX_HANDLE, 0), 8 + MAX_HANDLE)
        mount = ctypes.c_int()
        self._checked(
            self.libc.name_to_handle_at(_AT_FDCWD, os.fsencode(path), room, ctypes.byref(mount), 0)
        )
        held, kind = struct.unpack_from("=Ii", room.raw)
        return struct.pack("=i", kind) + room.raw[8 : 8 + held]

    def read(self, timeout: float) -> bytes:
        ready, _, _ = select.select([self.fd], [], [], timeout)
        if not ready:
            return b""
        try:
            return os.read(self.fd, 256 * 1024)
        except BlockingIOError:
            return b""

    def close(self) -> None:
        os.close(self.fd)


def watched_here() -> Watched:
    """Everybody's folders with documents, and their false passwords."""
    from prohori.endpoint.decoys import lures
    from prohori.endpoint.homes import DOCUMENTS as PAPERS
    from prohori.endpoint.homes import homes

    folders: list[str] = []
    files: list[str] = []
    for home in homes():
        folders += [str(path) for path in home.folders.values()]
        files += [str(path) for path in lures(home.path, home.folders.get(PAPERS))]
    return Watched(tuple(folders), tuple(files))


def open_documents(
    now: Callable[[], datetime],
    read: Callable[[int], ProcessInfo | None],
    watched: Callable[[], Watched] = watched_here,
    kernel: Callable[[], Kernel] = RealKernel,
) -> DocumentChanges:
    """Raises :class:`~.hub.SubscribeError` when the kernel does not tell."""
    try:
        opened = kernel()
    except OSError as error:
        raise missing(error) from None
    try:
        return DocumentChanges(opened, watched, read=read, now=now)
    except OSError as error:
        opened.close()
        raise missing(error) from None
