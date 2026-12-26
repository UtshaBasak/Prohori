# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the real backends for Windows and Linux share: processes through ``psutil`` and files
through the standard library.

:class:`~prohori.endpoint.os.windows.WindowsOS` and :class:`~prohori.endpoint.os.linux.LinuxOS` add
the firewall, the devices, the screen and what else differs.
"""

import contextlib
import hashlib
import os
import secrets
import shutil
import stat
import subprocess
import sys
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from prohori.endpoint import moving
from prohori.endpoint.os.base import (
    SKIPPED_FOLDERS,
    NotPermittedError,
    OSActionError,
    PathError,
    Priority,
    ProcessChangedError,
    ProcessEntry,
    ProcessNotFoundError,
    ProcessRef,
    ResourceUse,
)
from prohori.endpoint.os.live import live_processes

COMMAND_TIMEOUT = 60.0


class RealMachineBlockedError(RuntimeError):
    """A test tried to use the real Windows backend."""


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: str
    stderr: str


class Runner(Protocol):
    def __call__(self, args: list[str], *, env: Mapping[str, str] | None = None) -> Completed:
        """Run ``args`` (a program and its arguments, no shell) with ``env``."""


def run_command(args: list[str], *, env: Mapping[str, str] | None = None) -> Completed:
    """Run a program with an argument list (never a shell) and capture its output."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        done = subprocess.run(  # noqa: S603 - fixed executables, argument list
            args,
            env=dict(env) if env is not None else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=COMMAND_TIMEOUT,
            check=False,
            creationflags=flags,
        )
    except subprocess.TimeoutExpired:
        msg = f"{Path(args[0]).name} did not answer within {COMMAND_TIMEOUT:g} s"
        raise OSActionError(msg) from None
    return Completed(done.returncode, done.stdout, done.stderr)


_ON_WINDOWS: bool = sys.platform == "win32"
_BINARY = getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)


def _same(a: str, b: str) -> bool:
    return os.path.normcase(a).rstrip("\\/") == os.path.normcase(b).rstrip("\\/")


def _under(path: str, top: str) -> bool:
    """Whether ``path`` is ``top`` or inside it (by name, letter case ignored on Windows)."""
    folder = os.path.normcase(top).rstrip("\\/")
    return _same(path, top) or os.path.normcase(path).startswith(folder + os.sep)


def _plain_folder(folder: str) -> None:
    """Refuse a folder that is a link, a junction or not a folder at all."""
    try:
        info = os.lstat(folder)
    except OSError as error:
        raise PathError(str(error)) from None
    if _is_link(info) or not stat.S_ISDIR(info.st_mode):
        msg = f"{folder} is a link or not a folder"
        raise NotPermittedError(msg)


def handle_path(fd: int, path: str) -> str:
    """Where an open file really is: the handle's final path on Windows, ``/proc`` elsewhere."""
    if _ON_WINDOWS:
        return _final_path(fd, path)
    link = f"/proc/self/fd/{fd}"
    return os.readlink(link) if os.path.exists(link) else os.path.realpath(path)  # noqa: PTH110, PTH115


def _final_path(fd: int, path: str) -> str:  # pragma: no cover - Windows only
    import ctypes
    import ctypes.wintypes
    import msvcrt

    handle = msvcrt.get_osfhandle(fd)  # type: ignore[attr-defined,unused-ignore]
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
    get = kernel32.GetFinalPathNameByHandleW
    types = ctypes.wintypes
    get.argtypes = [types.HANDLE, types.LPWSTR, types.DWORD, types.DWORD]
    get.restype = types.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    length = get(handle, buffer, len(buffer), 0)
    if not length or length >= len(buffer):
        msg = f"cannot tell where {path} is"
        raise NotPermittedError(msg)
    final = buffer.value
    if final.startswith("\\\\?\\UNC\\"):
        return "\\\\" + final[8:]
    return final.removeprefix("\\\\?\\")


def _is_link(info: os.stat_result) -> bool:
    """A symbolic link, a junction or another reparse point."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _one_name(path: str, info: os.stat_result) -> bool:
    """Whether a file has a single name (``scandir`` on Windows does not fill ``st_nlink``)."""
    if info.st_nlink > 1:
        return False
    if info.st_nlink == 1:
        return True
    try:
        return os.lstat(path).st_nlink <= 1
    except OSError:
        return False


def _psutil() -> Any:  # noqa: ANN401 - an optional module
    try:
        import psutil
    except ImportError:
        msg = 'acting on processes needs the endpoint extra: pip install "prohori[endpoint]"'
        raise OSActionError(msg) from None
    return psutil


class LocalOS(ABC):
    """The PC Prohori runs on, as far as it is the same on every system."""

    #: The system's name, for messages.
    system = "the system"
    #: How far two readings of one process's start may differ.
    start_slack = timedelta(0)

    _ps: Any = None

    @property
    def ps(self) -> Any:  # noqa: ANN401
        if self._ps is None:
            self._ps = _psutil()
        return self._ps

    @abstractmethod
    def priority_from(self, value: int) -> Priority:
        """The priority a value of the system stands for."""

    @abstractmethod
    def priority_value(self, priority: Priority) -> int:
        """The system's value for a priority."""

    @abstractmethod
    def join_command(self, arguments: list[str]) -> str:
        """A command line as one text."""

    # ------------------------------------------------------------------ is the PC well?

    #: Starts, does nothing and ends.
    nothing_program: tuple[str, ...] = ("/usr/bin/true",)

    def starts_programs(self, within: float) -> bool:
        # On a thread: while a driver waits for a frozen program, the start itself never returns.
        done = threading.Event()

        def start() -> None:
            try:
                subprocess.run(  # noqa: S603 - a program of the system
                    self.nothing_program,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    timeout=within,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return
            except OSError:
                pass  # it is not there or not allowed: that says nothing about the PC
            done.set()

        threading.Thread(target=start, name="prohori-is-the-pc-well", daemon=True).start()
        return done.wait(within)

    # ------------------------------------------------------------------ clock and processes

    def now(self) -> datetime:
        return datetime.now(UTC)

    def _told(self, ask: Callable[[], Any], otherwise: Any) -> Any:  # noqa: ANN401
        """One fact about a process, or ``otherwise`` when the system refuses it."""
        try:
            return ask()
        except (self.ps.AccessDenied, self.ps.ZombieProcess, OSError):
            return otherwise

    def full_name(self, path: str) -> str:
        """``path`` as the alerts write it. Windows has two names for many folders."""
        return path

    def _entry(self, proc: Any) -> ProcessEntry | None:  # noqa: ANN401
        ps = self.ps
        try:
            with proc.oneshot():
                started = datetime.fromtimestamp(proc.create_time(), UTC)
                name = proc.name()
                # One fact the system does not tell leaves that fact out, never the process: one
                # that is missing from the list is not frozen with its tree.
                exe = self.full_name(self._told(proc.exe, "")) or None
                command = self._told(proc.cmdline, [])
                user = self._told(proc.username, None)
                nice = self._told(proc.nice, None)
                priority = Priority.NORMAL if nice is None else self.priority_from(nice)
                return ProcessEntry(
                    ref=ProcessRef(proc.pid, started),
                    name=name,
                    executable=exe,
                    command_line=self.join_command(command) if command else None,
                    parent_pid=proc.ppid(),
                    user=user,
                    suspended=self._told(proc.status, "") == ps.STATUS_STOPPED,
                    priority=priority,
                )
        except (ps.NoSuchProcess, ps.AccessDenied, ps.ZombieProcess, OSError):
            return None

    def processes(self) -> list[ProcessEntry]:
        found = [self._entry(p) for p in live_processes(self.ps)]
        return sorted((e for e in found if e is not None), key=lambda e: e.pid)

    def resource_use(self) -> list[ResourceUse]:
        found = []
        fields = ["pid", "create_time", "name", "exe", "cpu_times", "memory_info"]
        for process in live_processes(self.ps):
            try:
                info = process.as_dict(fields)
            except self.ps.NoSuchProcess:
                continue
            times, memory = info.get("cpu_times"), info.get("memory_info")
            if not info.get("pid") or info.get("create_time") is None or not times or not memory:
                continue
            started = datetime.fromtimestamp(info["create_time"], UTC)
            seconds = (times.user + times.system) / (os.cpu_count() or 1)
            ref = ProcessRef(info["pid"], started)
            name, path = info.get("name") or "", self.full_name(info.get("exe") or "") or None
            found.append(ResourceUse(ref, name, path, seconds, int(memory.rss)))
        return found

    def process(self, pid: int) -> ProcessEntry | None:
        try:
            return self._entry(self.ps.Process(pid))
        except self.ps.NoSuchProcess:
            return None

    def _resolve(self, ref: ProcessRef) -> Any:  # noqa: ANN401
        ps = self.ps
        try:
            proc = ps.Process(ref.pid)
            started = datetime.fromtimestamp(proc.create_time(), UTC)
        except ps.NoSuchProcess:
            msg = f"no process {ref.pid}"
            raise ProcessNotFoundError(msg) from None
        except ps.AccessDenied as error:
            raise NotPermittedError(str(error)) from None
        if abs(started - ref.started) > self.start_slack:
            msg = f"pid {ref.pid} now belongs to a process started at {started}"
            raise ProcessChangedError(msg)
        return proc

    def _act(self, ref: ProcessRef, act: Callable[[Any], None]) -> None:
        ps = self.ps
        proc = self._resolve(ref)
        try:
            act(proc)
        except ps.NoSuchProcess:
            msg = f"process {ref.pid} ended"
            raise ProcessNotFoundError(msg) from None
        except ps.AccessDenied as error:
            msg = f"{self.system} refused access to process {ref.pid}: {error}"
            raise NotPermittedError(msg) from None

    def process_folder(self, ref: ProcessRef) -> str | None:
        ps = self.ps
        try:
            proc = self._resolve(ref)
            return str(proc.cwd()) or None
        except (OSActionError, ps.NoSuchProcess, ps.AccessDenied, ps.ZombieProcess, OSError):
            return None

    def suspend_process(self, ref: ProcessRef) -> None:
        self._act(ref, lambda p: p.suspend())

    def resume_process(self, ref: ProcessRef) -> None:
        self._act(ref, lambda p: p.resume())

    def kill_process(self, ref: ProcessRef) -> None:
        self._act(ref, lambda p: p.kill())

    def set_priority(self, ref: ProcessRef, priority: Priority) -> None:
        value = self.priority_value(priority)
        self._act(ref, lambda p: p.nice(value))

    # ------------------------------------------------------------------ files

    def move_file(self, source: str, destination: str) -> None:
        src, dst = Path(source), Path(destination)
        if not src.is_file():
            msg = f"no file {source}"
            raise PathError(msg)
        if dst.exists():
            msg = f"{destination} exists"
            raise PathError(msg)
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(src, dst)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        except OSError as error:
            raise PathError(str(error)) from None

    def copy_file(self, source: str, destination: str) -> None:
        src, dst = Path(source), Path(destination)
        if not src.is_file():
            msg = f"no file {source}"
            raise PathError(msg)
        if dst.exists():
            msg = f"{destination} exists"
            raise PathError(msg)
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        except OSError as error:
            raise PathError(str(error)) from None

    def made_as(self, path: str) -> tuple[str, ...]:
        return ()

    def file_exists(self, path: str) -> bool:
        return Path(path).is_file()

    def file_sha256(self, path: str) -> str:
        digest = hashlib.sha256()
        try:
            with Path(path).open("rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(block)
        except FileNotFoundError:
            msg = f"no file {path}"
            raise PathError(msg) from None
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        return digest.hexdigest()

    def write_text(self, path: str, text: str) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        # A name nobody can foresee: a link waiting under it would be followed. A new file is its
        # owner's alone, and one that replaces another keeps that one's rights.
        temporary = target.with_name(f".{secrets.token_hex(6)}.tmp")
        rights = stat.S_IMODE(target.stat().st_mode) if target.exists() else 0o600
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(text.encode("utf-8"))
            temporary.chmod(rights)
            moving.replace(temporary, target)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise

    def replace_text(self, path: str, text: str) -> None:
        self.write_text(path, text)

    def read_text(self, path: str, limit: int = 4 * 1024 * 1024) -> str:
        target = Path(path)
        try:
            info = target.lstat()
        except FileNotFoundError:
            msg = f"no file {path}"
            raise PathError(msg) from None
        attributes = getattr(info, "st_file_attributes", 0)
        if target.is_symlink() or attributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
            msg = f"{path} is a link"
            raise PathError(msg)
        if info.st_size > limit:
            msg = f"{path} is larger than {limit} bytes"
            raise PathError(msg)
        try:
            with target.open(encoding="utf-8", newline="") as handle:
                return handle.read(limit + 1)
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None

    def remove_file(self, path: str) -> None:
        target = Path(path)
        if target.is_symlink():
            msg = f"{path} is a link"
            raise PathError(msg)
        target.unlink(missing_ok=True)

    def list_files(self, folder: str, limit: int) -> list[tuple[str, int]] | None:
        found: list[tuple[str, int]] = []
        pending = [folder]
        while pending:
            top = pending.pop()
            try:
                if _is_link(os.lstat(top)):
                    continue
                entries = list(os.scandir(top))
            except OSError:
                continue
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _is_link(info):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if entry.name.casefold() not in SKIPPED_FOLDERS:
                        pending.append(entry.path)
                elif stat.S_ISREG(info.st_mode) and _one_name(entry.path, info):
                    found.append((entry.path, info.st_size))
                    if len(found) > limit:
                        return None
        return sorted(found)

    def crosses_link(self, root: str, path: str) -> bool:
        # Strings, not Path.resolve(): resolving follows the links this looks for.
        top = os.path.normcase(os.path.abspath(root))  # noqa: PTH100
        target = os.path.normcase(os.path.abspath(path))  # noqa: PTH100
        if not target.startswith(top.rstrip("\\/") + os.sep):
            return True
        folder = os.path.dirname(target)  # noqa: PTH120
        while True:
            try:
                if _is_link(os.lstat(folder)):
                    return True
            except FileNotFoundError:
                pass  # created when the file is put back
            except OSError:
                return True
            if folder == top:
                return False
            folder = os.path.dirname(folder)  # noqa: PTH120

    def copy_into(self, source: str, destination: str, root: str) -> None:
        top, target = os.path.abspath(root), os.path.abspath(destination)  # noqa: PTH100
        if not _under(target, top) or _same(target, top):
            msg = f"{destination} is not inside {root}"
            raise NotPermittedError(msg)
        if not Path(source).is_file():
            msg = f"no file {source}"
            raise PathError(msg)
        _plain_folder(top)
        folder = top
        rest = os.path.relpath(os.path.dirname(target), top)  # noqa: PTH120
        for part in [] if rest == "." else rest.split(os.sep):  # noqa: PTH206
            folder = os.path.join(folder, part)  # noqa: PTH118
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder)  # noqa: PTH102
            _plain_folder(folder)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY
        try:
            fd = os.open(target, flags)
        except FileExistsError:
            msg = f"{destination} exists"
            raise PathError(msg) from None
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        real = target
        try:
            real = handle_path(fd, target)
            if not _under(real, os.path.realpath(top)):
                msg = f"{destination} leads to {real}, outside {root}"
                raise NotPermittedError(msg)
            with Path(source).open("rb") as copied:
                while block := copied.read(1 << 20):
                    view = memoryview(block)
                    while view:
                        view = view[os.write(fd, view) :]
        except BaseException:
            os.close(fd)
            fd = -1
            with contextlib.suppress(OSError):
                os.remove(real)  # noqa: PTH107 - the file this call made (O_EXCL)
            raise
        finally:
            if fd >= 0:
                os.close(fd)

    def remove_within(self, path: str, root: str) -> None:
        top, target = os.path.abspath(root), os.path.abspath(path)  # noqa: PTH100
        if not _under(target, top) or _same(target, top):
            msg = f"{path} is not inside {root}"
            raise NotPermittedError(msg)
        try:
            fd = os.open(target, os.O_RDONLY | _BINARY)
        except FileNotFoundError:
            return
        except PermissionError as error:
            raise NotPermittedError(str(error)) from None
        try:
            real = handle_path(fd, target)
        finally:
            os.close(fd)
        if not _under(real, os.path.realpath(top)):
            msg = f"{path} leads to {real}, outside {root}"
            raise NotPermittedError(msg)
        with contextlib.suppress(FileNotFoundError):
            os.remove(real)  # noqa: PTH107
