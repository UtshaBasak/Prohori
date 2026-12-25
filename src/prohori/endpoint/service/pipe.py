# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The named pipe between the Prohori service and its clients (Windows only).

**Server side.**

- The pipe's access list lets in SYSTEM, Administrators and the user who installed Prohori (the
  installer stores that user's SID with the service), and denies network logons; remote clients
  are rejected outright.
- The first instance is created with ``FILE_FLAG_FIRST_PIPE_INSTANCE``, so if another program
  already holds the name the service refuses to start rather than share it.
- Who is calling is read from the caller's own token, by impersonating it for a moment
  (identification level only, reverted in a ``finally``). Elevation is ``TokenElevation``, not
  membership of Administrators, which a filtered admin token also shows.
- Each connection has a read timeout and a size limit, and at most ``instances`` are served at
  once.

**Client side.** Any program can create a pipe with Prohori's name before the service starts, to
show a fake "protected" status or swallow commands. So the client asks Windows which process
serves the pipe, asks the service control manager which process runs the ``Prohori`` service and
from which file, and refuses unless they are the same process and the file is the installed one
under ``C:\\Program Files\\Prohori`` (only an administrator can install or change a service).
The service control manager answers ordinary users too, where Windows would not show them a
SYSTEM process's path. The client also connects at identification level, so a fake server could
not act as the user even if it got that far.
"""

import contextlib
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32api
import win32event
import win32file
import win32pipe
import win32security
import win32service
import winerror

from prohori.endpoint.service.layout import DEFAULT_LAYOUT, SERVICE_NAME, server_problem
from prohori.endpoint.service.protocol import (
    HEADER,
    Caller,
    Request,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service.transport import (
    RequestHandler,
    call,
    new_request,
    read_exact,
    serve_one,
)

PIPE_NAME = r"\\.\pipe\prohori-service-v1"
#: Where the installed service lives (R6); a server elsewhere is not trusted.
INSTALL_DIR = DEFAULT_LAYOUT.install_dir
DEFAULT_INSTANCES = 4
DEFAULT_TIMEOUT_MS = 5000
#: How long a command waits for the answer. Letting go of many programs takes a while, since each
#: rule of the firewall is a PowerShell of its own.
ANSWER_TIMEOUT_MS = 180_000
BUFFER_BYTES = 64 * 1024

_FIRST_PIPE_INSTANCE = 0x00080000
_REJECT_REMOTE_CLIENTS = 0x00000008
_SQOS_PRESENT = 0x00100000
_IDENTIFICATION = 0x00010000

#: Set by the unit tests' autouse fixture: the production pipe name is never used from a test,
#: so a test can never talk to a Prohori service the owner installed.
PRODUCTION_PIPE_BLOCKED = False


class PipeTakenError(Exception):
    """Another program already holds the pipe name."""


class RealServiceBlockedError(RuntimeError):
    """A test tried to reach the production pipe."""


def access_list(user_sid: str | None) -> str:
    """The pipe's security descriptor: SYSTEM, Administrators and the user; no network logons.

    Without a user (none was stored at install), only SYSTEM and Administrators may connect.
    """
    user = f"(A;;GRGW;;;{user_sid})" if user_sid else ""
    return f"D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA){user}"


def current_user_sid() -> str:
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
    return str(win32security.ConvertSidToStringSid(sid))


#: A Windows handle (``PyHANDLE``). It is kept as the object, never turned into an int: the
#: object closes the handle when it is garbage-collected.
Handle = Any


def _event() -> Handle:
    return win32event.CreateEvent(None, True, False, None)


class _OverlappedChannel:
    """A pipe handle with one deadline for reading what the other side says, however many pieces it
    comes in, and one for each piece that is written."""

    def __init__(self, handle: Handle, timeout_ms: int) -> None:
        self.handle = handle
        self.timeout_ms = timeout_ms
        self.until = time.monotonic() + timeout_ms / 1000

    def _wait(self, overlapped: Any, *, reading: bool) -> int:  # noqa: ANN401 - an OVERLAPPED
        left = max(0, int(1000 * (self.until - time.monotonic())))
        wait = left if reading else self.timeout_ms
        done = win32event.WaitForSingleObject(overlapped.hEvent, wait)
        if done != win32event.WAIT_OBJECT_0:
            win32file.CancelIo(self.handle)
            msg = "the other side was too slow"
            raise TimeoutError(msg)
        return int(win32file.GetOverlappedResult(self.handle, overlapped, False))

    def read(self, size: int) -> bytes:
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = _event()
        buffer = win32file.AllocateReadBuffer(min(size, BUFFER_BYTES))
        try:
            win32file.ReadFile(self.handle, buffer, overlapped)
            count = self._wait(overlapped, reading=True)
        except pywintypes.error as error:
            if error.winerror in {winerror.ERROR_BROKEN_PIPE, winerror.ERROR_PIPE_NOT_CONNECTED}:
                return b""
            raise
        finally:
            win32api.CloseHandle(overlapped.hEvent)
        return bytes(buffer[:count])

    def write(self, data: bytes) -> None:
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = _event()
        try:
            win32file.WriteFile(self.handle, data, overlapped)
            self._wait(overlapped, reading=False)
        finally:
            win32api.CloseHandle(overlapped.hEvent)


class _Prefixed:
    """A channel with some bytes already read from it put back in front."""

    def __init__(self, prefix: bytes, channel: _OverlappedChannel) -> None:
        self.prefix = prefix
        self.channel = channel

    def read(self, size: int) -> bytes:
        if self.prefix:
            chunk, self.prefix = self.prefix[:size], self.prefix[size:]
            return chunk
        return self.channel.read(size)

    def write(self, data: bytes) -> None:
        self.channel.write(data)


def caller_of(handle: Handle) -> Caller:
    """Who is on the other end of a connected pipe, from their token."""
    pid = int(win32pipe.GetNamedPipeClientProcessId(handle))
    win32security.ImpersonateNamedPipeClient(handle)
    try:
        token = win32security.OpenThreadToken(
            win32api.GetCurrentThread(), win32security.TOKEN_QUERY, True
        )
        elevated = bool(win32security.GetTokenInformation(token, win32security.TokenElevation))
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        user = str(win32security.ConvertSidToStringSid(sid))
    finally:
        win32security.RevertToSelf()
    return Caller(user=user, elevated=elevated, pid=pid)


class PipeServer:
    """Serves requests on a named pipe from ``instances`` threads, one request per connection."""

    def __init__(
        self,
        handler: RequestHandler,
        *,
        name: str = PIPE_NAME,
        user_sid: str | None,
        instances: int = DEFAULT_INSTANCES,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ) -> None:
        self.handler = handler
        self.name = name
        self.descriptor = access_list(user_sid)
        self.instances = instances
        self.timeout_ms = timeout_ms
        self._lock = threading.Lock()
        self._stop = _event()
        self._threads: list[threading.Thread] = []
        self._handles: list[Handle] = []

    def _create(self, first: bool) -> Handle:
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = (
            win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
                self.descriptor, win32security.SDDL_REVISION_1
            )
        )
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | win32file.FILE_FLAG_OVERLAPPED
        if first:
            open_mode |= _FIRST_PIPE_INSTANCE
        pipe_mode = (
            win32pipe.PIPE_TYPE_BYTE
            | win32pipe.PIPE_READMODE_BYTE
            | win32pipe.PIPE_WAIT
            | _REJECT_REMOTE_CLIENTS
        )
        try:
            return win32pipe.CreateNamedPipe(
                self.name,
                open_mode,
                pipe_mode,
                self.instances,
                BUFFER_BYTES,
                BUFFER_BYTES,
                0,
                attributes,
            )
        except pywintypes.error as error:
            if first and error.winerror == winerror.ERROR_ACCESS_DENIED:
                msg = f"another program already holds {self.name}"
                raise PipeTakenError(msg) from None
            raise

    def start(self) -> None:
        for index in range(self.instances):
            self._handles.append(self._create(first=index == 0))
        for handle in self._handles:
            thread = threading.Thread(target=self._loop, args=(handle,), daemon=True)
            thread.start()
            self._threads.append(thread)

    def _accept(self, handle: Handle) -> bool:
        overlapped = pywintypes.OVERLAPPED()
        overlapped.hEvent = _event()
        try:
            result = win32pipe.ConnectNamedPipe(handle, overlapped)
            if result == winerror.ERROR_PIPE_CONNECTED:
                return True
            which = win32event.WaitForMultipleObjects(
                [overlapped.hEvent, self._stop], False, win32event.INFINITE
            )
            if which != win32event.WAIT_OBJECT_0:
                win32file.CancelIo(handle)
                return False
            win32file.GetOverlappedResult(handle, overlapped, False)
            return True
        finally:
            win32api.CloseHandle(overlapped.hEvent)

    def _loop(self, handle: Handle) -> None:
        while self._accept(handle):
            try:
                channel = _OverlappedChannel(handle, self.timeout_ms)
                # Windows lets a server impersonate its client only after reading from it, so
                # the header is read first and handed back to the framing code.
                header = read_exact(channel, HEADER.size)
                caller = caller_of(handle)
                serve_one(_Prefixed(header, channel), caller, self._locked)
                # Not FlushFileBuffers: it waits for ever for a client that does not read, and a
                # few of those made the service deaf. A client that has its answer hangs up.
                channel.until = time.monotonic() + self.timeout_ms / 1000
                channel.read(1)
            except Exception:  # noqa: S110 - whatever one client sends, the next one is served
                pass
            finally:
                with contextlib.suppress(pywintypes.error):
                    win32pipe.DisconnectNamedPipe(handle)

    def _locked(self, request: Request, caller: Caller) -> Response:
        with self._lock:
            return self.handler(request, caller)

    def stop(self) -> None:
        win32event.SetEvent(self._stop)
        for thread in self._threads:
            thread.join(timeout=5)
        for handle in self._handles:
            with contextlib.suppress(pywintypes.error):
                win32api.CloseHandle(handle)
        self._handles.clear()


# ---------------------------------------------------------------------- client


def service_process(name: str = SERVICE_NAME) -> tuple[int | None, str | None]:
    """The process id (0 when stopped) and command line of the service ``name``, or
    ``(None, None)`` if no such service is installed."""
    try:
        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
    except pywintypes.error:
        return None, None
    try:
        service = win32service.OpenService(
            manager,
            name,
            win32service.SERVICE_QUERY_STATUS | win32service.SERVICE_QUERY_CONFIG,
        )
    except pywintypes.error:
        win32service.CloseServiceHandle(manager)
        return None, None
    try:
        status = win32service.QueryServiceStatusEx(service)
        config = win32service.QueryServiceConfig(service)
    finally:
        win32service.CloseServiceHandle(service)
        win32service.CloseServiceHandle(manager)
    pid = status["ProcessId"]  # type: ignore[index]  # a dict, typed as a tuple
    return int(pid), str(config[3])


def installed_server(pid: int) -> None:
    """Refuse a pipe server that is not the process running the installed Prohori service."""
    service_pid, command_line = service_process()
    problem = server_problem(pid, service_pid, command_line)
    if problem is not None:
        raise UntrustedServerError(problem)


class PipeClient:
    """Sends requests to the service; checks the server before sending anything."""

    def __init__(
        self,
        name: str = PIPE_NAME,
        *,
        verify: Callable[[int], None] = installed_server,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        answer_ms: int = ANSWER_TIMEOUT_MS,
    ) -> None:
        if name == PIPE_NAME and PRODUCTION_PIPE_BLOCKED:
            msg = "tests may not talk to the installed Prohori service"
            raise RealServiceBlockedError(msg)
        self.name = name
        self.verify = verify
        self.timeout_ms = timeout_ms
        self.answer_ms = answer_ms

    def _open(self) -> Handle:
        for _attempt in range(2):
            try:
                return win32file.CreateFile(
                    self.name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    _SQOS_PRESENT | _IDENTIFICATION | win32file.FILE_FLAG_OVERLAPPED,
                    None,
                )
            except pywintypes.error as error:
                if error.winerror == winerror.ERROR_FILE_NOT_FOUND:
                    msg = "the Prohori service is not running"
                    raise ServiceUnavailableError(msg) from None
                if error.winerror != winerror.ERROR_PIPE_BUSY:
                    raise
                with contextlib.suppress(pywintypes.error):
                    win32pipe.WaitNamedPipe(self.name, self.timeout_ms)
        msg = "the Prohori service is busy; try again"
        raise ServiceUnavailableError(msg)

    def send(self, cmd: str, **args: object) -> Response:
        handle = self._open()
        try:
            self.verify(int(win32pipe.GetNamedPipeServerProcessId(handle)))
            return call(_OverlappedChannel(handle, self.answer_ms), new_request(cmd, **args))
        except TimeoutError:
            msg = "the Prohori service does not answer; it may be busy, so try again"
            raise ServiceUnavailableError(msg) from None
        finally:
            win32api.CloseHandle(handle)


def service_available(name: str = PIPE_NAME) -> bool:
    """Whether something listens on the pipe (checked again, and verified, by the client)."""
    if name == PIPE_NAME and PRODUCTION_PIPE_BLOCKED:
        return False
    try:
        win32pipe.WaitNamedPipe(name, 1)
    except pywintypes.error as error:
        return error.winerror == winerror.ERROR_SEM_TIMEOUT
    return True
