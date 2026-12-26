# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Prohori service on Linux (step 77c, ADR-0149): systemd runs it as root, a socket answers.

**Whose code runs.** The service is the Prohori of the Python environment that installed it, so
that environment must belong to root all the way: every folder down to it and every file in it.
Else any program of the user could change the file and be root at the next start. ``install``
checks that and refuses, and so does the service itself each time it starts.

**Who may ask.** The kernel tells the service which user is at the other end of the socket. Root may
do everything; the user who installed the service may read the status and the actions; nobody else
is answered. The client in turn checks that root serves the socket.

**Folders.** All data lies in ``/var/lib/prohori``, open to root only: the log names programs and
files of every user of the PC.
"""

import contextlib
import errno
import os
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint import connections, decoys
from prohori.endpoint.homes import DOCUMENTS, homes
from prohori.endpoint.lookback.places import OPEN_PLACE
from prohori.endpoint.lookback.places_linux import accounts
from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.os.provenance import Signature
from prohori.endpoint.service.control import CommonControl, Sender
from prohori.endpoint.service.layout import LINUX_LAYOUT, Layout, ServiceState
from prohori.endpoint.service.protocol import (
    Caller,
    ProtocolError,
    Request,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service.transport import RequestHandler, call, new_request, serve_one

UNIT = "prohori.service"
UNIT_FILE = Path("/etc/systemd/system/prohori.service")
SOCKET_FILE = Path("/run/prohori/service.sock")
SYSTEMCTL = "/usr/bin/systemctl"
MODULE = "prohori.endpoint.service.linux"
#: Sets the kernel's trace of connections up before the service starts, outside its cage.
NETWORK_MODULE = "prohori.endpoint.sensors.linux_network"
ROOT = 0
#: Files that Python never loads: uv keeps a lock in each environment that everybody may write.
NOT_CODE = frozenset({".lock"})
#: Seconds one request may take to arrive, and the client waits for an answer.
TIMEOUT = 5.0
ANSWER_TIMEOUT = 60.0
#: Requests served at once.
MAX_CONNECTIONS = 8
START_SECONDS = 30.0

#: Set by the unit tests' autouse fixture: no test may reach a Prohori installed on the PC.
REAL_SERVICE_BLOCKED = False

#: ``socket`` and ``os`` with the parts Windows' have not, so that this can be read there too.
_socket: Any = socket
_os: Any = os
_CREDENTIALS = struct.Struct("=iII")  # process, user, group


class InstallError(Exception):
    """Why the service cannot be installed, for people."""


class RealServiceBlockedError(RuntimeError):
    """A test tried to reach the installed service."""


def _refuse_in_tests() -> None:
    if REAL_SERVICE_BLOCKED:
        msg = "tests may not reach the installed Prohori service"
        raise RealServiceBlockedError(msg)


# ---------------------------------------------------------------------- whose code runs


def _changeable(path: str, info: os.stat_result) -> str | None:
    """Why somebody other than root can change ``path``, or ``None``."""
    if info.st_uid != ROOT:
        return f"{path} belongs to user {info.st_uid}, not to root"
    if stat.S_ISLNK(info.st_mode):
        return None  # a link has no rights of its own; its owner is root
    if info.st_mode & stat.S_IWOTH or (info.st_mode & stat.S_IWGRP and info.st_gid != ROOT):
        return f"{path} can be changed by others than root"
    return None


def _way(path: str) -> Iterator[str]:
    """``path`` and every folder above it."""
    while True:
        yield path
        above = os.path.dirname(path)  # noqa: PTH120 - links are not to be resolved
        if above == path:
            return
        path = above


def code_problem(
    places: Iterable[str], *, lstat: Callable[[str], os.stat_result] = os.lstat
) -> str | None:
    """Why the code in ``places`` could be changed by somebody other than root, or ``None``. Each
    place is checked as written and where it leads, with everything above and below it."""
    seen: set[str] = set()
    for place in places:
        for start in (os.path.abspath(place), os.path.realpath(place)):  # noqa: PTH100
            for path in _way(start):
                if path in seen:
                    break
                seen.add(path)
                try:
                    problem = _changeable(path, lstat(path))
                except FileNotFoundError:
                    continue
                if problem is not None:
                    return problem
        for top, folders, files in os.walk(os.path.realpath(place)):
            for name in (*folders, *(f for f in files if f not in NOT_CODE)):
                inner = os.path.join(top, name)  # noqa: PTH118
                if (problem := _changeable(inner, lstat(inner))) is not None:
                    return problem
    return None


def code_places() -> list[str]:
    """Where this Python takes its code from: the interpreter, its library and the packages."""
    packages = {str(p) for p in sys.path if p}
    prohori = str(Path(__file__).resolve().parents[2])
    return sorted({sys.executable, sys.prefix, prohori, *packages})


# ---------------------------------------------------------------------- the unit

_PLAIN_PATH = re.compile(r"/[A-Za-z0-9_./+-]+")


def unit_text(python: str) -> str:
    """The systemd unit. ``-I`` keeps Python from reading its environment and the user's folders."""
    if not _PLAIN_PATH.fullmatch(python):
        msg = f"the path {python!r} has characters systemd would read as something else"
        raise InstallError(msg)
    return f"""[Unit]
Description=Prohori protection
Documentation=https://github.com/UtshaBasak/Prohori/blob/main/docs/ENDPOINT.md#linux
After=systemd-journald.service

[Service]
Type=exec
ExecStartPre=-+{python} -I -m {NETWORK_MODULE} on
ExecStart={python} -I -m {MODULE}
ExecStopPost=-+{python} -I -m {NETWORK_MODULE} off
Restart=on-failure
RestartSec=5
TimeoutStopSec=90
RuntimeDirectory=prohori
RuntimeDirectoryMode=0755
UMask=0077
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
"""


def _run(*arguments: str) -> str:
    _refuse_in_tests()
    done = subprocess.run(  # noqa: S603 - a fixed program
        [SYSTEMCTL, *arguments],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    if done.returncode != 0:
        raise InstallError(" ".join(done.stderr.split())[:300] or "systemctl failed")
    return done.stdout


def parse_state(text: str) -> ServiceState:
    """What ``systemctl show`` says, in the words used for Windows too."""
    facts = dict(line.partition("=")[::2] for line in text.splitlines())
    if facts.get("LoadState") != "loaded":
        return ServiceState(installed=False)
    active = facts.get("ActiveState", "")
    state = {"active": "running", "inactive": "stopped"}.get(active, active)
    pid = facts.get("MainPID", "")
    command = facts.get("ExecStart", "")
    return ServiceState(True, state, int(pid) if pid.isdigit() else 0, command)


def query() -> ServiceState:
    """The service's state; any user may ask."""
    if REAL_SERVICE_BLOCKED or not Path(SYSTEMCTL).exists():
        return ServiceState(installed=False)
    try:
        return parse_state(_run("show", UNIT, "--property=LoadState,ActiveState,MainPID,ExecStart"))
    except InstallError:
        return ServiceState(installed=False)


# ---------------------------------------------------------------------- folders


def secure_data(layout: Layout) -> None:
    """Make Prohori's folders, each belonging to root and open to nobody else. A link or a file in
    the place of one is refused."""
    for folder, _windows_list in layout.folders():
        with contextlib.suppress(FileExistsError):
            folder.mkdir(mode=0o700)
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != _os.geteuid():
            msg = f"{folder} is not a folder of root"
            raise InstallError(msg)
        folder.chmod(0o700)


def _user_file(layout: Layout) -> Path:
    return layout.state_dir / "user"


def note_user(layout: Layout, user: str) -> None:
    """Note who called ``sudo`` to install: that user may read the status."""
    if user.isdigit() and user != str(ROOT):
        _user_file(layout).write_text(user, encoding="ascii")
    else:
        _user_file(layout).unlink(missing_ok=True)


def installing_user(layout: Layout = LINUX_LAYOUT) -> int | None:
    """The number of the user who may read the status, as noted at the install."""
    try:
        text = _user_file(layout).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None
    return int(text) if text.isdigit() and len(text) <= 10 else None


# ---------------------------------------------------------------------- the socket


def peer(connection: Any) -> tuple[int, int]:  # noqa: ANN401 - a socket
    """The (process, user) at the other end, as the kernel tells it."""
    raw = connection.getsockopt(_socket.SOL_SOCKET, _socket.SO_PEERCRED, _CREDENTIALS.size)
    pid, user, _group = _CREDENTIALS.unpack(raw)
    return pid, user


def user_name(number: int) -> str:
    try:
        import pwd

        return str(pwd.getpwuid(number).pw_name)  # type: ignore[attr-defined,unused-ignore]
    except (ImportError, KeyError):
        return str(number)


class _Channel:
    """One deadline for the whole request: a byte every few seconds must not hold a place."""

    def __init__(self, connection: Any, timeout: float) -> None:  # noqa: ANN401 - a socket
        self.connection = connection
        self.timeout = timeout
        self.until = time.monotonic() + timeout

    def read(self, size: int) -> bytes:
        self.connection.settimeout(max(0.001, self.until - time.monotonic()))
        return bytes(self.connection.recv(min(size, 65536)))

    def write(self, data: bytes) -> None:
        self.connection.settimeout(self.timeout)
        self.connection.sendall(data)


class SocketServer:
    """Answers root, and the installing user; the core decides what each may do."""

    def __init__(
        self,
        handler: RequestHandler,
        *,
        path: Path = SOCKET_FILE,
        user: int | None = None,
        identify: Callable[[Any], tuple[int, int]] = peer,
        timeout: float = TIMEOUT,
    ) -> None:
        if path == SOCKET_FILE:
            _refuse_in_tests()
        self.handler = handler
        self.path = path
        self.admitted = frozenset({ROOT} if user is None else {ROOT, user})
        self.identify = identify
        self.timeout = timeout
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        #: Root has places of its own, so that a user's programs cannot keep it out.
        self._roots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._listener: Any = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        # Only root may write to the folder, so what lies there is from an earlier run.
        self.path.unlink(missing_ok=True)
        listener = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        try:
            listener.bind(str(self.path))
            self.path.chmod(0o666)  # everybody may knock; who is answered is decided below
            listener.listen(16)
        except BaseException:
            listener.close()
            raise
        self._listener = listener
        self._thread = threading.Thread(target=self._accept, name="socket", daemon=True)
        self._thread.start()

    def _accept(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return  # closed by stop()
            # A stranger is turned away before a place is taken, so that nobody can fill them up.
            try:
                pid, user = self.identify(connection)
            except OSError:
                connection.close()
                continue
            slots = self._roots if user == ROOT else self._slots
            if user not in self.admitted or not slots.acquire(blocking=False):
                connection.close()
                continue
            caller = Caller(user_name(user), elevated=user == ROOT, pid=pid)
            threading.Thread(
                target=self._serve, args=(connection, caller, slots), daemon=True
            ).start()

    def _serve(
        self,
        connection: Any,  # noqa: ANN401 - a socket
        caller: Caller,
        slots: threading.BoundedSemaphore,
    ) -> None:
        try:
            with contextlib.suppress(OSError):  # hung up or too slow
                serve_one(_Channel(connection, self.timeout), caller, self._locked)
        finally:
            connection.close()
            slots.release()

    def _locked(self, request: Request, caller: Caller) -> Response:
        with self._lock:
            return self.handler(request, caller)

    def stop(self) -> None:
        if self._listener is None:
            return
        with contextlib.suppress(OSError):
            self._listener.shutdown(_socket.SHUT_RDWR)  # wakes accept()
        self._listener.close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self.path.unlink(missing_ok=True)


NO_ANSWER = (
    "the Prohori service gave no answer; it answers root and the user who installed it only "
    "(try with sudo)"
)


class SocketClient:
    """Sends requests to the service, after checking that root is at the other end."""

    def __init__(
        self,
        path: Path = SOCKET_FILE,
        *,
        server: int = ROOT,
        identify: Callable[[Any], tuple[int, int]] = peer,
    ) -> None:
        if path == SOCKET_FILE:
            _refuse_in_tests()
        self.path = path
        self.server = server
        self.identify = identify

    def send(self, cmd: str, **args: object) -> Response:
        with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as connection:
            connection.settimeout(ANSWER_TIMEOUT)
            try:
                connection.connect(str(self.path))
            except (FileNotFoundError, ConnectionRefusedError):
                msg = "the Prohori service is not running"
                raise ServiceUnavailableError(msg) from None
            try:
                pid, user = self.identify(connection)
            except OSError:  # macOS: the service has hung up already
                raise ServiceUnavailableError(NO_ANSWER) from None
            if user != self.server:
                msg = f"the Prohori socket is served by process {pid} of user {user}, not by root"
                raise UntrustedServerError(msg)
            try:
                return call(_Channel(connection, ANSWER_TIMEOUT), new_request(cmd, **args))
            except (ConnectionError, ProtocolError):
                raise ServiceUnavailableError(NO_ANSWER) from None
            except OSError as error:
                if error.errno != errno.ENOTCONN:
                    raise
                raise ServiceUnavailableError(NO_ANSWER) from None


def service_available() -> bool:
    return not REAL_SERVICE_BLOCKED and SOCKET_FILE.exists()


# ---------------------------------------------------------------------- the administrator's steps


def is_root() -> bool:
    return bool(_os.geteuid() == ROOT)


class LinuxControl(CommonControl):  # pragma: no cover - acts as root; the live tests run it
    """The steps of ``prohori service`` that need root."""

    def __init__(self, layout: Layout = LINUX_LAYOUT) -> None:
        self.layout = layout

    def client(self) -> Sender:
        return SocketClient()

    def machine(self) -> OperatingSystem:
        from prohori.endpoint.os.linux import LinuxOS

        return LinuxOS()

    def query(self) -> ServiceState:
        return query()

    def install(self, source: Path, user_sid: str | None) -> None:
        _refuse_in_tests()
        text = unit_text(sys.executable)
        try:
            import psutil  # noqa: F401 - the endpoint extra
        except ImportError:
            msg = 'the service needs the endpoint extra: pip install "prohori[endpoint]"'
            raise InstallError(msg) from None
        problem = code_problem(code_places())
        if problem is not None:
            msg = f"{problem}; the service runs as root, so its code must be root's"
            raise InstallError(msg)
        secure_data(self.layout)
        note_user(self.layout, os.environ.get("SUDO_UID", ""))
        UNIT_FILE.write_text(text, encoding="utf-8")
        UNIT_FILE.chmod(0o644)
        _run("daemon-reload")
        _run("enable", UNIT)

    def start(self) -> None:
        _run("start", UNIT)
        deadline = time.monotonic() + START_SECONDS
        while not SOCKET_FILE.exists():
            if time.monotonic() > deadline or query().state not in {"running", "activating"}:
                msg = f"the service did not start; `journalctl -u {UNIT}` says why"
                raise InstallError(msg)
            time.sleep(0.2)

    def stop(self) -> None:
        _run("stop", UNIT)

    def remove(self, *, keep_data: bool) -> None:
        _refuse_in_tests()
        if UNIT_FILE.exists():
            _run("disable", "--now", UNIT)
            UNIT_FILE.unlink()
            _run("daemon-reload")
        if not keep_data and self.layout.data_dir.is_dir():
            shutil.rmtree(self.layout.data_dir)

    # Sysmon is Windows' own.

    def sysmon_state(self) -> Any:  # noqa: ANN401
        raise NotImplementedError

    def sysmon_config(self) -> Path | None:
        return None

    def backup_sysmon(self, state: Any) -> Path | None:  # noqa: ANN401
        return None

    def enable_sysmon(self) -> bool:
        raise NotImplementedError

    def builtin_sysmon(self) -> Path | None:
        return None

    def apply_sysmon(self, binary: Path, config: Path, *, install: bool, accept_eula: bool) -> None:
        raise NotImplementedError


# ---------------------------------------------------------------------- the service itself


def find_decoys(passwd: Path = Path("/etc/passwd")) -> dict[str, decoys.Kind]:
    """The decoy files and false passwords of everybody who can sign in."""
    found: dict[str, decoys.Kind] = {}
    for home in homes(passwd):
        found |= decoys.find(home.path, home.with_decoys, home.folders.get(DOCUMENTS))
    return found


def intel_folder(layout: Layout = LINUX_LAYOUT) -> Path | None:
    """Where ``prohori intel update`` puts the installing user's lists, unless told otherwise."""
    home = home_of_user(installing_user(layout))
    return home / ".cache" / "prohori" / "intel" if home is not None else None


def home_of_user(number: int | None, passwd: Path = Path("/etc/passwd")) -> Path | None:
    if number is None:
        return None
    try:
        known = accounts(passwd.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    return next((Path(a.home) for a in known if a.number == number), None)


#: Tools that run what developers write. Many are installed below the home folder, and they wait for
#: calls and ask servers at regular times all day.
_LANGUAGES = re.compile(
    r"/(?:node|deno|bun|python[\d.]*|ruby[\d.]*|java|go|cargo|rustc|dotnet|code|electron)$"
)
_IN_A_HOME = re.compile(r"/(?:home/[^/]+|root)/")


def vouch(program: str) -> Signature:
    """Programs of Linux carry no signature. What lies in a folder that only root can write to
    came with a package or was put there by root."""
    if not OPEN_PLACE.match(program):
        return Signature.VALID
    if _IN_A_HOME.match(program) and _LANGUAGES.search(program):
        return Signature.VALID
    return Signature.NONE


def _holder(machine: Any) -> Callable[[int, str | None], object]:  # noqa: ANN401
    """Puts a blocked program that is started again back into its cage."""
    held: Callable[[int, str | None], object] = machine.cages.hold
    return held


def make_runner(layout: Layout = LINUX_LAYOUT) -> Any:  # noqa: ANN401  # pragma: no cover - live tests
    import psutil

    from prohori.endpoint.checkup.posix import collect
    from prohori.endpoint.lookback import places_linux
    from prohori.endpoint.os.linux import LinuxOS
    from prohori.endpoint.sensors.hub import BookmarkStore, SensorHub
    from prohori.endpoint.sensors.linux import (
        LINUX_CHANNELS,
        PROCESS_CHANNEL,
        LinuxEventParser,
        LinuxEventSource,
    )
    from prohori.endpoint.sensors.poller import ProcessPoller
    from prohori.endpoint.service import screen_linux
    from prohori.endpoint.service.core import ServiceCore
    from prohori.endpoint.service.runner import ServiceRunner, open_core
    from prohori.endpoint.service.startupwatch import Look as StartupLook

    def booted() -> datetime:
        return datetime.fromtimestamp(psutil.boot_time(), UTC)

    def start_core() -> ServiceCore:
        secure_data(layout)
        machine = LinuxOS()
        tree = places_linux.Tree(packaged=machine.packages)

        def starts() -> StartupLook:
            machine.packages.forget()  # an update may have brought new files
            tree.not_read = {}
            return StartupLook(places_linux.read(tree))

        return open_core(
            machine,
            layout,
            startup=starts,
            startup_judge=places_linux.oddity(tree),
            decoys=find_decoys,
            blocklists=lambda: intel_folder(layout),
            listeners=connections.read,
            vouch=vouch,
            booted=booted,
            checkup=collect,
            screen=screen_linux.for_user(installing_user(layout)),
        )

    def open_server(core: ServiceCore) -> SocketServer:
        return SocketServer(core.handle, user=installing_user(layout))

    def open_sensors(core: ServiceCore) -> SensorHub:
        return SensorHub(
            LinuxEventSource(core.machine.now, _holder(core.machine)),
            channels=LINUX_CHANNELS,
            bookmarks=BookmarkStore(layout.bookmark_file),
            parser=LinuxEventParser(),
            process_channel=PROCESS_CHANNEL,
            own_pids={os.getpid()},
            now=core.machine.now,
            poller=ProcessPoller(),
        )

    return ServiceRunner(start_core, open_server, open_sensors=open_sensors)


def main() -> int:  # pragma: no cover - runs as root; the live tests run it
    if not is_root():
        print("prohori: the service runs as root, started by systemd", file=sys.stderr)  # noqa: T201
        return 2
    problem = code_problem(code_places())
    if problem is not None:
        print(f"prohori: {problem}; not started", file=sys.stderr)  # noqa: T201
        return 1
    runner = make_runner()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: runner.request_stop("stopped by systemd"))
    runner.run()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
