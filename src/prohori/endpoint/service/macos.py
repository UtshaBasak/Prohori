# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Prohori service on a Mac (step 93a, ADR-0185): launchd runs it as root, a socket answers.

It is the service of Linux (:mod:`.linux`) with other hands: ``launchd`` instead of systemd, the
kernel's other way to tell who is at the end of a socket, and other folders. As there, the code has
to belong to root all the way, since the service runs it as root.

It watches and tells. Of the responses only freezing a program and putting a file aside work on a
Mac so far (:mod:`prohori.endpoint.os.macos`).
"""

import contextlib
import os
import plistlib
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.service import linux as shared
from prohori.endpoint.service.layout import MACOS_LAYOUT, Layout, ServiceState
from prohori.endpoint.service.linux import (
    ROOT,
    START_SECONDS,
    InstallError,
    LinuxControl,
    SocketClient,
    SocketServer,
    code_places,
    code_problem,
    installing_user,
    secure_data,
    user_name,
)
from prohori.endpoint.service.protocol import Response

LABEL = "com.prohori.service"
PLIST = Path("/Library/LaunchDaemons/com.prohori.service.plist")
SOCKET_FILE = Path("/var/run/prohori/service.sock")
LOG_FILE = Path("/var/log/prohori.log")
LAUNCHCTL = "/bin/launchctl"
MODULE = "prohori.endpoint.service.macos"

#: From macOS' sys/un.h and sys/ucred.h.
_SOL_LOCAL, _PEER_CREDENTIALS, _PEER_PROCESS = 0, 1, 2
_CREDENTIALS = struct.Struct("=IIhh16I")  # version, user, groups, padding, their numbers


def peer(connection: Any) -> tuple[int, int]:  # noqa: ANN401 - a socket
    """The (process, user) at the other end, as the kernel tells it."""
    raw = connection.getsockopt(_SOL_LOCAL, _PEER_CREDENTIALS, _CREDENTIALS.size)
    version, user = struct.unpack_from("=II", raw)
    if version != 0:
        msg = "the kernel tells who connects in a form Prohori does not know"
        raise OSError(msg)
    pid = struct.unpack("=i", connection.getsockopt(_SOL_LOCAL, _PEER_PROCESS, 4))[0]
    return int(pid), int(user)


def client() -> SocketClient:
    shared._refuse_in_tests()
    return SocketClient(SOCKET_FILE, identify=peer)


def service_available() -> bool:
    return not shared.REAL_SERVICE_BLOCKED and SOCKET_FILE.exists()


def plist(python: str) -> bytes:
    """What launchd is told. ``-I`` keeps Python from reading its environment and the user's
    folders."""
    return plistlib.dumps(
        {
            "Label": LABEL,
            "ProgramArguments": [python, "-I", "-m", MODULE],
            "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False},
            "ThrottleInterval": 5,
            "Umask": 0o077,
            "ExitTimeOut": 90,
            "StandardErrorPath": str(LOG_FILE),
            "ProcessType": "Standard",
        }
    )


def _launchctl(*arguments: str) -> tuple[int, str]:
    shared._refuse_in_tests()
    done = subprocess.run(  # noqa: S603 - a fixed program
        [LAUNCHCTL, *arguments], capture_output=True, text=True, timeout=120, check=False
    )
    return done.returncode, done.stdout + done.stderr


def parse_state(code: int, text: str) -> ServiceState:
    """What ``launchctl print`` says about the service."""
    if code != 0:
        return ServiceState(installed=False)
    state = re.search(r"^\s*state = (.+)$", text, re.MULTILINE)
    pid = re.search(r"^\s*pid = (\d+)$", text, re.MULTILINE)
    running = state is not None and state.group(1).strip() == "running"
    return ServiceState(True, "running" if running else "stopped", int(pid.group(1)) if pid else 0)


def query() -> ServiceState:
    shared._refuse_in_tests()
    state = parse_state(*_launchctl("print", f"system/{LABEL}"))
    if not state.installed and PLIST.exists():
        return ServiceState(True, "stopped")
    return state


class MacControl(LinuxControl):  # pragma: no cover - acts as root; the live tests run it
    """The steps of ``prohori service`` that need root."""

    def __init__(self, layout: Layout = MACOS_LAYOUT) -> None:
        super().__init__(layout)

    def client(self) -> SocketClient:
        return client()

    def machine(self) -> OperatingSystem:
        from prohori.endpoint.os.macos import MacOS

        return MacOS()

    def query(self) -> ServiceState:
        return query()

    def install(self, source: Path, user_sid: str | None) -> None:
        shared._refuse_in_tests()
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
        shared.note_user(self.layout, os.environ.get("SUDO_UID", ""))
        PLIST.write_bytes(plist(sys.executable))
        PLIST.chmod(0o644)

    def start(self) -> None:
        code, said = _launchctl("bootstrap", "system", str(PLIST))
        if code != 0 and query().state != "running":
            _launchctl("kickstart", f"system/{LABEL}")
        deadline = time.monotonic() + START_SECONDS
        while not SOCKET_FILE.exists():
            if time.monotonic() > deadline:
                msg = f"the service did not start; {LOG_FILE} says why ({said.strip()[:200]})"
                raise InstallError(msg)
            time.sleep(0.2)

    def stop(self) -> None:
        _launchctl("bootout", f"system/{LABEL}")
        deadline = time.monotonic() + START_SECONDS
        while SOCKET_FILE.exists() and time.monotonic() < deadline:
            time.sleep(0.2)

    def remove(self, *, keep_data: bool) -> None:
        import shutil

        self.stop()
        PLIST.unlink(missing_ok=True)
        with contextlib.suppress(OSError):  # empty once the socket is gone
            SOCKET_FILE.parent.rmdir()
        if not keep_data:
            LOG_FILE.unlink(missing_ok=True)
            if self.layout.data_dir.is_dir():
                shutil.rmtree(self.layout.data_dir)


# ---------------------------------------------------------------------- the service itself


def make_runner(layout: Layout = MACOS_LAYOUT) -> Any:  # noqa: ANN401  # pragma: no cover - live tests
    import psutil

    from prohori.endpoint import connections
    from prohori.endpoint.checkup.posix import collect
    from prohori.endpoint.lookback import places_macos
    from prohori.endpoint.lookback.linux import run_program
    from prohori.endpoint.os.macos import MacOS
    from prohori.endpoint.os.provenance import Signature
    from prohori.endpoint.sensors import macos
    from prohori.endpoint.sensors.hub import BookmarkStore, SensorHub
    from prohori.endpoint.sensors.poller import ProcessPoller
    from prohori.endpoint.service.core import ServiceCore
    from prohori.endpoint.service.runner import ServiceRunner, open_core
    from prohori.endpoint.service.startupwatch import Look

    def signature(path: str) -> Signature:
        return places_macos.signature_of(path, _both)

    def starts() -> Look:
        _code, admins = run_program(
            ["/usr/bin/dscl", ".", "-read", "/Groups/admin", "GroupMembership"]
        )
        return Look(places_macos.read(places_macos.tree_of_this_mac(), admins))

    def start_core() -> ServiceCore:
        secure_data(layout)
        return open_core(
            MacOS(),
            layout,
            startup=starts,
            startup_judge=places_macos.oddity(signature),
            booted=lambda: datetime.fromtimestamp(psutil.boot_time(), UTC),
            checkup=collect,
            listeners=connections.read,
            vouch=signature,
        )

    def open_server(core: ServiceCore) -> SocketServer:
        SOCKET_FILE.parent.mkdir(mode=0o755, exist_ok=True)
        SOCKET_FILE.parent.chmod(0o755)
        return SocketServer(
            core.handle, path=SOCKET_FILE, user=installing_user(layout), identify=peer
        )

    def open_sensors(core: ServiceCore) -> SensorHub:
        return SensorHub(
            macos.MacEventSource(os.path.realpath(sys.executable)),
            channels=macos.CHANNELS,
            bookmarks=BookmarkStore(layout.bookmark_file),
            parser=macos.MacEventParser(socket.gethostname(), user_name),
            process_channel=macos.CHANNEL,
            own_pids={os.getpid()},
            now=core.machine.now,
            poller=ProcessPoller(),
        )

    return ServiceRunner(start_core, open_server, open_sensors=open_sensors)


def _both(args: list[str]) -> tuple[int, str]:  # pragma: no cover - live tests
    """What a fixed program says on either output: ``codesign`` uses the one for errors."""
    try:
        done = subprocess.run(  # noqa: S603 - fixed programs
            args, capture_output=True, text=True, errors="replace", timeout=30, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return done.returncode, done.stdout + done.stderr


def main() -> None:  # pragma: no cover - runs as root; the live tests run it
    """It always ends without an error: launchd would start it again every five seconds."""
    if os.geteuid() != ROOT:  # type: ignore[attr-defined,unused-ignore]
        print("prohori: the service runs as root, started by launchd", file=sys.stderr)  # noqa: T201
        return
    problem = code_problem(code_places())
    if problem is not None:
        print(f"prohori: {problem}; not started", file=sys.stderr)  # noqa: T201
        return
    runner = make_runner()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: runner.request_stop("stopped by launchd"))
    runner.run()


__all__ = ["MacControl", "Response", "client", "main", "peer", "plist", "query"]

if __name__ == "__main__":  # pragma: no cover
    main()
