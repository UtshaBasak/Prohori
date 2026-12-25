# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Linux service without systemd and without root: whose code runs, the unit, the socket."""

import contextlib
import errno
import os
import stat
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from prohori.endpoint.service import linux as x
from prohori.endpoint.service import protocol
from prohori.endpoint.service.layout import LINUX_LAYOUT, Layout, keys_for
from prohori.endpoint.service.protocol import Caller, ErrorCode, Request, Response

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="needs Linux' sockets")
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX files")


def test_the_real_service_is_out_of_reach_of_tests() -> None:
    assert not x.query().installed
    assert not x.service_available()
    for start in (x.SocketClient, lambda: x.SocketServer(lambda *_: None)):  # type: ignore[arg-type]
        with pytest.raises(x.RealServiceBlockedError):
            start()
    with pytest.raises(x.RealServiceBlockedError):
        x.LinuxControl().remove(keep_data=False)


# ---------------------------------------------------------------------- whose code runs


def info(mode: int = 0o100644, uid: int = 0, gid: int = 0) -> Any:
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


@pytest.mark.parametrize(
    ("facts", "said"),
    [
        (info(), None),
        (info(stat.S_IFDIR | 0o775), None),  # the group is root's own
        (info(stat.S_IFLNK | 0o777), None),
        (info(uid=1000), "belongs to user 1000"),
        (info(stat.S_IFLNK | 0o777, uid=1000), "belongs to user 1000"),
        (info(0o100666), "can be changed by others"),
        (info(stat.S_IFDIR | 0o1777), "can be changed by others"),  # like /tmp
        (info(0o100664, gid=50), "can be changed by others"),
    ],
)
def test_who_can_change_the_code(facts: Any, said: str | None) -> None:
    problem = x._changeable("/opt/prohori/x", facts)
    assert problem is None if said is None else said in (problem or "")


@posix_only
def test_one_file_of_a_user_is_enough_to_refuse(tmp_path: Path) -> None:
    code = tmp_path / "env" / "lib"
    code.mkdir(parents=True)
    (code / "good.py").write_text("")
    (code / "bad.py").write_text("")

    def lstat(path: str) -> Any:
        real = os.lstat(path)
        mode = stat.S_IFMT(real.st_mode) | 0o755
        return info(mode, uid=1000 if path.endswith(("bad.py", ".lock")) else 0)

    assert "bad.py" in (x.code_problem([str(tmp_path / "env")], lstat=lstat) or "")
    (code / "bad.py").rename(code / ".lock")
    assert x.code_problem([str(tmp_path / "env"), str(tmp_path / "gone")], lstat=lstat) is None


def test_the_place_of_the_code_is_looked_at() -> None:
    places = x.code_places()
    assert sys.executable in places
    assert any(Path(p, "endpoint", "service", "linux.py").is_file() for p in places)


# ---------------------------------------------------------------------- the unit


def test_the_unit_runs_an_isolated_python() -> None:
    text = x.unit_text("/opt/prohori/bin/python3.13")
    assert f"ExecStart=/opt/prohori/bin/python3.13 -I -m {x.MODULE}\n" in text
    before = "/opt/prohori/bin/python3.13 -I -m prohori.endpoint.sensors.linux_network"
    assert f"ExecStartPre=-+{before} on\n" in text
    assert f"ExecStopPost=-+{before} off\n" in text
    assert "NoNewPrivileges=yes" in text
    assert "RuntimeDirectory=prohori" in text
    for odd in ("/opt/my env/bin/python", "/opt/%h/python", "python3", "/opt/a\nUser=x"):
        with pytest.raises(x.InstallError):
            x.unit_text(odd)


def test_what_systemd_says() -> None:
    running = "LoadState=loaded\nActiveState=active\nMainPID=812\nExecStart={ path=/opt/x }\n"
    state = x.parse_state(running)
    assert (state.installed, state.state, state.pid) == (True, "running", 812)
    stopped = x.parse_state("LoadState=loaded\nActiveState=inactive\nMainPID=0\n")
    assert (stopped.state, stopped.pid) == ("stopped", 0)
    assert x.parse_state("LoadState=loaded\nActiveState=failed\n").state == "failed"
    assert not x.parse_state("LoadState=not-found\nActiveState=inactive\n").installed
    assert not x.parse_state("").installed


# ---------------------------------------------------------------------- folders


@posix_only
def test_the_folders_are_closed_to_others(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "opt", tmp_path / "prohori")
    x.secure_data(layout)
    for folder, _ in layout.folders():
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    layout.vault_dir.chmod(0o755)
    x.secure_data(layout)
    assert stat.S_IMODE(layout.vault_dir.stat().st_mode) == 0o700
    layout.vault_dir.rmdir()
    layout.vault_dir.symlink_to(tmp_path)
    with pytest.raises(x.InstallError, match="not a folder of root"):
        x.secure_data(layout)


def test_the_noted_user(tmp_path: Path) -> None:
    layout = Layout(tmp_path, tmp_path)
    assert x.installing_user(layout) is None
    layout.state_dir.mkdir()
    for text, user in (("1000\n", 1000), ("root", None), ("-1", None), ("9" * 11, None)):
        (layout.state_dir / "user").write_text(text, encoding="ascii")
        assert x.installing_user(layout) == user


def test_the_key_of_the_installed_log_is_the_key_file() -> None:
    keys: Any = keys_for(LINUX_LAYOUT.audit_dir)
    assert keys.path == LINUX_LAYOUT.key_file


# ---------------------------------------------------------------------- the socket


def handler(request: Request, caller: Caller) -> Response:
    if request.cmd == "stop" and not caller.elevated:
        return Response.failure(request.id, ErrorCode.NOT_PERMITTED, "no")
    return Response(request.id, ok=True, result={"elevated": caller.elevated, "args": request.args})


class Rig:
    def __init__(self, path: Path) -> None:
        self.path = path
        #: Who the kernel says is asking.
        self.asking = 1000
        self.server = x.SocketServer(
            handler, path=path, user=1000, identify=lambda _: (77, self.asking), timeout=0.5
        )

    def client(self, serving: int = 0) -> x.SocketClient:
        return x.SocketClient(self.path, identify=lambda _: (88, serving))


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    made = Rig(tmp_path / "s.sock")
    made.path.write_text("left from an earlier run")
    made.server.start()
    yield made
    made.server.stop()


@linux_only
def test_root_may_do_more_than_the_user(rig: Rig) -> None:
    assert rig.client().send("status", a=1).result == {"elevated": False, "args": {"a": 1}}
    assert rig.client().send("stop").error is ErrorCode.NOT_PERMITTED
    rig.asking = 0
    assert rig.client().send("stop").ok


@linux_only
def test_strangers_get_no_answer(rig: Rig) -> None:
    rig.asking = 1001
    with pytest.raises(protocol.ServiceUnavailableError, match="sudo"):
        rig.client().send("status")
    rig.asking = 1000
    assert rig.client().send("status").ok


@linux_only
def test_a_service_that_hung_up_already_gets_the_same_words(rig: Rig) -> None:
    """macOS says "Socket is not connected" when the service was quicker than the question."""

    def gone(_connection: object) -> tuple[int, int]:
        raise OSError(errno.ENOTCONN, "Socket is not connected")

    with pytest.raises(protocol.ServiceUnavailableError, match="answers root"):
        x.SocketClient(rig.path, identify=gone).send("status")


@linux_only
def test_a_socket_somebody_else_serves_gets_nothing(rig: Rig) -> None:
    with pytest.raises(protocol.UntrustedServerError, match="user 1000"):
        rig.client(serving=1000).send("status")


@linux_only
def test_slow_clients_do_not_block_the_others(rig: Rig) -> None:
    idle = [x._socket.socket(x._socket.AF_UNIX) for _ in range(x.MAX_CONNECTIONS - 1)]
    try:
        for one in idle:
            one.connect(str(rig.path))
        assert rig.client().send("status").ok
        for one in idle:
            one.settimeout(5)
            assert one.recv(1) == b""  # hung up after half a second
    finally:
        for one in idle:
            one.close()


@linux_only
def test_a_request_in_drops_and_a_user_with_every_place_do_not_keep_root_out(rig: Rig) -> None:
    held = [x._socket.socket(x._socket.AF_UNIX) for _ in range(x.MAX_CONNECTIONS)]
    try:
        for one in held:
            one.connect(str(rig.path))
        time.sleep(0.1)
        rig.asking = 0
        assert rig.client().send("stop").ok
        began = time.monotonic()
        with contextlib.suppress(OSError):  # hung up, although something comes all the time
            while time.monotonic() - began < 5:
                held[0].send(b"\0")
                time.sleep(0.1)
        assert time.monotonic() - began < 2
    finally:
        for one in held:
            one.close()


@linux_only
def test_no_service_no_answer(tmp_path: Path) -> None:
    client = x.SocketClient(tmp_path / "none.sock", identify=lambda _: (1, 0))
    with pytest.raises(protocol.ServiceUnavailableError, match="not running"):
        client.send("status")


@linux_only
def test_the_kernel_tells_who_is_there(tmp_path: Path) -> None:
    path = tmp_path / "k.sock"
    server = x.SocketServer(handler, path=path, user=os.getuid())  # type: ignore[attr-defined,unused-ignore]
    server.start()
    try:
        client = x.SocketClient(path, server=os.getuid())  # type: ignore[attr-defined,unused-ignore]
        threads = [threading.Thread(target=client.send, args=("status",)) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        assert client.send("status").ok
    finally:
        server.stop()
    assert not path.exists()
    server.stop()  # twice does no harm


def test_names_of_users() -> None:
    assert x.user_name(4_000_000_000) == "4000000000"
