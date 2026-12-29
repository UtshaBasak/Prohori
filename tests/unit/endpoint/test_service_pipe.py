# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The named pipe on Windows, with random pipe names: never the production name, so a Prohori
service installed on the test machine is never reached. The tests run unelevated on a developer
PC and elevated on GitHub's runners, so none of them depends on the caller's elevation."""

import os
import secrets
import sys
import threading
from collections.abc import Iterator
from typing import Any

import pytest

# Collected only on Windows (tests/conftest.py); the assert tells mypy the same.
assert sys.platform == "win32"

import pywintypes
import win32api
import win32file

from prohori.endpoint.service import (
    Caller,
    Request,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service import pipe as p
from prohori.endpoint.service.protocol import HEADER, MAX_REQUEST_BYTES, parse_response

seen: list[Caller] = []


def _echo(request: Request, caller: Caller) -> Response:
    seen.append(caller)
    return Response(request.id, ok=True, result={"cmd": request.cmd, "args": request.args})


@pytest.fixture
def server() -> Iterator[p.PipeServer]:
    name = rf"\\.\pipe\prohori-test-{secrets.token_hex(8)}"
    running = p.PipeServer(_echo, name=name, user_sid=p.current_user_sid(), timeout_ms=2000)
    running.start()
    yield running
    running.stop()


def _trusting(pid: int) -> None:
    assert pid == os.getpid()  # the server is this test process


def test_a_round_trip_carries_who_called(server: p.PipeServer) -> None:
    seen.clear()
    client = p.PipeClient(server.name, verify=_trusting)
    answer = client.send("ping", n=3)
    assert answer.ok
    assert answer.result == {"cmd": "ping", "args": {"n": 3}}
    assert seen[-1].user == p.current_user_sid()
    assert seen[-1].pid == os.getpid()
    assert isinstance(seen[-1].elevated, bool)
    for _ in range(5):  # instances are reused
        assert client.send("status").ok


def test_an_oversized_request_gets_an_error_and_the_server_carries_on(
    server: p.PipeServer,
) -> None:
    handle: Any = win32file.CreateFile(
        server.name,
        win32file.GENERIC_READ | win32file.GENERIC_WRITE,
        0,
        None,
        win32file.OPEN_EXISTING,
        0,
        None,
    )
    try:
        win32file.WriteFile(handle, HEADER.pack(MAX_REQUEST_BYTES + 1))
        _code, data = win32file.ReadFile(handle, 4096)
    finally:
        win32api.CloseHandle(handle)
    assert parse_response(bytes(data)[HEADER.size :]).error is not None
    assert p.PipeClient(server.name, verify=_trusting).send("ping").ok


def test_a_stalled_client_is_dropped(server: p.PipeServer) -> None:
    handle: Any = win32file.CreateFile(
        server.name,
        win32file.GENERIC_READ | win32file.GENERIC_WRITE,
        0,
        None,
        win32file.OPEN_EXISTING,
        0,
        None,
    )
    try:
        win32file.WriteFile(handle, b"\x00\x00")  # half a header, then nothing
        with pytest.raises(pywintypes.error):
            win32file.ReadFile(handle, 4096)  # the server gives up after its timeout
    finally:
        win32api.CloseHandle(handle)
    assert p.PipeClient(server.name, verify=_trusting).send("ping").ok


def _connected(name: str) -> Any:
    access = win32file.GENERIC_READ | win32file.GENERIC_WRITE
    return win32file.CreateFile(name, access, 0, None, win32file.OPEN_EXISTING, 0, None)


def test_clients_that_never_read_do_not_make_the_service_deaf(server: p.PipeServer) -> None:
    idle = [_connected(server.name) for _ in range(p.DEFAULT_INSTANCES)]
    try:
        body = b'{"v":1,"id":"r1","cmd":"ping","args":{}}'
        for handle in idle:
            win32file.WriteFile(handle, HEADER.pack(len(body)) + body)
        assert p.PipeClient(server.name, verify=_trusting, timeout_ms=8000).send("status").ok
    finally:
        for handle in idle:
            win32api.CloseHandle(handle)


def test_a_command_does_not_wait_for_ever_for_an_answer() -> None:
    name = rf"\\.\pipe\prohori-test-{secrets.token_hex(8)}"
    go_on = threading.Event()

    def slow(request: Request, _caller: Caller) -> Response:
        go_on.wait(10)
        return Response(request.id, ok=True, result=None)

    running = p.PipeServer(slow, name=name, user_sid=p.current_user_sid())
    running.start()
    try:
        client = p.PipeClient(name, verify=_trusting, answer_ms=300)
        with pytest.raises(ServiceUnavailableError, match="does not answer"):
            client.send("status")
    finally:
        go_on.set()
        running.stop()


def test_a_second_server_cannot_take_the_name(server: p.PipeServer) -> None:
    second = p.PipeServer(_echo, name=server.name, user_sid=p.current_user_sid())
    with pytest.raises((p.PipeTakenError, pywintypes.error)):
        second.start()
    second.stop()


def test_a_server_that_is_not_the_installed_service_is_refused(server: p.PipeServer) -> None:
    # Mostly no Prohori service is installed where tests run; where one is, it is not this process.
    said = "no Prohori service is installed|not by the installed service"
    with pytest.raises(UntrustedServerError, match=said):
        p.installed_server(os.getpid())
    assert p.service_process("Prohori-test-missing") == (None, None)
    with pytest.raises(UntrustedServerError):
        p.PipeClient(server.name).send("ping")  # the default check: this test is not Prohori


def test_no_service_and_the_production_name_is_blocked_in_tests() -> None:
    with pytest.raises(p.RealServiceBlockedError):
        p.PipeClient()
    assert p.service_available() is False
    missing = rf"\\.\pipe\prohori-test-missing-{secrets.token_hex(8)}"
    assert p.service_available(missing) is False
    with pytest.raises(ServiceUnavailableError):
        p.PipeClient(missing, verify=_trusting).send("ping")


def test_the_access_list() -> None:
    descriptor = p.access_list("S-1-5-21-1-2-3-1001")
    assert descriptor.startswith("D:P(D;;GA;;;NU)")  # network logons denied first
    assert "(A;;GA;;;SY)" in descriptor
    assert "(A;;GA;;;BA)" in descriptor
    assert "(A;;GRGW;;;S-1-5-21-1-2-3-1001)" in descriptor
    assert "WD" not in descriptor  # never Everyone


def test_without_a_stored_user_only_system_and_administrators_may_connect() -> None:
    assert p.access_list(None) == "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)"


def test_the_service_process_of_a_real_windows_service_is_read() -> None:
    pid, command_line = p.service_process("EventLog")  # read only; present on every Windows
    assert pid is not None
    assert command_line
