# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who follows the keyboard (step 85c), with made-up reports. No test starts a trace session."""

import ctypes
import struct
import sys
from pathlib import Path

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.keys import KeyUse, Way, use_of
from prohori.endpoint.os import FakeOS
from prohori.endpoint.os.provenance import Origin, Signature
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore

OPEN = "C:\\Users\\me\\AppData\\Roaming\\tool.exe"


def raw(page: int = 1, usage: int = 6, flags: int = 0x100, visible: int = 0, pid: int = 9) -> bytes:
    """``RegisterRawInputDevices``, with the rest of the report behind the process id."""
    return struct.pack("<IHHIQQQIIIQI", 1, page, usage, flags, 1, 2, 3, 4, 1, visible, 0, pid) + (
        b"\0" * 60
    )


@pytest.mark.parametrize(
    ("number", "data", "use"),
    [
        (1002, struct.pack("<I", 13) + b"\0" * 26, KeyUse(5, Way.HOOK)),
        (1002, struct.pack("<I", 2) + b"\0" * 26, KeyUse(5, Way.HOOK)),
        (1002, struct.pack("<I", 14) + b"\0" * 26, None),  # the mouse
        (1001, raw(), KeyUse(9, Way.RAW_INPUT)),
        (1001, raw(usage=2), None),
        (1001, raw(flags=0), None),
        (1001, raw(visible=1), None),
        (1001, raw()[:40], None),
        (1003, struct.pack("<III", 7, 20, 100), KeyUse(7, Way.POLLING)),
        (1003, struct.pack("<III", 7, 20, 99), None),
        (1000, struct.pack("<I", 13), None),
        (1002, b"", None),
    ],
)
def test_what_a_report_says(number: int, data: bytes, use: KeyUse | None) -> None:
    assert use_of(number, 5, data) == use


class Source:
    def __init__(self) -> None:
        self.waiting: list[KeyUse] = []
        self.problem = ""
        self.closed = False

    def take(self) -> list[KeyUse]:
        found, self.waiting = self.waiting, []
        return found

    def close(self) -> None:
        self.closed = True


class Programs:
    def origin(self, _path: str) -> Origin | None:
        return None

    def signature(self, path: str) -> Signature:
        return Signature.VALID if "signed" in path else Signature.NONE

    def digest(self, _path: str) -> str:
        return ""


@pytest.mark.parametrize(
    ("program", "told"),
    [
        (OPEN, True),
        ("C:\\Users\\me\\signed.exe", False),
        ("C:\\Program Files\\Keys\\keys.exe", False),
        ("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", True),
        ("C:\\Program Files\\Python\\python.exe", True),
    ],
)
def test_who_is_told(tmp_path: Path, program: str, told: bool) -> None:
    machine, source = FakeOS(), Source()
    log = AuditLog(tmp_path, clock=machine.now, keys=MemoryKeyStore(b"k" * 32), fsync=False)
    with log:
        core = ServiceCore(machine, log, builtin(), programs=Programs(), keyboard=source)
        core.start()
        pid = machine.start_process(program).pid

        def look() -> int:
            source.waiting = [KeyUse(pid, Way.HOOK)] * 3 + [KeyUse(99999, Way.HOOK)]
            machine.advance(1)
            core.tick()
            return [a["rule"] for a in core.recent].count("PRH-SPY-007")

        assert look() == int(told)
        assert look() == int(told)
        machine.advance(700)
        assert look() == 2 * int(told)
        core.on_stop("test")
        assert source.closed


def test_a_source_that_does_not_work_is_in_the_status(tmp_path: Path) -> None:
    machine, source = FakeOS(), Source()
    source.problem = "the session: Access is denied."
    log = AuditLog(tmp_path, clock=machine.now, keys=MemoryKeyStore(b"k" * 32), fsync=False)
    with log:
        core = ServiceCore(machine, log, builtin(), programs=Programs(), keyboard=source)
        core.start()
        core.tick()
        assert core.status()["keyboard"] == {"problem": "the session: Access is denied."}


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own structures")
def test_the_structures_have_windows_sizes() -> None:
    if sys.platform == "win32":  # the type checker on Linux skips this
        from prohori.endpoint import keys_windows

        sizes = [
            ctypes.sizeof(kind)
            for kind in (
                keys_windows.Properties,
                keys_windows.Header,
                keys_windows.Record,
                keys_windows.LogFile,
            )
        ]
        assert sizes == [120, 80, 112, 448]
        with pytest.raises(AssertionError, match="tests must not start"):
            keys_windows.start()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own structures")
def test_a_report_goes_through_the_receiver() -> None:
    if sys.platform == "win32":
        from prohori.endpoint import keys_windows

        trace = keys_windows.KeyTrace()
        data = ctypes.create_string_buffer(struct.pack("<I", 13) + b"\0" * 26)
        record = keys_windows.Record()
        record.header.event_id, record.header.process = 1002, 77
        record.data, record.data_length = ctypes.addressof(data), 30
        trace._received(ctypes.pointer(record))
        assert trace.take() == [KeyUse(77, Way.HOOK)]
        assert trace.take() == []
        record.data_length = 0xFFFF
        trace._received(ctypes.pointer(record))
        assert trace.take() == []
        trace.close()
