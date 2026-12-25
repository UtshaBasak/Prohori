# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Receives Windows' reports about programs that asked for the keyboard (:mod:`.keys`).

A trace session of its own takes only the keyword ``AuditApiCalls``. It needs the rights of an
administrator or of the service, changes no setting, writes no file and ends with the service; one
that was left over by a service that was ended is closed at the next start.
"""

import ctypes
import ctypes.wintypes
import sys
import threading
import uuid
from collections import deque
from typing import Any, ClassVar

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

from prohori.endpoint.keys import KeyUse, use_of  # noqa: E402

SESSION = "Prohori-Keys"
_PROVIDER = uuid.UUID("8c416c79-d49b-4f01-a467-e56d3aa8234c")
_AUDIT_API_CALLS = 0x400
_REAL_TIME = 0x100
_AS_RECORDS = 0x10000000
_TRACED_GUID = 0x20000
_BY_CLOCK = 1
_ENABLE = 1
_INFORMATION = 4
_STOP = 1
_ALREADY_EXISTS = 183
_INVALID_TRACE = ctypes.c_uint64(-1).value
_NAME_ROOM = 256
#: Uses kept until the service takes them.
MAX_WAITING = 5000
#: Set by the tests: no unit test may start a session on this PC (R8).
START_BLOCKED = False

_U16, _U32, _U64, _I64 = ctypes.c_uint16, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_int64


class Properties(ctypes.Structure):
    """``EVENT_TRACE_PROPERTIES``, with room for the session's name behind it."""

    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("size", _U32),
        ("provider_id", _U32),
        ("context", _U64),
        ("time_stamp", _I64),
        ("guid", ctypes.c_byte * 16),
        ("clock", _U32),
        ("flags", _U32),
        ("buffer_size", _U32),
        ("minimum_buffers", _U32),
        ("maximum_buffers", _U32),
        ("maximum_file_size", _U32),
        ("mode", _U32),
        ("flush_seconds", _U32),
        ("enable_flags", _U32),
        ("age_limit", ctypes.c_int32),
        ("counts", _U32 * 6),
        ("logger_thread", ctypes.c_void_p),
        ("file_name_at", _U32),
        ("session_name_at", _U32),
    ]


class _Named(ctypes.Structure):
    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("head", Properties),
        ("name", ctypes.c_wchar * _NAME_ROOM),
    ]


class Header(ctypes.Structure):
    """``EVENT_HEADER``."""

    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("size", _U16),
        ("header_type", _U16),
        ("flags", _U16),
        ("event_property", _U16),
        ("thread", _U32),
        ("process", _U32),
        ("time_stamp", _I64),
        ("provider", ctypes.c_byte * 16),
        ("event_id", _U16),
        ("version", ctypes.c_uint8),
        ("channel", ctypes.c_uint8),
        ("level", ctypes.c_uint8),
        ("opcode", ctypes.c_uint8),
        ("task", _U16),
        ("keyword", _U64),
        ("processor_time", _U64),
        ("activity", ctypes.c_byte * 16),
    ]


class Record(ctypes.Structure):
    """``EVENT_RECORD``."""

    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("header", Header),
        ("buffer_context", _U32),
        ("extended_count", _U16),
        ("data_length", _U16),
        ("extended", ctypes.c_void_p),
        ("data", ctypes.c_void_p),
        ("context", ctypes.c_void_p),
    ]


_ON_RECORD = ctypes.WINFUNCTYPE(None, ctypes.POINTER(Record))


class LogFile(ctypes.Structure):
    """``EVENT_TRACE_LOGFILEW``; the parts Prohori never reads are only room."""

    _fields_: ClassVar[list[tuple[str, Any]]] = [
        ("file_name", ctypes.c_wchar_p),
        ("session_name", ctypes.c_wchar_p),
        ("current_time", _I64),
        ("buffers_read", _U32),
        ("mode", _U32),
        ("current_event", _U64 * 11),
        ("log_header", _U64 * 35),
        ("on_buffer", ctypes.c_void_p),
        ("buffer_size", _U32),
        ("filled", _U32),
        ("events_lost", _U32),
        ("on_record", _ON_RECORD),
        ("is_kernel_trace", _U32),
        ("context", ctypes.c_void_p),
    ]


_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_advapi32.StartTraceW.argtypes = [ctypes.POINTER(_U64), ctypes.c_wchar_p, ctypes.c_void_p]
_advapi32.ControlTraceW.argtypes = [_U64, ctypes.c_wchar_p, ctypes.c_void_p, _U32]
_advapi32.EnableTraceEx2.argtypes = [
    _U64,
    ctypes.c_void_p,
    _U32,
    ctypes.c_uint8,
    _U64,
    _U64,
    _U32,
    ctypes.c_void_p,
]
_advapi32.OpenTraceW.argtypes = [ctypes.POINTER(LogFile)]
_advapi32.OpenTraceW.restype = _U64
_advapi32.ProcessTrace.argtypes = [ctypes.POINTER(_U64), _U32, ctypes.c_void_p, ctypes.c_void_p]
_advapi32.CloseTrace.argtypes = [_U64]


def _properties() -> _Named:
    asked = _Named()
    asked.head.size = ctypes.sizeof(_Named)
    asked.head.clock = _BY_CLOCK
    asked.head.flags = _TRACED_GUID
    asked.head.buffer_size = 16
    asked.head.minimum_buffers = 2
    asked.head.maximum_buffers = 8
    asked.head.mode = _REAL_TIME
    asked.head.flush_seconds = 1
    asked.head.session_name_at = ctypes.sizeof(Properties)
    return asked


def _checked(code: int, what: str) -> None:
    if code != 0:
        raise OSError(code, f"{what}: {ctypes.FormatError(code)}")


class KeyTrace:
    """The running session. Use :func:`start`."""

    def __init__(self) -> None:
        self._waiting: deque[KeyUse] = deque(maxlen=MAX_WAITING)
        self._session = _U64()
        self._reader = _INVALID_TRACE
        self.problem = ""
        self._on_record = _ON_RECORD(self._received)  # kept: Windows calls it later
        self._thread: threading.Thread | None = None

    def open(self) -> None:
        begin = _advapi32.StartTraceW
        code = begin(ctypes.byref(self._session), SESSION, ctypes.byref(_properties()))
        if code == _ALREADY_EXISTS:  # left over
            _advapi32.ControlTraceW(0, SESSION, ctypes.byref(_properties()), _STOP)
            code = begin(ctypes.byref(self._session), SESSION, ctypes.byref(_properties()))
        _checked(code, "the session")
        provider = ctypes.create_string_buffer(_PROVIDER.bytes_le, 16)
        code = _advapi32.EnableTraceEx2(
            self._session, provider, _ENABLE, _INFORMATION, _AUDIT_API_CALLS, 0, 0, None
        )
        _checked(code, "the provider")
        log = LogFile()
        log.session_name = SESSION
        log.mode = _REAL_TIME | _AS_RECORDS
        log.on_record = self._on_record
        self._reader = _advapi32.OpenTraceW(ctypes.byref(log))
        if self._reader == _INVALID_TRACE:
            _checked(ctypes.get_last_error() or 1, "reading the session")
        self._thread = threading.Thread(target=self._read, name="prohori-keys", daemon=True)
        self._thread.start()

    def _read(self) -> None:
        reader = _U64(self._reader)
        code = _advapi32.ProcessTrace(ctypes.byref(reader), 1, None, None)
        if code != 0:
            self.problem = ctypes.FormatError(code)

    def _received(self, record: Any) -> None:  # noqa: ANN401 - a ctypes pointer
        found = record.contents
        if not found.data or found.data_length > 0x8000:
            return
        data = ctypes.string_at(found.data, found.data_length)
        use = use_of(found.header.event_id, found.header.process, data)
        if use is not None:
            self._waiting.append(use)

    def take(self) -> list[KeyUse]:
        return [self._waiting.popleft() for _ in range(len(self._waiting))]

    def close(self) -> None:
        if self._session.value:
            _advapi32.ControlTraceW(self._session, None, ctypes.byref(_properties()), _STOP)
            self._session = _U64()
        if self._reader != _INVALID_TRACE:
            _advapi32.CloseTrace(self._reader)
            self._reader = _INVALID_TRACE
        if self._thread is not None:
            self._thread.join(5)


def start() -> KeyTrace:
    """Begin to receive the reports; what goes wrong is in ``problem``, never raised."""
    if START_BLOCKED:
        msg = "tests must not start a trace session; pass a made-up source"
        raise AssertionError(msg)
    trace = KeyTrace()
    try:
        trace.open()
    except OSError as error:
        trace.problem = str(error)[:200]
        trace.close()
    return trace
