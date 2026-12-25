# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Real Windows event channels for :class:`~prohori.endpoint.sensors.hub.SensorHub` (Windows
only): ``EvtSubscribe`` subscriptions and the read-only settings checks.

- **Pull subscriptions.** Each channel gets a subscription with a signal event; the reader waits
  on it, then takes events with ``EvtNext`` until none are left, renders each as XML and closes
  its handle at once. No Windows handle outlives the batch it came in, so the hold and the
  bookmarks keep only the channel name and the record id.
- **Bookmarks** are rebuilt from the channel and record id (``EvtCreateBookmark``) and used with
  ``EvtSubscribeStrict``: when that record is gone (the log was full and wrapped, or it was
  cleared), reading starts at the oldest record left and the channel's status says so.
- **Disabled or missing channels** are found with ``EvtOpenChannelConfig`` before subscribing,
  so they are reported as gaps instead of waiting forever on a channel that never writes.
- **Settings checks** are read-only: two registry values (script block logging, command lines
  in 4688) and the effective audit policy of two subcategories (``AuditQuerySystemPolicy``, which
  needs the service's SYSTEM rights; for anyone else the answer is "unknown").

Unit tests never reach a real channel: :data:`SUBSCRIBE_BLOCKED` is set by an autouse fixture,
so a test that forgets its fake source fails instead of reading the PC's logs (R8). The live
test (``tests_live/test_sensors_live.py``) runs these against a GitHub Windows runner.
"""

import contextlib
import ctypes
import ctypes.wintypes
import sys
import time
import uuid
import winreg
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.sax.saxutils import quoteattr

assert sys.platform == "win32"  # noqa: S101 - mypy and imports: this module is Windows only

import pywintypes
import win32event
import win32evtlog

from prohori.endpoint.sensors.channels import Channel
from prohori.endpoint.sensors.hub import (
    ChannelState,
    RenderedEvent,
    SubscribeError,
    record_id_of,
    time_of,
)

#: Set by the tests' autouse fixture: no unit test may read the PC's event logs (R8).
SUBSCRIBE_BLOCKED = False

#: Most events taken from one channel before the reader hands them on.
BATCH = 512
#: Seconds after which a channel that signalled nothing is asked all the same.
ASK_AGAIN = 5.0
_PER_CALL = 64

ERROR_ACCESS_DENIED = 5
ERROR_NO_MORE_ITEMS = 259
ERROR_NOT_FOUND = 1168
ERROR_TIMEOUT = 1460
#: What ``EvtNext`` on a subscription also answers when nothing is waiting (Microsoft's own
#: pull-subscription sample treats it as "no more items"; seen live on Windows Server 2025).
ERROR_INVALID_OPERATION = 4317
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
ERROR_EVT_INVALID_QUERY = 15001
_EMPTY = {ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, ERROR_INVALID_OPERATION}

#: Audit policy subcategories (their GUIDs are the same in every language of Windows).
PROCESS_CREATION = uuid.UUID("0cce922b-69ae-11d9-bed3-505054503030")
FILE_SYSTEM = uuid.UUID("0cce921d-69ae-11d9-bed3-505054503030")
_SCRIPT_BLOCK_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
_AUDIT_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
_POLICY_SUCCESS = 0x1

#: A Windows handle (``PyHANDLE``, ``PyEVT_HANDLE``), kept as the object (as in ``pipe``).
Handle = Any


def _blocked() -> None:
    if SUBSCRIBE_BLOCKED:
        msg = "tests must not read the PC's event logs; pass a fake EventSource"
        raise AssertionError(msg)


def bookmark_xml(channel: str, record_id: int) -> str:
    """A bookmark for ``record_id`` of ``channel``, as ``EvtCreateBookmark`` reads it."""
    return (
        f"<BookmarkList><Bookmark Channel={quoteattr(channel)} RecordId='{int(record_id)}' "
        "IsCurrent='true'/></BookmarkList>"
    )


def _close(handle: object) -> None:
    close = getattr(handle, "Close", None)
    if callable(close):
        with contextlib.suppress(Exception):
            close()


def _state(error: pywintypes.error) -> ChannelState:
    if error.winerror == ERROR_EVT_CHANNEL_NOT_FOUND:
        return ChannelState.MISSING
    if error.winerror == ERROR_ACCESS_DENIED:
        return ChannelState.DENIED
    return ChannelState.FAILED


def _message(error: pywintypes.error) -> str:
    return f"{error.strerror} (Windows error {error.winerror})"


def channel_enabled(name: str) -> bool:
    """Whether the channel exists and is enabled; raises :class:`SubscribeError` if missing."""
    _blocked()
    try:
        config = win32evtlog.EvtOpenChannelConfig(name)
    except pywintypes.error as error:
        raise SubscribeError(_state(error), _message(error)) from None
    try:
        value, _kind = win32evtlog.EvtGetChannelConfigProperty(
            config, win32evtlog.EvtChannelConfigEnabled
        )
    finally:
        _close(config)
    return bool(value)


class WinSubscription:
    """One channel's pull subscription."""

    def __init__(self, channel: str, handle: Handle, signal: Handle) -> None:
        self.channel = channel
        self.handle = handle
        self.signal = signal
        self._ask_again = time.monotonic() + ASK_AGAIN

    def _next(self) -> tuple[Handle, ...]:
        try:
            return tuple(win32evtlog.EvtNext(self.handle, _PER_CALL, 0, 0))
        except pywintypes.error as error:
            if error.winerror in _EMPTY:
                return ()
            raise

    def wait(self, timeout: float) -> list[RenderedEvent]:
        found = win32event.WaitForSingleObject(self.signal, max(0, int(timeout * 1000)))
        # Windows may still have been bringing an event when it was last asked, and it signals only
        # for the next one, which on a quiet channel can take hours. So ask now and then.
        if found != win32event.WAIT_OBJECT_0 and time.monotonic() < self._ask_again:
            return []
        self._ask_again = time.monotonic() + ASK_AGAIN
        events: list[RenderedEvent] = []
        while len(events) < BATCH:
            handles = self._next()
            if not handles:
                # Reset, then look once more: an event written between the empty answer and the
                # reset would otherwise wait for the next one to signal.
                win32event.ResetEvent(self.signal)
                handles = self._next()
                if not handles:
                    break
            for handle in handles:
                try:
                    xml = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
                finally:
                    _close(handle)
                record_id = record_id_of(xml)
                if record_id is not None:
                    events.append(RenderedEvent(self.channel, record_id, xml))
        return events

    def close(self) -> None:
        _close(self.handle)
        _close(self.signal)


class WinEventSource:
    """Subscribes to real Windows event channels."""

    def subscribe(self, channel: Channel, after: int | None) -> tuple[WinSubscription, str | None]:
        _blocked()
        if not channel_enabled(channel.name):
            msg = "the channel is turned off in Windows"
            raise SubscribeError(ChannelState.DISABLED, msg)
        signal = win32event.CreateEvent(None, True, True, None)
        note: str | None = None
        try:
            if after is None:
                handle = self._subscribe(channel, signal, win32evtlog.EvtSubscribeToFutureEvents)
            else:
                try:
                    handle = self._subscribe(
                        channel,
                        signal,
                        win32evtlog.EvtSubscribeStartAfterBookmark | win32evtlog.EvtSubscribeStrict,
                        win32evtlog.EvtCreateBookmark(bookmark_xml(channel.name, after)),
                    )
                except pywintypes.error as error:
                    if error.winerror in {ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND}:
                        raise
                    note = (
                        f"record {after} is gone (the log was full or cleared); "
                        "reading from the oldest record left"
                    )
                    handle = self._subscribe(
                        channel, signal, win32evtlog.EvtSubscribeStartAtOldestRecord
                    )
        except pywintypes.error as error:
            _close(signal)
            raise SubscribeError(_state(error), _message(error)) from None
        return WinSubscription(channel.name, handle, signal), note

    @staticmethod
    def _subscribe(channel: Channel, signal: Handle, flags: int, bookmark: Handle = None) -> Handle:
        return win32evtlog.EvtSubscribe(
            channel.name, flags, SignalEvent=signal, Query=channel.query, Bookmark=bookmark
        )


class WinHistory:
    """Reads past records of real Windows event logs (step 60a), or of saved ``.evtx`` files."""

    def __init__(self, files: Mapping[str, Path] | None = None) -> None:
        #: Saved logs read instead of this PC's, by the name of their channel.
        self.files = files

    def oldest(self, channel: Channel) -> datetime | None:
        """When the log's oldest record was written, or ``None`` when it is empty."""
        found = self._records(channel, "*", win32evtlog.EvtQueryForwardDirection, 1)
        return time_of(found[0].xml) if found else None

    def read(self, channel: Channel, since: datetime, limit: int) -> list[RenderedEvent]:
        """The newest ``limit`` matching records written since then, the newest first."""
        moment = since.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        when = f"TimeCreated[@SystemTime>='{moment}']"
        chosen = channel.query.removeprefix("*[System[").removesuffix("]]")
        query = f"*[System[{when}]]" if chosen == "*" else f"*[System[{chosen} and {when}]]"
        return self._records(channel, query, win32evtlog.EvtQueryReverseDirection, limit)

    def _records(self, channel: Channel, query: str, order: int, limit: int) -> list[RenderedEvent]:
        name, kind = channel.name, win32evtlog.EvtQueryChannelPath
        if self.files is not None:
            if name not in self.files:
                raise SubscribeError(ChannelState.MISSING, "no file of this log")
            name, kind = str(self.files[name]), win32evtlog.EvtQueryFilePath
        elif not channel_enabled(name):
            msg = "the channel is turned off in Windows"
            raise SubscribeError(ChannelState.DISABLED, msg)
        flags = kind | order
        found: list[RenderedEvent] = []
        try:
            handle = win32evtlog.EvtQuery(name, flags, query, None)
            try:
                while len(found) < limit:
                    wanted = min(_PER_CALL, limit - len(found))
                    records = _next_records(handle, wanted)
                    if not records:
                        break
                    for record in records:
                        try:
                            xml = win32evtlog.EvtRender(record, win32evtlog.EvtRenderEventXml)
                        finally:
                            _close(record)
                        found.append(RenderedEvent(channel.name, record_id_of(xml) or 0, xml))
            finally:
                _close(handle)
        except pywintypes.error as error:
            raise SubscribeError(_state(error), _message(error)) from None
        return found


def _next_records(handle: Handle, count: int) -> tuple[Handle, ...]:
    try:
        return tuple(win32evtlog.EvtNext(handle, count, 5000, 0))
    except pywintypes.error as error:
        if error.winerror in _EMPTY:
            return ()
        raise


def query_works(channel: Channel) -> bool:
    """Whether Windows accepts ``channel``'s query (for the live test; reads nothing)."""
    _blocked()
    try:
        handle = win32evtlog.EvtQuery(
            channel.name, win32evtlog.EvtQueryChannelPath, channel.query, None
        )
    except pywintypes.error as error:
        if error.winerror == ERROR_EVT_INVALID_QUERY:
            return False
        raise
    _close(handle)
    return True


# ---------------------------------------------------------------------- settings


class _Guid(ctypes.Structure):
    _fields_ = (
        ("data1", ctypes.wintypes.DWORD),
        ("data2", ctypes.wintypes.WORD),
        ("data3", ctypes.wintypes.WORD),
        ("data4", ctypes.c_ubyte * 8),
    )


class _AuditPolicy(ctypes.Structure):
    _fields_ = (
        ("subcategory", _Guid),
        ("auditing", ctypes.wintypes.ULONG),
        ("category", _Guid),
    )


def audit_success(subcategory: uuid.UUID) -> bool | None:
    """Whether success auditing is on for ``subcategory`` (``None`` if it cannot be read)."""
    flags = audit_flags(subcategory)
    return None if flags is None else bool(flags & _POLICY_SUCCESS)


def audit_flags(subcategory: uuid.UUID) -> int | None:
    """The auditing flags of ``subcategory`` (1 success, 2 failure), ``None`` if unreadable."""
    _blocked()
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    query = advapi32.AuditQuerySystemPolicy
    query.argtypes = (
        ctypes.POINTER(_Guid),
        ctypes.wintypes.ULONG,
        ctypes.POINTER(ctypes.POINTER(_AuditPolicy)),
    )
    query.restype = ctypes.wintypes.BOOLEAN
    advapi32.AuditFree.argtypes = (ctypes.c_void_p,)
    advapi32.AuditFree.restype = None
    guid = _Guid.from_buffer_copy(subcategory.bytes_le)
    result = ctypes.POINTER(_AuditPolicy)()
    if not query(ctypes.byref(guid), 1, ctypes.byref(result)):
        return None
    try:
        return int(result.contents.auditing)
    finally:
        advapi32.AuditFree(result)


def _registry_flag(path: str, name: str) -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _kind = winreg.QueryValueEx(key, name)
    except OSError:
        return False
    return bool(value == 1)


class WinProbe:
    """Read-only checks of what Windows is set to log."""

    def settings(self) -> Mapping[str, bool | None]:
        _blocked()
        return {
            "process_creation_audit": audit_success(PROCESS_CREATION),
            "command_lines": _registry_flag(_AUDIT_KEY, "ProcessCreationIncludeCmdLine_Enabled"),
            "script_block_logging": _registry_flag(_SCRIPT_BLOCK_KEY, "EnableScriptBlockLogging"),
            "file_system_audit": audit_success(FILE_SYSTEM),
        }
