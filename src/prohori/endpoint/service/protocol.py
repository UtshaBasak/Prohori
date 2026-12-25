# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The messages between the Prohori service and its clients (version 1).

Each message is one frame: a 4-byte big-endian length, then that many bytes of UTF-8 JSON. A
request is ``{"v": 1, "id": "...", "cmd": "...", "args": {...}}``; the answer carries the same
``id`` and either ``"ok": true`` with a ``result`` or ``"ok": false`` with an ``error`` (a
``code`` from :class:`ErrorCode` and a ``message``).

Nothing in a request names a file or folder: the service only ever uses its own, so a client
cannot make it (running as SYSTEM) open a path of the client's choosing.
"""

import json
import re
import struct
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

PROTOCOL_VERSION = 1
#: Requests are small; answers can list many actions.
MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
HEADER = struct.Struct(">I")
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_COMMAND = re.compile(r"^[a-z_]{1,32}$")


class ErrorCode(StrEnum):
    BAD_REQUEST = "bad_request"
    TOO_LARGE = "too_large"
    UNSUPPORTED_VERSION = "unsupported_version"
    UNKNOWN_COMMAND = "unknown_command"
    NOT_PERMITTED = "not_permitted"
    NOT_FOUND = "not_found"
    FAILED = "failed"


class ProtocolError(Exception):
    """A message that cannot be read; ``code`` says why."""

    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code


class ServiceUnavailableError(Exception):
    """No Prohori service is listening."""


class UntrustedServerError(Exception):
    """The pipe is served by a program that is not the installed Prohori service."""


@dataclass(frozen=True)
class Caller:
    """Who sent a request, as the transport established it (never as the request claims)."""

    user: str | None
    elevated: bool
    pid: int | None = None


@dataclass(frozen=True)
class Request:
    id: str
    cmd: str
    args: dict[str, Any] = field(default_factory=dict)
    v: int = PROTOCOL_VERSION

    def to_json(self) -> dict[str, Any]:
        return {"v": self.v, "id": self.id, "cmd": self.cmd, "args": self.args}


@dataclass(frozen=True)
class Response:
    id: str
    ok: bool
    result: Any = None
    error: ErrorCode | None = None
    message: str = ""

    def to_json(self) -> dict[str, Any]:
        data: dict[str, Any] = {"v": PROTOCOL_VERSION, "id": self.id, "ok": self.ok}
        if self.ok:
            data["result"] = self.result
        else:
            data["error"] = {
                "code": (self.error or ErrorCode.FAILED).value,
                "message": self.message,
            }
        return data

    @classmethod
    def failure(cls, id_: str, code: ErrorCode, message: str) -> "Response":
        return cls(id_, ok=False, error=code, message=message)


def frame(payload: dict[str, Any], limit: int) -> bytes:
    """One message, ready to write."""
    body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(body) > limit:
        msg = f"the message is {len(body)} bytes; the limit is {limit}"
        raise ProtocolError(ErrorCode.TOO_LARGE, msg)
    return HEADER.pack(len(body)) + body


def body_length(header: bytes, limit: int) -> int:
    """The length a frame header announces, refused above ``limit`` before anything is read."""
    if len(header) != HEADER.size:
        raise ProtocolError(ErrorCode.BAD_REQUEST, "the message was cut short")
    (length,) = HEADER.unpack(header)
    if length > limit:
        msg = f"the message announces {length} bytes; the limit is {limit}"
        raise ProtocolError(ErrorCode.TOO_LARGE, msg)
    return int(length)


def _object(body: bytes) -> dict[str, Any]:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ProtocolError(ErrorCode.BAD_REQUEST, "the message is not JSON") from None
    if not isinstance(data, dict):
        raise ProtocolError(ErrorCode.BAD_REQUEST, "the message is not a JSON object")
    return data


def parse_request(body: bytes) -> Request:
    data = _object(body)
    if data.get("v") != PROTOCOL_VERSION:
        msg = f"protocol version {data.get('v')!r} is not supported; this service speaks 1"
        raise ProtocolError(ErrorCode.UNSUPPORTED_VERSION, msg)
    id_, cmd, args = data.get("id"), data.get("cmd"), data.get("args", {})
    if not isinstance(id_, str) or not _ID.fullmatch(id_):
        raise ProtocolError(ErrorCode.BAD_REQUEST, "the request id is missing or invalid")
    if not isinstance(cmd, str) or not _COMMAND.fullmatch(cmd):
        raise ProtocolError(ErrorCode.BAD_REQUEST, "the command is missing or invalid")
    if not isinstance(args, dict):
        raise ProtocolError(ErrorCode.BAD_REQUEST, "args must be an object")
    return Request(id_, cmd, args)


def parse_response(body: bytes) -> Response:
    data = _object(body)
    if data.get("v") != PROTOCOL_VERSION or not isinstance(data.get("id"), str):
        raise ProtocolError(ErrorCode.BAD_REQUEST, "not a version-1 answer")
    if data.get("ok") is True:
        return Response(data["id"], ok=True, result=data.get("result"))
    raw = data.get("error")
    error: dict[str, Any] = raw if isinstance(raw, dict) else {}
    try:
        code = ErrorCode(str(error.get("code")))
    except ValueError:
        code = ErrorCode.FAILED
    return Response.failure(data["id"], code, str(error.get("message", "")))
