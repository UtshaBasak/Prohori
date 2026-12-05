# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Reading and writing protocol frames over any byte channel, with the size limits.

The named pipe (:mod:`prohori.endpoint.service.pipe`) and the tests' in-memory channel both use
these functions, so the limits and the error answers are the same everywhere.
"""

import io
import itertools
from collections.abc import Callable
from typing import Protocol

from prohori.endpoint.service.core import Caller
from prohori.endpoint.service.protocol import (
    HEADER,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    ErrorCode,
    ProtocolError,
    Request,
    Response,
    body_length,
    frame,
    parse_request,
    parse_response,
)

RequestHandler = Callable[[Request, Caller], Response]


class Channel(Protocol):
    def read(self, size: int) -> bytes:
        """Up to ``size`` bytes; fewer (or none) when the other side has finished."""

    def write(self, data: bytes) -> None:
        """Send all of ``data``."""


def read_exact(channel: Channel, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = channel.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def serve_one(channel: Channel, caller: Caller, handler: RequestHandler) -> Response:
    """Read one request, answer it, and return the answer (for logging)."""
    try:
        length = body_length(read_exact(channel, HEADER.size), MAX_REQUEST_BYTES)
        body = read_exact(channel, length)
        if len(body) != length:
            raise ProtocolError(ErrorCode.BAD_REQUEST, "the message was cut short")
        request = parse_request(body)
    except ProtocolError as error:
        response = Response.failure("-", error.code, str(error))
    else:
        response = handler(request, caller)
    try:
        data = frame(response.to_json(), MAX_RESPONSE_BYTES)
    except ProtocolError as error:
        response = Response.failure(response.id, error.code, str(error))
        data = frame(response.to_json(), MAX_REQUEST_BYTES)  # a short error always fits
    channel.write(data)
    return response


def call(channel: Channel, request: Request) -> Response:
    """Send one request and read its answer."""
    channel.write(frame(request.to_json(), MAX_REQUEST_BYTES))
    length = body_length(read_exact(channel, HEADER.size), MAX_RESPONSE_BYTES)
    body = read_exact(channel, length)
    if len(body) != length:
        raise ProtocolError(ErrorCode.BAD_REQUEST, "the answer was cut short")
    return parse_response(body)


_ids = itertools.count(1)


def new_request(cmd: str, **args: object) -> Request:
    return Request(f"r{next(_ids)}", cmd, dict(args))


class LoopbackClient:
    """A client wired straight to a handler, for tests: the bytes still go through the framing
    and the limits, but no pipe is opened."""

    def __init__(self, handler: RequestHandler, caller: Caller) -> None:
        self.handler = handler
        self.caller = caller

    def send(self, cmd: str, **args: object) -> Response:
        request = new_request(cmd, **args)
        incoming = io.BytesIO(frame(request.to_json(), MAX_REQUEST_BYTES))
        outgoing = _Pipe(incoming)
        serve_one(outgoing, self.caller, self.handler)
        return parse_response(outgoing.sent[HEADER.size :])


class _Pipe:
    def __init__(self, incoming: io.BytesIO) -> None:
        self.incoming = incoming
        self.sent = b""

    def read(self, size: int) -> bytes:
        return self.incoming.read(size)

    def write(self, data: bytes) -> None:
        self.sent += data
