# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Prohori service: its core, the client-server protocol and the named pipe (ADR-0066).

The core and the protocol work on every OS and are tested on ``FakeOS``; the named pipe
(:mod:`prohori.endpoint.service.pipe`) and the Windows service wrapper are Windows only.
"""

import sys
from typing import Protocol

from prohori.endpoint.service.core import COMMANDS, Caller, Gap, ServiceCore
from prohori.endpoint.service.protocol import (
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    PROTOCOL_VERSION,
    ErrorCode,
    ProtocolError,
    Request,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service.transport import LoopbackClient, call, new_request, serve_one


class Client(Protocol):
    def send(self, cmd: str, **args: object) -> Response:
        """Send one command and return the service's answer."""


def connect() -> Client | None:
    """A client for the installed service if one is listening, else ``None``."""
    if sys.platform == "win32":
        from prohori.endpoint.service import pipe

        return pipe.PipeClient() if pipe.service_available() else None
    else:  # both branches written out, so mypy checks each platform
        return None


__all__ = [
    "COMMANDS",
    "MAX_REQUEST_BYTES",
    "MAX_RESPONSE_BYTES",
    "PROTOCOL_VERSION",
    "Caller",
    "Client",
    "ErrorCode",
    "Gap",
    "LoopbackClient",
    "ProtocolError",
    "Request",
    "Response",
    "ServiceCore",
    "ServiceUnavailableError",
    "UntrustedServerError",
    "call",
    "connect",
    "new_request",
    "serve_one",
]
