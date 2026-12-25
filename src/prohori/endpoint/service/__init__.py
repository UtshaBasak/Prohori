# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Prohori service: its core, the client-server protocol and the named pipe (ADR-0066).

The core and the protocol work on every OS and are tested on ``FakeOS``; the named pipe
(:mod:`prohori.endpoint.service.pipe`) and the Windows service wrapper are Windows only.

The core (and everything it loads: rules, response, audit) is imported only when one of its
names is used, so a light client (the AI-agent guard's hook) can use the protocol and the pipe
without loading it.
"""

import sys
from typing import TYPE_CHECKING, Any, Protocol

from prohori.endpoint.service.protocol import (
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    PROTOCOL_VERSION,
    Caller,
    ErrorCode,
    ProtocolError,
    Request,
    Response,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service.transport import LoopbackClient, call, new_request, serve_one

if TYPE_CHECKING:
    from prohori.endpoint.service.core import COMMANDS, Gap, ServiceCore

_FROM_CORE = frozenset({"COMMANDS", "Gap", "ServiceCore"})


def __getattr__(name: str) -> Any:  # noqa: ANN401 - module attribute
    if name in _FROM_CORE:
        from prohori.endpoint.service import core

        return getattr(core, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class Client(Protocol):
    def send(self, cmd: str, **args: object) -> Response:
        """Send one command and return the service's answer."""


def connect() -> Client | None:
    """A client for the installed service if one is listening, else ``None``."""
    if sys.platform == "win32":
        from prohori.endpoint.service import pipe

        return pipe.PipeClient() if pipe.service_available() else None
    elif sys.platform == "linux":
        from prohori.endpoint.service import linux

        return linux.SocketClient() if linux.service_available() else None
    elif sys.platform == "darwin":
        from prohori.endpoint.service import macos

        return macos.client() if macos.service_available() else None
    else:  # every branch written out, so mypy checks each platform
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
