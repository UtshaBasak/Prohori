# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The address, the server and the browser of ``prohori ui``."""

import os
import socket
import sys
import webbrowser
from typing import TYPE_CHECKING
from urllib.parse import urlencode

from starlette.types import ASGIApp

if TYPE_CHECKING:
    import uvicorn

DEFAULT_PORT = 8737


class AddressError(Exception):
    """The address cannot be used; the message says why."""


def listen(host: str, port: int) -> socket.socket:
    """A socket that listens there already, so the browser can be opened before the server runs."""
    try:
        family, kind, protocol, _, address = socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
        )[0]
    except (OSError, UnicodeError):
        raise AddressError(f"{host} is not an address of this PC") from None
    listener = socket.socket(family, kind, protocol)
    try:
        if sys.platform == "win32":
            # Without it another program could listen on the same port and be asked instead.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(address)
        listener.listen(64)
    except OSError as error:
        listener.close()
        msg = (
            f"cannot use {host} port {port}: {error.strerror or error}. It may be open already; "
            "otherwise choose another port with --port"
        )
        raise AddressError(msg) from None
    return listener


def address_of(listener: socket.socket, host: str) -> str:
    """The address to open: this PC itself when it listens on every address."""
    port = listener.getsockname()[1]
    if host in ("0.0.0.0", "::", ""):  # noqa: S104 - compared, not bound
        host = "127.0.0.1" if listener.family == socket.AF_INET else "::1"
    return f"http://[{host}]:{port}/" if ":" in host else f"http://{host}:{port}/"


def own_name() -> str:
    return socket.gethostname()


def link(address: str, key: str) -> str:
    return f"{address}open?{urlencode({'key': key})}"


def can_open_browser() -> bool:
    """Without a screen Linux would start a browser for the terminal, over the running program."""
    if sys.platform == "win32" or sys.platform == "darwin":
        return True
    else:  # every branch written out, so mypy checks each platform
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def open_browser(url: str) -> bool:
    try:
        return can_open_browser() and webbrowser.open(url)
    except (OSError, webbrowser.Error):
        return False


def configured(app: ASGIApp) -> "uvicorn.Config":
    import uvicorn

    return uvicorn.Config(
        app,
        loop="asyncio",
        http="h11",
        ws="none",
        lifespan="off",
        interface="asgi3",
        log_config=None,  # a window has no terminal to write to
        log_level="error",
        access_log=False,  # the links hold keys
        server_header=False,
        proxy_headers=False,  # nobody may say that a request came from somewhere else
        limit_concurrency=64,
        timeout_graceful_shutdown=2,
    )


def serve(app: ASGIApp, listener: socket.socket) -> None:
    """Answer until Ctrl+C."""
    import uvicorn

    try:
        uvicorn.Server(configured(app)).run(sockets=[listener])
    except KeyboardInterrupt:  # how uvicorn hands Ctrl+C on once it has stopped
        pass
    finally:
        listener.close()
