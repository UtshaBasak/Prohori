# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who may read the pages, and what every answer carries (ADR-0191).

Every program and every account on the PC can reach 127.0.0.1, and so can a website the user
visits, through the browser. So:

* **A key, also on this PC.** The browser is opened with a ticket that works once; it becomes a
  cookie other websites cannot send or read. The key ends with the program.
* **The name in the address counts.** A website can point its own name at 127.0.0.1; a request
  under such a name is refused, whatever else it brings.
* **Every answer** forbids scripts, framing, storing and sending the address on, errors included.
"""

import hmac
import ipaddress
import secrets
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field

from starlette.datastructures import Headers, MutableHeaders
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

LOCAL_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})
#: Paths that answer without a key: the style and the icon, which hold nothing, and the way in.
OPEN_PATHS = frozenset({"/open", "/static/ui.css", "/static/icon.svg"})
#: The lookup API asks for a token of its own (:mod:`prohori.ui.api`); no cookie counts there.
API_PATH = "/api/"

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), clipboard-read=()",
}


def same(given: str, expected: str) -> bool:
    """Compared in the same time wherever they differ; any text may be ``given``."""
    return hmac.compare_digest(given.encode("utf-8", "replace"), expected.encode("utf-8"))


def new_key() -> str:
    return secrets.token_urlsafe(32)


def host_name(header: str) -> str:
    """The name in a ``Host`` header, without the port: ``[::1]:8737`` is ``::1``."""
    text = header.strip().lower()
    if text.startswith("["):
        return text[1:].partition("]")[0]
    return text.partition(":")[0]


def is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return False
    return True


def on_this_pc(request: Request) -> bool:
    """Whether the request comes from this PC itself, whatever address the server is bound to."""
    return request.client is not None and is_loopback(request.client.host)


def is_loopback(name: str) -> bool:
    return name == "localhost" or (is_address(name) and ipaddress.ip_address(name).is_loopback)


@dataclass
class Access:
    """The keys of one run, and the names it answers to."""

    port: int
    names: frozenset[str] = LOCAL_NAMES
    #: Reached under any address of this PC (bound to 0.0.0.0 or ::). A name never is enough then.
    any_address: bool = False
    #: In the link that is printed, for a second browser; works as long as the program runs.
    key: str = field(default_factory=new_key, repr=False)
    #: What the cookie holds: not the key, so a link never gives away a cookie or the other way.
    session: str = field(default_factory=new_key, repr=False)
    _ticket: str = field(default="", repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def cookie(self) -> str:
        """Its name holds the port: a browser gives cookies to every port of a PC."""
        return f"prohori_{self.port}"

    def ticket(self) -> str:
        """A key that works once, for the command line of the browser, which others can see."""
        with self._lock:
            self._ticket = new_key()
            return self._ticket

    def admits(self, given: str) -> bool:
        """Whether ``given`` is the key or the ticket, which is used up by it."""
        if same(given, self.key):
            return True
        with self._lock:
            if self._ticket and same(given, self._ticket):
                self._ticket = ""
                return True
        return False

    def answers_to(self, host: str) -> bool:
        name = host_name(host)
        return name in self.names or (self.any_address and is_address(name))

    def knows(self, request: Request) -> bool:
        return same(request.cookies.get(self.cookie, ""), self.session)

    def form_proof(self) -> str:
        """Goes into Prohori's own forms: another page on this PC gets the cookie sent along, since
        ports do not count, but cannot read this."""
        return hmac.new(self.session.encode(), b"form", "sha256").hexdigest()

    def let_in(self, target: str = "/") -> Response:
        response = RedirectResponse(target, status_code=303)
        response.set_cookie(self.cookie, self.session, httponly=True, samesite="strict", path="/")
        return response


class Guarded:
    """Around the whole application, its error pages included."""

    def __init__(self, app: ASGIApp, access: Access, refusal: "Refusal") -> None:
        self.app = app
        self.access = access
        self.refusal = refusal

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return  # no websockets, and nothing to do at the start or the end

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in HEADERS.items():
                    headers[name] = value
            await send(message)

        app = self._allowed(scope)
        await app(scope, receive, with_headers)

    def _allowed(self, scope: Scope) -> ASGIApp:
        hosts = Headers(scope=scope).getlist("host")
        if len(hosts) != 1 or not self.access.answers_to(hosts[0]):
            return self.refusal(421)
        path = scope["path"]
        if path in OPEN_PATHS or path.startswith(API_PATH) or self.access.knows(Request(scope)):
            return self.app
        return self.refusal(401)


class Refusal:
    """The pages of those who are not let in."""

    def __init__(self, pages: dict[int, str]) -> None:
        self.pages = pages

    def __call__(self, status: int) -> Response:
        return Response(self.pages[status], status, media_type="text/html")


def names_for(host: str, own_names: Iterable[str] = ()) -> tuple[frozenset[str], bool]:
    """The names a server bound to ``host`` answers to, and whether it does to any address."""
    name = host_name(f"[{host}]" if ":" in host else host)
    if is_loopback(name):
        return LOCAL_NAMES | {name}, False
    everywhere = is_address(name) and ipaddress.ip_address(name).is_unspecified
    return LOCAL_NAMES | {name} | {n.lower() for n in own_names if n}, everywhere
