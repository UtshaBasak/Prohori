# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The lookup API for the browser extension and the desktop app (docs/UI.md#the-lookup-api).

It answers programs on this PC only, whatever address the pages are bound to, and only with a
token. A token by a code belongs to the origin that sent the code; no website ever gets one, and
no answer allows one to read it.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from prohori.endpoint.content.links import LinkError
from prohori.enrich import parse_ip
from prohori.enrich.addresses import canonical
from prohori.reports import clean
from prohori.schema import Incident
from prohori.ui.access import on_this_pc
from prohori.ui.data import Source, SourceError
from prohori.ui.lookup import BusyError, Lookups
from prohori.ui.plain import MARKS, tell
from prohori.ui.tokens import Pairing, TokenError, TokenFile, is_extension
from prohori.version import __version__

MAX_BODY = 1024
#: A link may be long; a longer one than this is refused by the check itself.
MAX_LINK_BODY = 64 * 1024
MAX_INCIDENTS = 20
Answer = Callable[[Request], Response]


def _refused(status: int, text: str) -> Response:
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
    return JSONResponse({"error": text}, status, headers=headers)


async def _sent(request: Request, name: str, most: int) -> str | None:
    """The text ``name`` of a JSON body, if it is one of at most ``most`` bytes."""
    kind = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    body = b""
    async for part in request.stream():
        body += part
        if len(body) > most:
            raise OverflowError
    try:
        document = json.loads(body) if kind == "application/json" else None
        value = document[name] if isinstance(document, dict) else None
    except (ValueError, KeyError, RecursionError):
        return None
    return value if isinstance(value, str) else None


def _bearer(request: Request) -> str:
    kind, _, token = request.headers.get("authorization", "").partition(" ")
    return token.strip() if kind.lower() == "bearer" else ""


def _brief(incident: Incident) -> dict[str, object]:
    told = tell(incident)
    return {
        "id": incident.id,
        "title": clean(incident.title, 200),
        "severity": incident.severity.value,
        "severity_word": MARKS[incident.severity].word,
        "last_seen": incident.last_seen.isoformat(),
        "what_happened": list(told.what),
        "how_sure": told.sure,
        "what_to_do": list(told.now),
        "page": f"/incidents/{incident.id}",
    }


@dataclass
class Api:
    source: Source
    lookups: Lookups
    tokens: TokenFile
    pairing: Pairing

    # ------------------------------------------------------------------ who may ask

    def _turned_away(self, request: Request) -> Response | None:
        """The refusal for who may not ask; ``TokenError`` if that cannot be told."""
        if not on_this_pc(request):
            return _refused(403, "only programs on the same PC may ask")
        if not self.tokens.admits(_bearer(request), request.headers.get("origin", "")):
            return _refused(401, "a valid token is needed; connect again")
        return None

    def _with_token(self, answer: Answer) -> Answer:
        """``answer`` for those who have a token; the CORS headers for its own origin only."""

        def checked(request: Request) -> Response:
            origin = request.headers.get("origin", "")
            try:
                refused = self._turned_away(request)
                if refused is not None:
                    return refused
                response = answer(request)
            except (TokenError, SourceError) as error:
                response = _refused(503, clean(error))
            return _readable_by(response, origin)

        return checked

    def before(self, request: Request) -> Response:
        """The question a browser asks before the real one (a CORS preflight)."""
        origin = request.headers.get("origin", "")
        pairing = request.url.path.endswith("/pair")
        posted = pairing or request.url.path.endswith(("/link", "/leave"))
        try:
            known = pairing or any(b.origin == origin for b in self.tokens.connected())
        except TokenError:
            known = False
        if not (is_extension(origin) and known and on_this_pc(request)):
            return _refused(403, "not allowed from there")
        response = Response(status_code=204)
        response.headers["Access-Control-Allow-Methods"] = "POST" if posted else "GET"
        response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
        response.headers["Access-Control-Max-Age"] = "600"
        return _readable_by(response, origin)

    # ------------------------------------------------------------------ the answers

    def status(self, _request: Request) -> Response:
        return JSONResponse({"prohori": __version__, "online": self.lookups.online})

    def enrich(self, request: Request) -> Response:
        try:
            report = self.lookups.look_up(request.path_params["ip"])
        except ValueError:
            return _refused(400, "not an IP address")
        except BusyError:
            return _refused(503, "busy with other lookups; try again in a moment")
        return JSONResponse(report.model_dump(mode="json"))

    def incidents(self, request: Request) -> Response:
        try:
            address = str(canonical(parse_ip(request.query_params.get("ip", ""))))
        except ValueError:
            return _refused(400, "not an IP address")
        found = self.source.about(address, MAX_INCIDENTS)
        return JSONResponse(
            {"ip": address, "total": found.total, "incidents": [_brief(i) for i in found.items]}
        )

    async def link(self, request: Request) -> Response:
        """What is odd about a link. It comes in the body, so that it stands in no address."""
        origin = request.headers.get("origin", "")
        try:
            refused = await run_in_threadpool(self._turned_away, request)
            if refused is not None:
                return refused
            link = await _sent(request, "url", MAX_LINK_BODY)
            if link is None:
                return _readable_by(_refused(400, 'send {"url": "https://..."} as JSON'), origin)
            found = await run_in_threadpool(self.lookups.look_at, link)
        except OverflowError:
            return _readable_by(_refused(413, "too long"), origin)
        except LinkError as error:
            return _readable_by(_refused(400, clean(error)), origin)
        except (TokenError, ValueError, OSError) as error:  # a list on the disk is damaged
            return _readable_by(_refused(503, clean(error)), origin)
        findings = [
            {"level": f.level.value, "kind": f.kind, "reason": clean(f.reason, 400)}
            for f in found.findings
        ]
        answer = {"host": clean(found.host, 260), "site": clean(found.site, 260)}
        return _readable_by(
            JSONResponse({**answer, "serious": found.serious, "findings": findings}), origin
        )

    def leave(self, request: Request) -> Response:
        """The browser that asks ends its own connection."""
        if not self.tokens.disconnect(_bearer(request)):
            return _refused(400, "this token is not one of a browser")
        return JSONResponse({"ended": True})

    async def pair(self, request: Request) -> Response:
        """A code for a token. The one address here that changes something: who may ask."""
        origin = request.headers.get("origin", "")
        if not on_this_pc(request) or (origin and not is_extension(origin)):
            return _refused(403, "not allowed from there")
        try:
            code = await _sent(request, "code", MAX_BODY)
        except OverflowError:
            return _readable_by(_refused(413, "too long"), origin)
        if code is None:
            return _readable_by(_refused(400, 'send {"code": "123456"} as JSON'), origin)
        if not self.pairing.use(code.strip()):
            text = "wrong code, or it has ended; ask for a new one on Prohori's page"
            return _readable_by(_refused(403, text), origin)
        try:
            answer: Response = JSONResponse({"token": self.tokens.connect(origin)})
        except TokenError as error:
            answer = _refused(503, clean(error))
        return _readable_by(answer, origin)

    def routes(self) -> list[Route]:
        places = {
            "/api/v1/status": self.status,
            "/api/v1/enrich/{ip}": self.enrich,
            "/api/v1/incidents": self.incidents,
        }
        asked = [Route(p, self._with_token(a), methods=["GET"]) for p, a in places.items()]
        before = [Route(p, self.before, methods=["OPTIONS"]) for p in places]
        pair, link, leave = "/api/v1/pair", "/api/v1/link", "/api/v1/leave"
        return [
            *asked,
            *before,
            Route(link, self.link, methods=["POST"]),
            Route(link, self.before, methods=["OPTIONS"]),
            Route(leave, self._with_token(self.leave), methods=["POST"]),
            Route(leave, self.before, methods=["OPTIONS"]),
            Route(pair, self.pair, methods=["POST"]),
            Route(pair, self.before, methods=["OPTIONS"]),
        ]


def _readable_by(response: Response, origin: str) -> Response:
    if origin and is_extension(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
    return response
