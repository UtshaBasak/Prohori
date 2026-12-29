# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A browser without a network, and made-up incidents in a folder and in a database."""

import asyncio
import json
from collections.abc import Callable
from datetime import timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from prohori.enrich import EnrichSettings, build_enricher
from prohori.learn.progress import Progress
from prohori.pipeline.sink import DuckDBSink, _alert_row, _incident_row
from prohori.pipeline.transport import MemoryTransport
from prohori.schema import Incident
from prohori.ui.access import Access
from prohori.ui.data import Source
from prohori.ui.lookup import Lookups
from prohori.ui.pages import build_app
from prohori.ui.pc import ThisPc
from prohori.ui.tokens import TokenFile

PORT = 8737
HOME = f"http://127.0.0.1:{PORT}"
SCRIPT = "<script>alert(1)</script>"


class Browser:
    """Asks the application directly; cookies are kept as a browser keeps them."""

    def __init__(self, app: Any, base: str = HOME, address: str = "127.0.0.1") -> None:
        self.address = address
        self.app = app
        self.base = base
        self.cookies = httpx.Cookies()

    def ask(self, method: str, path: str, **more: Any) -> httpx.Response:
        async def go() -> httpx.Response:
            transport = httpx.ASGITransport(
                self.app, raise_app_exceptions=False, client=(self.address, 50000)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url=self.base, cookies=self.cookies
            ) as client:
                answer = await client.request(method, path, **more)
                self.cookies = client.cookies
                return answer

        return asyncio.run(go())

    def get(self, path: str, **more: Any) -> httpx.Response:
        return self.ask("GET", path, **more)


def make_incident(number: int, **changes: Any) -> Incident:
    when = f"2026-10-24T{number % 24:02}:00:00Z"
    alert = {
        "detector_id": "PRH-AUTH-001",
        "title": "Brute-force sign-in attempts from one IP",
        "severity": "high",
        "event_ids": [f"evt-{number}"],
        "entities": {"source.ip": "203.0.113.7", "user.name": "amina"},
        "first_seen": when,
        "last_seen": when,
        "explanation": "12 failures in 5 minutes",
    }
    data = {
        "id": f"INC-{number:016x}",
        "title": f"Incident number {number}",
        "severity": "high",
        "score": 50,
        "first_seen": when,
        "last_seen": when,
        "entities": {"source.ip": ["203.0.113.7"], "user.name": ["amina"]},
        "alerts": [alert],
        "indicators": [{"type": "ip", "value": "203.0.113.7"}],
        "recommended_actions": [
            "Block the address.",
            "Ask Amina.",
            "Look again.",
            "Write it down.",
        ],
        **changes,
    }
    return Incident.model_validate_json(json.dumps(data))


def write_folder(folder: Path, incidents: list[Incident], *extra: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    lines = [i.model_dump_json() for i in incidents] + list(extra)
    (folder / "incidents.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return folder


def write_database(path: Path, incidents: list[Incident]) -> Path:
    sink = DuckDBSink(MemoryTransport(), path)
    if not incidents:
        sink.close()
        return path
    sink.write(
        {
            # as the sink stores them: JSON with escapes for everything that is not ASCII
            "incidents": [
                _incident_row(i, json.dumps(i.model_dump(mode="json"))) for i in incidents
            ],
            "alerts": [
                _alert_row(a, json.dumps(a.model_dump(mode="json")))
                for i in incidents
                for a in i.alerts
            ],
        }
    )
    sink.close()
    return path


@pytest.fixture
def access() -> Access:
    return Access(PORT)


@pytest.fixture
def tokens(tmp_path: Path) -> TokenFile:
    return TokenFile(tmp_path / "settings" / "ui.json")


@pytest.fixture
def make_app(access: Access, tokens: TokenFile, tmp_path: Path) -> Callable[..., Any]:
    """The application over a source, with offline lookups and files of its own."""
    settings = EnrichSettings(cache_path=tmp_path / "cache" / "enrich.sqlite3")
    lookups = Lookups(lambda: build_enricher(settings, offline=True))

    no_service = ThisPc(lambda: None, tmp_path / "no audit")

    def make(
        source: Source, own: Access = access, asked: Lookups = lookups, pc: ThisPc = no_service
    ) -> Any:
        return build_app(source, own, asked, tokens, pc, Progress(tmp_path / "learn.json"))

    return make


@pytest.fixture
def let_in(access: Access, make_app: Callable[..., Any]) -> Callable[[Source], Browser]:
    """A browser that has the key, over a source."""

    def make(source: Source) -> Browser:
        browser = Browser(make_app(source))
        assert browser.get(f"/open?key={access.key}").status_code == 303
        return browser

    return make


@pytest.fixture(autouse=True)
def _the_clock_of_dhaka(monkeypatch: pytest.MonkeyPatch) -> None:
    """The tests see another zone than UTC, the same on every PC."""
    monkeypatch.setattr("prohori.ui.clock.ZONE", timezone(timedelta(hours=6)))
