# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notification tests: no network, no real settings, in-process fake servers."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from prohori.notify.settings import ENV_VARS
from prohori.schema import Incident
from tests.unit.enrich.conftest import isolated_settings, no_network

ROOT = Path(__file__).resolve().parents[3]
(SAMPLE,) = (ROOT / "samples" / "incidents").glob("INC-*.json")
ACCOUNT = "u-2001"
ADDRESS = "203.0.113.7"
SECRET = "s" * 40  # a fake webhook signing secret
WEBHOOK = "https://hooks.example.com/prohori/receiver-token-1234"
SLACK = "https://hooks.slack.com/services/T000/B000/slack-token-5678"

Handler = Callable[[httpx.Request], httpx.Response]

# The fixtures are autouse (no network, no real cache or keys); the constants are shared.
__all__ = [
    "ACCOUNT",
    "ADDRESS",
    "ROOT",
    "SAMPLE",
    "SECRET",
    "SLACK",
    "WEBHOOK",
    "FakeServer",
    "isolated_settings",
    "no_network",
    "sample",
]


@pytest.fixture(autouse=True)
def no_notify_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PROHORI_NOTIFY_STATE", str(tmp_path / "notify.sqlite3"))


def sample(**changes: Any) -> Incident:
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    data.update(changes)
    return Incident.model_validate(data)


class FakeServer:
    """Records requests and answers with ``handlers`` in turn (the last one repeats)."""

    def __init__(self, *handlers: Handler) -> None:
        self.handlers = list(handlers) or [lambda r: httpx.Response(200)]
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        handler = self.handlers[min(len(self.requests) - 1, len(self.handlers) - 1)]
        return handler(request)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self), follow_redirects=False)


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> FakeServer:
    """Every httpx client the channels make talks to this fake server."""
    fake = FakeServer()
    real = httpx.Client

    def client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs.pop("transport", None)
        return real(*args, transport=httpx.MockTransport(fake), **kwargs)

    monkeypatch.setattr(httpx, "Client", client)
    return fake
