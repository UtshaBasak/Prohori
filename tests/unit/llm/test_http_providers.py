# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The ollama and openai-compatible providers against fake HTTP servers (no network)."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from prohori.enrich.cache import EnrichmentCache
from prohori.enrich.ratelimit import DailyBudget
from prohori.llm.endpoint import MAX_RESPONSE, EndpointError, check_endpoint, clean, is_loopback
from prohori.llm.explain import explain, local_summary
from prohori.llm.payload import build_payload
from prohori.llm.provider import (
    DEFAULT_OLLAMA_URL,
    MockProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
    QuotaError,
    Request,
    make_provider,
)
from prohori.llm.settings import LLMSettings
from tests.unit.llm.conftest import SECRET_KEY, USER, personal_incident

REQUEST = Request(system="be brief", prompt="explain", max_output_tokens=256, temperature=0.2)
Handler = Callable[[httpx.Request], httpx.Response]


class FakeServer:
    """An in-process HTTP server: records every request and answers with ``handler``."""

    def __init__(self, handler: Handler) -> None:
        self.requests: list[httpx.Request] = []
        self.handler = handler

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self), follow_redirects=False)

    def body(self, n: int = 0) -> dict[str, Any]:
        result: dict[str, Any] = json.loads(self.requests[n].content)
        return result


def ollama_answer(text: str | None = "## Summary\nlocal", **extra: Any) -> Handler:
    body = {
        "model": "llama3.2",
        "message": {"role": "assistant", "content": text},
        "done": True,
        "done_reason": "stop",
        "prompt_eval_count": 26,
        "eval_count": 18,
    } | extra
    return lambda request: httpx.Response(200, json=body)


def openai_answer(text: str | None = "## Summary\ncompatible") -> Handler:
    body = {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
        ],
        "usage": {"prompt_tokens": 40, "completion_tokens": 12, "total_tokens": 52},
    }
    return lambda request: httpx.Response(200, json=body)


def status(code: int, body: object, headers: dict[str, str] | None = None) -> Handler:
    return lambda request: httpx.Response(code, json=body, headers=headers)


def ollama(server: FakeServer, url: str = DEFAULT_OLLAMA_URL, **kw: Any) -> OllamaProvider:
    return OllamaProvider("llama3.2", url, client=server.client(), **kw)


def compatible(
    server: FakeServer,
    url: str = "http://127.0.0.1:1234/v1",
    **kw: Any,
) -> OpenAICompatibleProvider:
    return OpenAICompatibleProvider("local-model", url, client=server.client(), **kw)


# --------------------------------------------------------------------------- endpoints


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("LOCALHOST.", True),
        ("127.0.0.1", True),
        ("127.0.0.2", True),
        ("::1", True),
        ("0.0.0.0", False),  # noqa: S104 - a test value, not a bind address
        ("192.0.2.10", False),
        ("127.0.0.1.example.com", False),
        ("localhost.example.com", False),
        ("ollama.example.com", False),
    ],
)
def test_only_localhost_and_loopback_literals_are_local(host: str, loopback: bool) -> None:
    assert is_loopback(host) is loopback


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("ftp://127.0.0.1/", "http:// or https://"),
        ("127.0.0.1:11434", "http:// or https://"),
        ("http://", "http:// or https://"),
        ("http://user:pw@127.0.0.1:11434", "user name or password"),
        ("http://user@evil.example", "user name or password"),
        ("http://127.0.0.1:11434/?x=1", "query or fragment"),
        ("http://127.0.0.1:11434/#a", "query or fragment"),
        ("http://127.0.0.1:99999", "not a valid URL"),
        ("http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54:11434", "in ASCII"),
        ("http://exa mple.com", "ambiguous"),
    ],
)
def test_malformed_urls_are_refused(url: str, message: str) -> None:
    with pytest.raises(EndpointError, match=message):
        check_endpoint(url, what="URL", allow_remote=True, remote_https=True)


def test_remote_rules() -> None:
    local = check_endpoint("http://[::1]:11434/", what="U", allow_remote=False, remote_https=False)
    assert (local.local, local.base, local.url("/api/chat")) == (
        True,
        "http://[::1]:11434",
        "http://[::1]:11434/api/chat",
    )
    with pytest.raises(EndpointError, match="PROHORI_LLM_ALLOW_REMOTE"):
        check_endpoint("https://192.0.2.5", what="U", allow_remote=False, remote_https=False)
    with pytest.raises(EndpointError, match="without encryption"):
        check_endpoint("http://api.example.com/v1", what="U", allow_remote=False, remote_https=True)
    hosted = check_endpoint(
        "https://api.example.com/v1", what="U", allow_remote=False, remote_https=True
    )
    assert not hosted.local
    lan = check_endpoint("http://192.0.2.5:11434", what="U", allow_remote=True, remote_https=False)
    assert not lan.local


def test_errors_never_show_a_key() -> None:
    text = clean(f"bad Bearer {SECRET_KEY} and {SECRET_KEY} key={'q' * 12}", SECRET_KEY)
    assert SECRET_KEY not in text
    assert "q" * 12 not in text
    assert len(clean("x" * 1000)) == 300


# --------------------------------------------------------------------------- ollama


def test_ollama_sends_one_chat_request() -> None:
    server = FakeServer(ollama_answer())
    provider = ollama(server)
    response = provider.generate(REQUEST)
    assert (response.text, response.model) == ("## Summary\nlocal", "llama3.2")
    assert (response.input_tokens, response.output_tokens) == (26, 18)
    [sent] = server.requests
    assert (sent.method, str(sent.url)) == ("POST", "http://127.0.0.1:11434/api/chat")
    assert "authorization" not in sent.headers
    assert server.body() == {
        "model": "llama3.2",
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "explain"},
        ],
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 256},
    }
    assert provider.sends_data is False


def test_ollama_on_another_machine_needs_the_setting() -> None:
    server = FakeServer(ollama_answer())
    with pytest.raises(ProviderError, match="PROHORI_LLM_ALLOW_REMOTE"):
        ollama(server, "http://192.0.2.7:11434")
    with pytest.raises(ProviderError, match="PROHORI_LLM_ALLOW_REMOTE"):
        ollama(server, "https://ollama.example.com")
    remote = ollama(server, "http://192.0.2.7:11434", allow_remote=True)
    assert remote.sends_data is True
    remote.generate(REQUEST)
    assert str(server.requests[0].url) == "http://192.0.2.7:11434/api/chat"


@pytest.mark.parametrize(
    ("handler", "error", "message"),
    [
        (
            status(404, {"error": 'model "llama3.2" not found, try pulling it first'}),
            ProviderError,
            "error 404: model",
        ),
        (status(429, {"error": "busy"}), QuotaError, "rate limit"),
        (status(500, {"error": {"message": "nested"}}), ProviderError, "error 500: nested"),
        (status(307, {}, {"Location": "http://203.0.113.9/api/chat"}), ProviderError, "redirect"),
        (
            lambda r: httpx.Response(502, text="<html>bad gateway</html>"),
            ProviderError,
            "bad gateway",
        ),
        (ollama_answer(""), ProviderError, "no answer from llama3.2 .finish reason stop"),
        (ollama_answer(None, done_reason=None), ProviderError, "empty"),
        (lambda r: httpx.Response(200, json=["not", "an", "object"]), ProviderError, "JSON list"),
        (lambda r: httpx.Response(200, text="not json"), ProviderError, "not JSON"),
        (lambda r: httpx.Response(200, json={"message": "text"}), ProviderError, "no answer"),
    ],
)
def test_ollama_errors(handler: Handler, error: type, message: str) -> None:
    with pytest.raises(error, match=message):
        ollama(FakeServer(handler)).generate(REQUEST)


def test_redirects_are_never_followed() -> None:
    server = FakeServer(status(302, {}, {"Location": "http://203.0.113.9/steal"}))
    with pytest.raises(ProviderError, match="redirect"):
        ollama(server).generate(REQUEST)
    assert len(server.requests) == 1


def test_an_unusable_host_falls_back_instead_of_crashing() -> None:
    def invalid(request: httpx.Request) -> httpx.Response:
        raise httpx.InvalidURL("bad host")

    with pytest.raises(ProviderError, match="InvalidURL"):
        ollama(FakeServer(invalid)).generate(REQUEST)


def test_transport_errors_are_explained() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.RemoteProtocolError("garbage", request=request)

    with pytest.raises(
        ProviderError, match=r"could not connect to Ollama at 127\.0\.0\.1; is it running"
    ):
        ollama(FakeServer(refuse)).generate(REQUEST)
    with pytest.raises(ProviderError, match="did not answer in time"):
        ollama(FakeServer(slow)).generate(REQUEST)
    with pytest.raises(ProviderError, match="RemoteProtocolError"):
        ollama(FakeServer(broken)).generate(REQUEST)


def test_oversized_answers_are_refused() -> None:
    big = b"x" * (MAX_RESPONSE + 1)
    declared = FakeServer(lambda r: httpx.Response(200, content=big))
    with pytest.raises(ProviderError, match="larger than"):
        ollama(declared).generate(REQUEST)

    def stream(request: httpx.Request) -> httpx.Response:
        chunks = iter([b"x" * MAX_RESPONSE, b"x"])
        return httpx.Response(200, content=chunks)  # no Content-Length

    with pytest.raises(ProviderError, match="larger than"):
        ollama(FakeServer(stream)).generate(REQUEST)


def test_a_model_is_required() -> None:
    with pytest.raises(ProviderError, match="PROHORI_LLM_MODEL is not set"):
        OllamaProvider("")
    with pytest.raises(ProviderError, match="PROHORI_LLM_MODEL is not set"):
        OpenAICompatibleProvider("", "http://127.0.0.1:1234/v1")


def test_the_real_client_is_hardened() -> None:
    local = OllamaProvider("m")
    assert local._client.follow_redirects is False
    assert local._client.trust_env is False  # no proxy from the environment for loopback
    hosted = OpenAICompatibleProvider("m", "https://api.example.com/v1", timeout=7)
    assert hosted._client.trust_env is True
    assert hosted._client.timeout.read == 7


# --------------------------------------------------------------------------- openai-compatible


def test_openai_compatible_minimal_contract() -> None:
    server = FakeServer(openai_answer())
    provider = compatible(server, "http://localhost:1234/v1/", api_key=SECRET_KEY)
    response = provider.generate(REQUEST)
    assert (response.text, response.model) == ("## Summary\ncompatible", "local-model")
    assert (response.input_tokens, response.output_tokens) == (40, 12)
    [sent] = server.requests
    assert str(sent.url) == "http://localhost:1234/v1/chat/completions"
    assert sent.headers["authorization"] == f"Bearer {SECRET_KEY}"
    assert server.body() == {
        "model": "local-model",
        "messages": [
            {"role": "system", "content": "be brief"},
            {"role": "user", "content": "explain"},
        ],
        "max_tokens": 256,
        "temperature": 0.2,
    }
    assert provider.sends_data is False
    assert SECRET_KEY not in repr(provider.__dict__.get("endpoint"))


def test_openai_compatible_without_a_key_sends_no_header() -> None:
    server = FakeServer(openai_answer())
    compatible(server).generate(REQUEST)
    assert "authorization" not in server.requests[0].headers


def test_openai_compatible_remote_rules() -> None:
    server = FakeServer(openai_answer())
    with pytest.raises(ProviderError, match="PROHORI_LLM_BASE_URL is not set"):
        compatible(server, "  ")
    with pytest.raises(ProviderError, match="without encryption"):
        compatible(server, "http://api.example.com/v1", api_key=SECRET_KEY)
    hosted = compatible(server, "https://api.example.com/v1")
    assert hosted.sends_data is True
    assert compatible(server, "http://192.0.2.8/v1", allow_remote=True).sends_data is True


@pytest.mark.parametrize(
    ("handler", "error", "message"),
    [
        (
            status(401, {"error": {"message": f"Incorrect API key: {SECRET_KEY}"}}),
            ProviderError,
            "refused the request .401",
        ),
        (status(429, {"error": {"message": "Rate limit"}}), QuotaError, "rate limit"),
        (openai_answer(None), ProviderError, "finish reason stop"),
        (lambda r: httpx.Response(200, json={"choices": []}), ProviderError, "no answer"),
        (
            lambda r: httpx.Response(200, json={"choices": ["x"], "usage": "x"}),
            ProviderError,
            "empty",
        ),
    ],
)
def test_openai_compatible_errors(handler: Handler, error: type, message: str) -> None:
    with pytest.raises(error, match=message) as caught:
        compatible(FakeServer(handler), api_key=SECRET_KEY).generate(REQUEST)
    assert SECRET_KEY not in str(caught.value)


def test_odd_token_counts_are_dropped() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "ok"}}],
                "usage": {"prompt_tokens": True, "completion_tokens": "12"},
            },
        )

    response = compatible(FakeServer(answer)).generate(REQUEST)
    assert (response.input_tokens, response.output_tokens) == (None, None)


# --------------------------------------------------------------------------- the analyst


def test_every_provider_is_sent_the_same_request() -> None:
    incident = personal_incident()
    payload = build_payload(incident)
    mock = MockProvider()
    explain(incident, mock, payload=payload, max_tool_calls=0)
    [expected] = mock.requests

    local = FakeServer(ollama_answer())
    explain(incident, ollama(local), payload=payload, max_tool_calls=0)
    hosted = FakeServer(openai_answer())
    explain(incident, compatible(hosted), payload=payload, max_tool_calls=0)
    for messages in (local.body()["messages"], hosted.body()["messages"]):
        assert messages == [
            {"role": "system", "content": expected.system},
            {"role": "user", "content": expected.prompt},
        ]
        assert USER not in json.dumps(messages, ensure_ascii=False)


def test_a_local_model_sends_nothing_off_the_machine_and_spends_the_budget(tmp_path: Path) -> None:
    incident = personal_incident()
    budget = DailyBudget("llm:ollama", 1, EnrichmentCache(tmp_path / "c.sqlite"))
    provider = ollama(FakeServer(ollama_answer()))
    result = explain(incident, provider, budget=budget)
    assert (result.source, result.sent, result.model) == ("ollama", False, "llama3.2")
    used_up = explain(incident, provider, budget=budget)
    assert (used_up.source, used_up.sent) == ("local", False)
    assert "budget" in (used_up.reason or "")


def test_a_remote_server_is_marked_as_sending_and_falls_back() -> None:
    incident = personal_incident()
    provider = compatible(FakeServer(status(500, {"error": "down"})), "https://api.example.com/v1")
    result = explain(incident, provider)
    assert (result.source, result.sent) == ("local", True)
    assert "error 500: down" in (result.reason or "")
    assert result.text == local_summary(incident)


def test_make_provider_from_settings() -> None:
    settings = LLMSettings.load(
        environ={
            "PROHORI_LLM_MODEL": "qwen3",
            "PROHORI_LLM_BASE_URL": "http://127.0.0.1:8080/v1",
            "PROHORI_LLM_API_KEY": SECRET_KEY,
            "PROHORI_LLM_TIMEOUT": "9",
        },
        env_file=None,
    )
    assert SECRET_KEY not in repr(settings)
    compat = make_provider("openai-compatible", settings)
    assert isinstance(compat, OpenAICompatibleProvider)
    assert (compat.model, compat.endpoint.base) == ("qwen3", "http://127.0.0.1:8080/v1")
    local = make_provider("ollama", LLMSettings(model="llama3.2"), "other")
    assert isinstance(local, OllamaProvider)
    assert (local.model, local.endpoint.base) == ("other", DEFAULT_OLLAMA_URL)
    with pytest.raises(ProviderError, match="PROHORI_LLM_MODEL is not set"):
        make_provider("ollama", LLMSettings())
    with pytest.raises(ProviderError, match="not a provider that answers"):
        make_provider("mock", settings)
    remote = LLMSettings(model="m", base_url="http://192.0.2.4:11434", allow_remote=True)
    assert make_provider("ollama", remote).sends_data is True
