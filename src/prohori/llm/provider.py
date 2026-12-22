# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""LLM providers behind one small interface.

A provider turns a :class:`Request` (system instruction and prompt) into a :class:`Response`, or
raises :class:`ProviderError`. Errors never contain the API key, and their text is shortened.

- ``none`` sends nothing; asking it for an answer raises :class:`ProviderDisabledError`.
- ``mock`` answers offline from the payload in the prompt and records every request, for tests
  and demonstrations.
- ``gemini`` calls the Gemini Developer API through the ``google-genai`` SDK (``llm`` extra) with
  ``generate_content``, one attempt per request (the SDK's own retries are turned off, so one
  request counts once against the daily budget) and a timeout.
- ``ollama`` calls a local Ollama server's ``/api/chat`` (default ``http://127.0.0.1:11434``)
  with ``httpx``, no SDK. Another machine needs ``PROHORI_LLM_ALLOW_REMOTE=true``.
- ``openai-compatible`` calls ``<base URL>/chat/completions`` with ``httpx``, no SDK: only the
  minimal documented contract (``model``, ``messages``, ``max_tokens``, ``temperature``).

Every provider gets the same :class:`Request`, so redaction, fencing, the budget, the answer
checks and the fallback are the same. ``sends_data`` says whether a request leaves this
machine: false for a loopback endpoint, unless the model is one Ollama runs in its cloud.
"""

import json
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Protocol

import httpx

from prohori.llm import MissingExtraError
from prohori.llm.endpoint import (
    Endpoint,
    EndpointError,
    HTTPStatusError,
    check_endpoint,
    make_client,
    post_json,
)
from prohori.llm.endpoint import clean as _clean_text
from prohori.parsers import sanitize

if TYPE_CHECKING:
    from prohori.llm.settings import LLMSettings

MAX_ERROR = 300


@dataclass(frozen=True)
class Request:
    system: str
    prompt: str
    max_output_tokens: int = 1024
    temperature: float = 0.2


@dataclass(frozen=True)
class Response:
    text: str
    model: str
    input_tokens: int | None = None
    output_tokens: int | None = None


class ProviderError(RuntimeError):
    """The provider could not answer (the caller falls back to a local summary)."""


class ProviderDisabledError(ProviderError):
    """The ``none`` provider: the LLM analyst is off."""


class QuotaError(ProviderError):
    """The provider's rate limit or quota was reached (HTTP 429)."""


class Provider(Protocol):
    name: ClassVar[str]

    @property
    def sends_data(self) -> bool:
        """Whether a request leaves this machine."""

    def generate(self, request: Request) -> Response:
        """Answer ``request`` or raise :class:`ProviderError`."""


class NoneProvider:
    name: ClassVar[str] = "none"
    sends_data: ClassVar[bool] = False

    def generate(self, request: Request) -> Response:
        del request
        raise ProviderDisabledError("the LLM analyst is off")


@dataclass
class MockProvider:
    """Answers offline; ``requests`` keeps what it was sent.

    With ``script``, it returns those answers in order (tests use this to play a model that
    calls tools or obeys an injected instruction). Without one, it writes a short answer from the
    incident payload and the first source in the prompt, citing only what it was given.
    """

    name: ClassVar[str] = "mock"
    sends_data: ClassVar[bool] = False
    requests: list[Request] = field(default_factory=list)
    script: list[str] = field(default_factory=list)

    def generate(self, request: Request) -> Response:
        self.requests.append(request)
        text = self.script.pop(0) if self.script else _mock_answer(request.prompt)
        return Response(
            text=text,
            model="mock",
            input_tokens=len(request.prompt) // 4,
            output_tokens=len(text) // 4,
        )


_UNFENCE = re.compile(r"⟦/?u:[0-9a-f]{8}⟧")


def _mock_answer(prompt: str) -> str:
    lines: list[str] = []
    # The last closing tag: a log value can contain "</incident>" (it stays inside its fence).
    start, end = prompt.find("<incident>"), prompt.rfind("</incident>")
    if start >= 0 and end > start:
        data = json.loads(_UNFENCE.sub("", prompt[start + len("<incident>") : end]))
        rules = ", ".join(sorted({a["rule"] for a in data["alerts"]}))
        accounts = sorted({v for k, vs in data["entities"].items() if "user" in k for v in vs})
        lines += [
            "## Summary",
            f"{data['title']} ({data['severity']}, score {data['score']:g}).",
            "",
            "## Evidence",
            f"- Rules: {rules}.",
            f"- Accounts: {', '.join(accounts) or 'none named'}.",
            f"- {data['timeline']['events']} events from {data['first_seen']} to "
            f"{data['last_seen']}.",
            "",
            "## Next steps",
            *(f"- {a}" for a in data["recommended_actions"][:3]),
        ]
    source = re.search(r"^\[S1\] \(([^)]+)\) (.+)$", prompt, re.MULTILINE)
    if source:
        lines += ["", "## Sources", f"- [S1] {source.group(2)}"]
    return "\n".join(lines) or "No incident or source was given."


class GeminiProvider:
    """The Gemini Developer API (``google-genai``). ``client`` is injected in tests."""

    name: ClassVar[str] = "gemini"
    sends_data: ClassVar[bool] = True

    def __init__(
        self, api_key: str, model: str, *, timeout: float = 60.0, client: object = None
    ) -> None:
        if not api_key and client is None:
            raise ProviderError("GEMINI_API_KEY is not set")
        self.model = model
        self._key = api_key
        self._client: Any = client if client is not None else _client(api_key, timeout)

    def generate(self, request: Request) -> Response:
        config = {
            "system_instruction": request.system,
            "max_output_tokens": request.max_output_tokens,
            "temperature": request.temperature,
        }
        try:
            response = self._client.models.generate_content(
                model=self.model, contents=request.prompt, config=config
            )
        except Exception as exc:  # the SDK's APIError, httpx timeouts, connection errors
            raise self._error(exc) from None
        text = getattr(response, "text", None)
        if not text or not text.strip():
            raise ProviderError(f"no answer from {self.model} ({_finish_reason(response)})")
        usage = getattr(response, "usage_metadata", None)
        return Response(
            text=text,
            model=self.model,
            input_tokens=getattr(usage, "prompt_token_count", None),
            output_tokens=getattr(usage, "candidates_token_count", None),
        )

    def _error(self, exc: Exception) -> ProviderError:
        code = getattr(exc, "code", None)
        message = _clean(str(exc), self._key)
        if code == 429:  # HTTP Too Many Requests
            return QuotaError(f"Gemini rate limit or quota reached: {message}")
        if code in {401, 403}:
            return ProviderError(f"Gemini refused the API key ({code})")
        if "timeout" in type(exc).__name__.lower():
            return ProviderError("Gemini did not answer in time")
        prefix = f"Gemini error {code}" if code else f"Gemini request failed ({type(exc).__name__})"
        return ProviderError(f"{prefix}: {message}")


def _client(api_key: str, timeout: float) -> Any:  # noqa: ANN401 - google-genai is optional
    try:
        from google import genai
        from google.genai import types
    except ImportError as exc:
        raise MissingExtraError("the gemini provider") from exc
    options = types.HttpOptions(
        timeout=int(timeout * 1000),  # milliseconds
        retry_options=types.HttpRetryOptions(attempts=1),
    )
    # vertexai=False and an explicit key: GOOGLE_GENAI_USE_VERTEXAI or GOOGLE_API_KEY in the
    # environment never redirect the request or replace the key.
    return genai.Client(api_key=api_key, vertexai=False, http_options=options)


def _finish_reason(response: object) -> str:
    candidates = getattr(response, "candidates", None) or []
    reason = getattr(candidates[0], "finish_reason", None) if candidates else None
    value = getattr(reason, "value", reason)
    return f"finish reason {value}" if value else "the answer was empty or blocked"


def _clean(text: str, key: str) -> str:
    if key:
        text = text.replace(key, "[key]")
    text = re.sub(r"key=[A-Za-z0-9_-]{8,}", "key=[key]", text)
    text = sanitize(" ".join(text.split()))
    return text if len(text) <= MAX_ERROR else text[: MAX_ERROR - 1] + "…"


#: Ollama passes models with these endings (``gpt-oss:120b-cloud``) on to its own cloud, even when
#: they are asked for through the server on this machine.
CLOUD_MODELS = ("-cloud", ":cloud")
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"


class _HTTPProvider:
    """Shared by the ``httpx`` providers: one POST per request, errors mapped and cleaned."""

    name: ClassVar[str]
    label: ClassVar[str]

    def __init__(
        self, endpoint: Endpoint, model: str, *, key: str, timeout: float, client: object
    ) -> None:
        if not model:
            raise ProviderError(f"PROHORI_LLM_MODEL is not set (the {self.name} provider needs it)")
        self.endpoint = endpoint
        self.model = model
        self._key = key
        self._client: httpx.Client = (
            client if isinstance(client, httpx.Client) else make_client(endpoint, timeout)
        )

    @property
    def sends_data(self) -> bool:
        return not self.endpoint.local or self.model.lower().endswith(CLOUD_MODELS)

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else None
        try:
            return post_json(self._client, self.endpoint.url(path), body, headers=headers)
        except HTTPStatusError as exc:
            raise self._status_error(exc.status, str(exc)) from None
        except httpx.TimeoutException:
            raise ProviderError(f"{self.label} did not answer in time") from None
        except httpx.ConnectError:
            raise ProviderError(
                f"could not connect to {self.label} at {self.endpoint.host}; is it running?"
            ) from None
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            raise ProviderError(f"{self.label} request failed ({type(exc).__name__})") from None
        except ValueError as exc:
            raise ProviderError(f"{self.label}: {_clean_text(str(exc), self._key)}") from None

    def _status_error(self, status: int, message: str) -> ProviderError:
        text = _clean_text(message, self._key)
        if status == 429:  # HTTP Too Many Requests
            return QuotaError(f"{self.label} rate limit or quota reached: {text}")
        if status in {401, 403}:
            return ProviderError(f"{self.label} refused the request ({status}): {text}")
        if 300 <= status < 400:
            return ProviderError(f"{self.label} answered with a redirect ({status}), not followed")
        return ProviderError(f"{self.label} error {status}: {text}")

    def _answer(self, text: object, reason: object, usage: tuple[object, object]) -> Response:
        if not isinstance(text, str) or not text.strip():
            why = f"finish reason {reason}" if isinstance(reason, str) and reason else "empty"
            raise ProviderError(f"no answer from {self.model} ({_clean_text(why)})")
        tokens = [u if isinstance(u, int) and not isinstance(u, bool) else None for u in usage]
        return Response(
            text=text, model=self.model, input_tokens=tokens[0], output_tokens=tokens[1]
        )


def _messages(request: Request) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": request.system},
        {"role": "user", "content": request.prompt},
    ]


class OllamaProvider(_HTTPProvider):
    """A local Ollama server (``POST /api/chat``, not streamed). ``client`` is injected in tests.

    Only a loopback URL is allowed unless ``allow_remote``: Ollama has no TLS or keys of its own,
    so another machine is an explicit choice.

    Raises:
        ProviderError: if the URL is not allowed or no model is set.
    """

    name: ClassVar[str] = "ollama"
    label: ClassVar[str] = "Ollama"

    def __init__(
        self,
        model: str,
        base_url: str = DEFAULT_OLLAMA_URL,
        *,
        allow_remote: bool = False,
        timeout: float = 60.0,
        client: object = None,
    ) -> None:
        endpoint = _endpoint(
            base_url or DEFAULT_OLLAMA_URL, allow_remote=allow_remote, remote_https=False
        )
        super().__init__(endpoint, model, key="", timeout=timeout, client=client)

    def generate(self, request: Request) -> Response:
        data = self._post(
            "api/chat",
            {
                "model": self.model,
                "messages": _messages(request),
                "stream": False,
                "options": {
                    "temperature": request.temperature,
                    "num_predict": request.max_output_tokens,
                },
            },
        )
        message = data.get("message")
        text = message.get("content") if isinstance(message, dict) else None
        usage = (data.get("prompt_eval_count"), data.get("eval_count"))
        return self._answer(text, data.get("done_reason"), usage)


class OpenAICompatibleProvider(_HTTPProvider):
    """Any server with the OpenAI ``POST <base URL>/chat/completions`` contract.

    ``base_url`` includes the version path (``https://api.example.com/v1``,
    ``http://127.0.0.1:1234/v1``). A loopback server is allowed over http; another machine needs
    https, or ``allow_remote`` for plain http. The key is optional (local servers need none) and
    sent as a bearer token.

    Raises:
        ProviderError: if the URL is missing or not allowed, or no model is set.
    """

    name: ClassVar[str] = "openai-compatible"
    label: ClassVar[str] = "the OpenAI-compatible server"

    def __init__(
        self,
        model: str,
        base_url: str,
        *,
        api_key: str = "",
        allow_remote: bool = False,
        timeout: float = 60.0,
        client: object = None,
    ) -> None:
        if not base_url.strip():
            raise ProviderError("PROHORI_LLM_BASE_URL is not set (openai-compatible needs it)")
        endpoint = _endpoint(base_url, allow_remote=allow_remote, remote_https=True)
        super().__init__(endpoint, model, key=api_key, timeout=timeout, client=client)

    def generate(self, request: Request) -> Response:
        data = self._post(
            "chat/completions",
            {
                "model": self.model,
                "messages": _messages(request),
                "max_tokens": request.max_output_tokens,
                "temperature": request.temperature,
            },
        )
        choices = data.get("choices")
        first = choices[0] if isinstance(choices, list) and choices else None
        message = first.get("message") if isinstance(first, dict) else None
        text = message.get("content") if isinstance(message, dict) else None
        reason = first.get("finish_reason") if isinstance(first, dict) else None
        usage = data.get("usage")
        if not isinstance(usage, dict):
            usage = {}
        return self._answer(
            text, reason, (usage.get("prompt_tokens"), usage.get("completion_tokens"))
        )


def _endpoint(url: str, *, allow_remote: bool, remote_https: bool) -> Endpoint:
    try:
        return check_endpoint(
            url, what="PROHORI_LLM_BASE_URL", allow_remote=allow_remote, remote_https=remote_https
        )
    except EndpointError as exc:
        raise ProviderError(str(exc)) from None


def make_provider(name: str, settings: "LLMSettings", model: str | None = None) -> Provider:
    """The real provider ``name`` (``gemini``, ``ollama`` or ``openai-compatible``).

    Raises:
        ProviderError: if a setting it needs is missing or not allowed.
        MissingExtraError: if ``gemini`` is asked for without the ``llm`` extra.
    """
    chosen = model or settings.model_for(name)
    if name == "gemini":
        return GeminiProvider(settings.api_key, chosen, timeout=settings.timeout)
    if name == "ollama":
        return OllamaProvider(
            chosen,
            settings.base_url or DEFAULT_OLLAMA_URL,
            allow_remote=settings.allow_remote,
            timeout=settings.timeout,
        )
    if name == "openai-compatible":
        return OpenAICompatibleProvider(
            chosen,
            settings.base_url,
            api_key=settings.llm_api_key,
            allow_remote=settings.allow_remote,
            timeout=settings.timeout,
        )
    raise ProviderError(f"{name} is not a provider that answers")
