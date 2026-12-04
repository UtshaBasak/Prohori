# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""HTTP endpoints of the self-hosted and OpenAI-compatible providers: checked, then called.

:func:`check_endpoint` decides whether a base URL stays on this machine. Only ``localhost`` and
literal loopback addresses (``127.0.0.0/8``, ``::1``) count; host names are never resolved, so a
name that happens to point at this machine is still treated as remote (the safe direction: it
is reported as sending data). Another machine needs ``PROHORI_LLM_ALLOW_REMOTE`` (or https, for
an OpenAI-compatible server); user names or passwords in the URL, queries and fragments are
refused.

:func:`post_json` sends one JSON request with ``httpx``: no redirects (a redirect could leave the
machine), no proxy from the environment for a loopback URL, a capped response size and errors
that never contain the API key.
"""

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from prohori.parsers import sanitize

#: Largest response read, in bytes.
MAX_RESPONSE = 1024 * 1024
MAX_ERROR = 300


class EndpointError(ValueError):
    """The base URL is malformed or not allowed."""


class HTTPStatusError(RuntimeError):
    """The server answered with a status other than 200."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Endpoint:
    base: str  # without a trailing slash
    host: str
    local: bool  # the host is this machine (loopback)

    def url(self, path: str) -> str:
        return f"{self.base}/{path.lstrip('/')}"


def is_loopback(host: str) -> bool:
    """Whether ``host`` is ``localhost`` or a literal loopback address (never resolved)."""
    name = host.lower().rstrip(".")
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def check_endpoint(url: str, *, what: str, allow_remote: bool, remote_https: bool) -> Endpoint:
    """Check ``url`` for ``what`` (a setting's name, for messages).

    A loopback URL is always allowed. Another host is allowed with ``allow_remote``, or, when
    ``remote_https`` is true, over ``https`` (a hosted OpenAI-compatible service).

    Raises:
        EndpointError: if the URL is malformed or not allowed.
    """
    raw = url.strip()
    try:
        parts = urlsplit(raw)
        host = parts.hostname or ""
        _ = parts.port  # raises ValueError for a bad port
    except ValueError:
        raise EndpointError(f"{what} is not a valid URL") from None
    if parts.scheme not in {"http", "https"} or not host:
        raise EndpointError(f"{what} must be an http:// or https:// URL with a host")
    if parts.username is not None or parts.password is not None:
        raise EndpointError(f"{what} must not contain a user name or password")
    if parts.query or parts.fragment:
        raise EndpointError(f"{what} must not contain a query or fragment")
    if not host.isascii():
        raise EndpointError(f"{what} must give the host in ASCII (punycode for other scripts)")
    # httpx parses the URL again when it connects: both parsers must agree on the host.
    try:
        connects_to = httpx.URL(raw).raw_host.decode("ascii")
    except (httpx.InvalidURL, ValueError):  # IDNA and decoding errors are ValueErrors
        raise EndpointError(f"{what} is not a valid URL") from None
    if connects_to.lower().strip("[]") != host.lower().strip("[]"):
        raise EndpointError(f"{what} is ambiguous: its host cannot be determined safely")
    local = is_loopback(host)
    if not local and not allow_remote:
        if not remote_https:
            raise EndpointError(
                f"{what} points at another machine ({host}); set PROHORI_LLM_ALLOW_REMOTE=true "
                "to send the redacted incident there"
            )
        if parts.scheme != "https":
            raise EndpointError(
                f"{what} sends to another machine ({host}) without encryption; use https, or "
                "set PROHORI_LLM_ALLOW_REMOTE=true to allow plain http"
            )
    return Endpoint(base=raw.rstrip("/"), host=host, local=local)


def make_client(endpoint: Endpoint, timeout: float) -> httpx.Client:
    """A client for ``endpoint``: TLS verified, no redirects, no proxy for loopback."""
    return httpx.Client(timeout=timeout, follow_redirects=False, trust_env=not endpoint.local)


def post_json(
    client: httpx.Client,
    url: str,
    body: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """POST ``body`` as JSON and return the JSON object answered with status 200.

    Raises:
        HTTPStatusError: for any other status (with the server's error text, shortened).
        httpx.HTTPError: for transport errors and timeouts.
        ValueError: if the answer is too large or not a JSON object.
    """
    with client.stream("POST", url, json=body, headers=headers) as response:
        data = _read(response)
        status = response.status_code
    if status != 200:
        raise HTTPStatusError(status, _error_text(data) or f"HTTP {status}")
    try:
        parsed = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("the answer is not JSON") from None
    if not isinstance(parsed, dict):
        raise ValueError(f"the answer is a JSON {type(parsed).__name__}, not an object")
    return parsed


def _read(response: httpx.Response) -> bytes:
    declared = response.headers.get("Content-Length", "").strip()
    if declared.isdigit() and int(declared) > MAX_RESPONSE:
        raise ValueError(f"the answer is larger than {MAX_RESPONSE:,} bytes")
    chunks: list[bytes] = []
    size = 0
    for chunk in response.iter_bytes():
        size += len(chunk)
        if size > MAX_RESPONSE:
            raise ValueError(f"the answer is larger than {MAX_RESPONSE:,} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _error_text(data: bytes) -> str:
    """The ``error`` text of an Ollama or OpenAI-style error body, else the start of the body."""
    text = data[:4096].decode("utf-8", errors="replace")
    try:
        parsed = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return text
    error = parsed.get("error") if isinstance(parsed, dict) else None
    if isinstance(error, dict):
        error = error.get("message")
    return error if isinstance(error, str) else text


def clean(text: str, key: str = "") -> str:
    """Shorten ``text`` for an error message, without the key or any bearer token."""
    if key:
        text = text.replace(key, "[key]")
    text = re.sub(r"(?i)bearer\s+\S+", "Bearer [key]", text)
    text = re.sub(r"key=[A-Za-z0-9_-]{8,}", "key=[key]", text)
    text = sanitize(" ".join(text.split()))
    return text if len(text) <= MAX_ERROR else text[: MAX_ERROR - 1] + "…"
