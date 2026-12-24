# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Delivery channels: a signed JSON webhook, Slack incoming webhooks and SMTP email.

- **Webhook.** ``POST`` of the JSON document, serialised once. ``X-Prohori-Signature`` is
  ``t=<unix time>,v1=<hex HMAC-SHA256 of "<t>.<body>">`` with the configured secret, so the
  receiver can check both the body and its age; ``X-Prohori-Delivery`` is a random id that
  stays the same across retries, so a receiver can drop a duplicate. Unsigned delivery is not
  offered.
- **Slack.** Only ``https://hooks.slack.com/services/...``. The message is a ``plain_text``
  block (no formatting, links or mentions from the data); the fallback text escapes ``&``, ``<``
  and ``>`` (Slack's mention and link syntax), and link previews are turned off, so Slack never
  fetches an address an attacker put in a title.
- **Email.** Implicit TLS (port 465) or STARTTLS (587) with certificate checks; a server that
  does not offer STARTTLS is refused before any login. Plain text only.

HTTP channels accept https only, no user name or password in the URL, and no redirects. The URL
is a secret (it carries the Slack token or the receiver's key), so errors name only the host.
Each delivery is tried at most :data:`ATTEMPTS` times: again after a transport error, HTTP 429
or 5xx (waiting ``Retry-After``, capped), never after another status.
"""

import hashlib
import hmac
import secrets
import smtplib
import ssl
import time
from collections.abc import Callable
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import ClassVar, Protocol
from urllib.parse import urlsplit

import httpx

from prohori.notify.message import Message
from prohori.parsers import sanitize

#: Tries per delivery.
ATTEMPTS = 3
#: Waits between tries, in seconds (``Retry-After`` may ask for more, up to MAX_WAIT).
BACKOFF = (1.0, 3.0)
MAX_WAIT = 15.0
#: Longest Slack text object.
SLACK_TEXT_LIMIT = 3000
_MAX_ERROR = 200

Sleep = Callable[[float], None]


class NotifyError(RuntimeError):
    """A delivery failed; the message never contains a URL, a secret or a password."""


class NotifyConfigError(ValueError):
    """A channel's settings are missing or not allowed."""


class Channel(Protocol):
    name: ClassVar[str]

    def describe(self) -> str:
        """Where it delivers, without secrets (such as ``webhook (hooks.example.com)``)."""

    def send(self, message: Message) -> None:
        """Deliver ``message`` or raise :class:`NotifyError`."""

    def preview(self, message: Message) -> str:
        """Exactly what :meth:`send` would deliver, for a dry run."""


def check_https(url: str, what: str) -> str:
    """The host of an https URL without user name, password, query or fragment.

    Raises:
        NotifyConfigError: otherwise (the message names only the setting).
    """
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
        _ = parts.port
    except ValueError:
        raise NotifyConfigError(f"{what} is not a valid URL") from None
    if parts.scheme != "https" or not host:
        raise NotifyConfigError(f"{what} must be an https:// URL")
    if parts.username is not None or parts.password is not None:
        raise NotifyConfigError(f"{what} must not contain a user name or password")
    if parts.fragment or not host.isascii():
        raise NotifyConfigError(f"{what} is not allowed (fragment or non-ASCII host)")
    try:
        raw = httpx.URL(url.strip()).raw_host.decode("ascii")
    except (httpx.InvalidURL, ValueError):
        raise NotifyConfigError(f"{what} is not a valid URL") from None
    if raw.lower().strip("[]") != host.lower().strip("[]"):
        raise NotifyConfigError(f"{what} is ambiguous")
    return host


def own_authority(file: str) -> ssl.SSLContext | None:
    """The usual authorities and the one in the PEM ``file``; ``None`` without a file.

    Raises:
        NotifyConfigError: if the file cannot be read or holds no certificate.
    """
    if not file:
        return None
    context = ssl.create_default_context()
    try:
        context.load_verify_locations(cafile=file)
    except OSError:  # ssl.SSLError is one
        raise NotifyConfigError("PROHORI_NOTIFY_CA_FILE cannot be used") from None
    return context


def _short(text: str) -> str:
    text = sanitize(" ".join(text.split()))
    return text if len(text) <= _MAX_ERROR else text[: _MAX_ERROR - 1] + "…"


def _retry_after(response: httpx.Response) -> float | None:
    value = response.headers.get("Retry-After", "").strip()
    return min(float(value), MAX_WAIT) if value.isdigit() else None


def _new_client(timeout: float, context: ssl.SSLContext | None) -> httpx.Client:
    if context is None:  # the usual authorities
        return httpx.Client(timeout=timeout, follow_redirects=False)
    return httpx.Client(timeout=timeout, follow_redirects=False, verify=context)


class _HTTPChannel:
    label: ClassVar[str]

    def __init__(
        self,
        url: str,
        *,
        timeout: float,
        client: httpx.Client | None,
        sleep: Sleep,
        context: ssl.SSLContext | None = None,
    ) -> None:
        self._url = url.strip()
        self.host = check_https(self._url, self.setting)
        self._client = client or _new_client(timeout, context)
        self._sleep = sleep

    setting: ClassVar[str]

    def describe(self) -> str:
        return f"{self.label} ({self.host})"

    def _post(self, body: bytes, headers: Callable[[], dict[str, str]]) -> None:
        last = "no attempt"
        for attempt in range(ATTEMPTS):
            wait = BACKOFF[min(attempt, len(BACKOFF) - 1)]
            try:
                response = self._client.post(self._url, content=body, headers=headers())
            except httpx.TimeoutException:
                last = "no answer in time"
            except httpx.HTTPError as exc:
                last = f"connection failed ({type(exc).__name__})"
            else:
                status = response.status_code
                if 200 <= status < 300:
                    return
                if 300 <= status < 400:
                    raise NotifyError(f"{self.describe()}: redirect ({status}), not followed")
                if status != 429 and status < 500:
                    raise NotifyError(f"{self.describe()}: HTTP {status}")
                last = f"HTTP {status}"
                wait = _retry_after(response) or wait
            if attempt + 1 < ATTEMPTS:
                self._sleep(wait)
        raise NotifyError(f"{self.describe()}: {last} after {ATTEMPTS} attempts")


class WebhookChannel(_HTTPChannel):
    name: ClassVar[str] = "webhook"
    label: ClassVar[str] = "webhook"
    setting: ClassVar[str] = "PROHORI_NOTIFY_WEBHOOK_URL"
    MIN_SECRET: ClassVar[int] = 32

    def __init__(
        self,
        url: str,
        secret: str,
        *,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
        sleep: Sleep = time.sleep,
        clock: Callable[[], float] = time.time,
        context: ssl.SSLContext | None = None,
    ) -> None:
        if len(secret) < self.MIN_SECRET:
            raise NotifyConfigError(
                f"PROHORI_NOTIFY_WEBHOOK_SECRET must be at least {self.MIN_SECRET} characters; "
                "the webhook is always signed"
            )
        super().__init__(url, timeout=timeout, client=client, sleep=sleep, context=context)
        self._secret = secret.encode("utf-8")
        self._clock = clock

    def signature(self, timestamp: int, body: bytes) -> str:
        mac = hmac.new(self._secret, f"{timestamp}.".encode() + body, hashlib.sha256)
        return f"t={timestamp},v1={mac.hexdigest()}"

    def send(self, message: Message) -> None:
        body = message.body()
        delivery = secrets.token_hex(16)

        def headers() -> dict[str, str]:  # signed again per try, with a fresh time
            return {
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "prohori-notify",
                "X-Prohori-Delivery": delivery,
                "X-Prohori-Signature": self.signature(int(self._clock()), body),
            }

        self._post(body, headers)

    def preview(self, message: Message) -> str:
        return message.body().decode("utf-8")


def slack_escape(text: str) -> str:
    """Escape Slack's control characters so text cannot form a mention or a link."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackChannel(_HTTPChannel):
    name: ClassVar[str] = "slack"
    label: ClassVar[str] = "Slack"
    setting: ClassVar[str] = "PROHORI_NOTIFY_SLACK_URL"

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
        sleep: Sleep = time.sleep,
    ) -> None:
        super().__init__(url, timeout=timeout, client=client, sleep=sleep)
        if self.host != "hooks.slack.com" or not urlsplit(self._url).path.startswith("/services/"):
            raise NotifyConfigError(
                "PROHORI_NOTIFY_SLACK_URL must be a Slack incoming webhook "
                "(https://hooks.slack.com/services/...)"
            )

    def payload(self, message: Message) -> bytes:
        import json

        text = message.text
        if len(text) > SLACK_TEXT_LIMIT:
            text = text[: SLACK_TEXT_LIMIT - 1] + "…"
        document = {
            "text": slack_escape(message.subject),
            "blocks": [{"type": "section", "text": {"type": "plain_text", "text": text}}],
            "unfurl_links": False,
            "unfurl_media": False,
        }
        return json.dumps(document, ensure_ascii=False).encode("utf-8")

    def send(self, message: Message) -> None:
        body = self.payload(message)
        self._post(body, lambda: {"Content-Type": "application/json; charset=utf-8"})

    def preview(self, message: Message) -> str:
        return self.payload(message).decode("utf-8")


class EmailChannel:
    name: ClassVar[str] = "email"

    def __init__(
        self,
        host: str,
        *,
        sender: str,
        recipients: tuple[str, ...],
        port: int | None = None,
        starttls: bool = False,
        user: str = "",
        password: str = "",
        timeout: float = 10.0,
        sleep: Sleep = time.sleep,
        smtp: type[smtplib.SMTP] | None = None,
        smtp_ssl: type[smtplib.SMTP_SSL] | None = None,
        context: ssl.SSLContext | None = None,
    ) -> None:
        if not host:
            raise NotifyConfigError("PROHORI_NOTIFY_SMTP_HOST is not set")
        for address in (sender, *recipients):
            if "@" not in address or any(c in address for c in '\r\n,;<>"') or len(address) > 254:
                raise NotifyConfigError(
                    "PROHORI_NOTIFY_EMAIL_FROM and PROHORI_NOTIFY_EMAIL_TO must be plain addresses"
                )
        if not sender or not recipients:
            raise NotifyConfigError(
                "email needs PROHORI_NOTIFY_EMAIL_FROM and PROHORI_NOTIFY_EMAIL_TO"
            )
        self.host = host
        self.port = port or (587 if starttls else 465)
        self.starttls = starttls
        self.sender = sender
        self.recipients = recipients
        self._user = user
        self._password = password
        self._timeout = timeout
        self._sleep = sleep
        self._context = context
        self._smtp = smtp or smtplib.SMTP
        self._smtp_ssl = smtp_ssl or smtplib.SMTP_SSL

    def describe(self) -> str:
        return f"email ({self.host}:{self.port}, {len(self.recipients)} recipient(s))"

    def build(self, message: Message) -> EmailMessage:
        email = EmailMessage()
        # The subject comes from the incident title: clean() made it one line, and the address
        # settings were checked, so no header can be injected.
        email["Subject"] = message.subject
        email["From"] = self.sender
        email["To"] = ", ".join(self.recipients)
        email["Date"] = formatdate(usegmt=True)
        email["Message-ID"] = make_msgid(domain="prohori.invalid")
        email.set_content(message.text)
        return email

    def preview(self, message: Message) -> str:
        email = self.build(message)
        del email["Date"]
        del email["Message-ID"]
        return email.as_string()

    def _deliver(self, email: EmailMessage) -> None:
        context = self._context or ssl.create_default_context()
        if self.starttls:
            with self._smtp(self.host, self.port, timeout=self._timeout) as server:
                server.ehlo()
                if not server.has_extn("starttls"):
                    raise NotifyError(f"{self.describe()}: the server does not offer STARTTLS")
                server.starttls(context=context)
                server.ehlo()
                self._login_and_send(server, email)
        else:
            with self._smtp_ssl(
                self.host, self.port, timeout=self._timeout, context=context
            ) as server:
                self._login_and_send(server, email)

    def _login_and_send(self, server: smtplib.SMTP, email: EmailMessage) -> None:
        if self._user:
            server.login(self._user, self._password)
        server.send_message(email)

    def send(self, message: Message) -> None:
        email = self.build(message)
        last = "no attempt"
        for attempt in range(ATTEMPTS):
            try:
                self._deliver(email)
                return
            except smtplib.SMTPAuthenticationError:
                raise NotifyError(f"{self.describe()}: the login was refused") from None
            except smtplib.SMTPResponseException as exc:
                if not 400 <= exc.smtp_code < 500:  # 5xx: permanent
                    raise NotifyError(f"{self.describe()}: SMTP {exc.smtp_code}") from None
                last = f"SMTP {exc.smtp_code}"
            except NotifyError:
                raise
            except ssl.SSLError:
                raise NotifyError(f"{self.describe()}: TLS failed") from None
            except (smtplib.SMTPException, OSError) as exc:
                last = f"connection failed ({type(exc).__name__})"
            if attempt + 1 < ATTEMPTS:
                self._sleep(BACKOFF[min(attempt, len(BACKOFF) - 1)])
        raise NotifyError(f"{self.describe()}: {_short(last)} after {ATTEMPTS} attempts")
