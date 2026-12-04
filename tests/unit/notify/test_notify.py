# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notifications: content and redaction, the three channels, retries, dedupe and rate limits."""

import hashlib
import hmac
import json
import smtplib
from email import message_from_string
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest

from prohori.enrich.config import ConfigError
from prohori.notify import (
    EmailChannel,
    MessageBuilder,
    Notifier,
    NotifyConfigError,
    NotifyError,
    NotifySettings,
    NotifyStore,
    Redaction,
    SlackChannel,
    Status,
    WebhookChannel,
)
from prohori.notify import message as message_module
from prohori.notify.channels import ATTEMPTS, MAX_WAIT, check_https, slack_escape
from prohori.notify.message import FORMAT
from prohori.notify.notifier import build_channels
from prohori.reports import RedactionError
from tests.unit.notify.conftest import (
    ACCOUNT,
    ADDRESS,
    ROOT,
    SECRET,
    SLACK,
    WEBHOOK,
    FakeServer,
    sample,
)

KEY = b"k" * 32
INJECTION = (
    "Title <!channel> <@U123|boss> <https://evil.example|click> & more\r\nBcc: x@evil.example"
)


def _message(redaction: Redaction = Redaction.ACCOUNTS, **changes: Any) -> Any:
    return MessageBuilder(redaction, KEY).build(sample(**changes))


class Sleeps(list[float]):
    def __call__(self, seconds: float) -> None:
        self.append(seconds)


# ------------------------------------------------------------------------ settings


def test_settings_from_env_and_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text(
        f"PROHORI_NOTIFY_WEBHOOK_URL={WEBHOOK}\nPROHORI_NOTIFY_WEBHOOK_SECRET={SECRET}\n"
        "PROHORI_NOTIFY_EMAIL_TO=a@example.com, b@example.com\nPROHORI_NOTIFY_SMTP_TLS=STARTTLS\n"
        "PROHORI_NOTIFY_SMTP_PASSWORD=hunter2-password\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PROHORI_NOTIFY_MIN_SEVERITY", "medium")
    settings = NotifySettings.load(env_file=env)
    assert settings.webhook_url == WEBHOOK
    assert settings.email_to == ("a@example.com", "b@example.com")
    assert settings.smtp_tls.value == "starttls"
    assert settings.min_severity.value == "medium"
    for secret in (WEBHOOK, SECRET, "hunter2-password"):
        assert secret not in repr(settings)
    defaults = NotifySettings.load(environ={}, env_file=None)
    assert (defaults.min_severity.value, defaults.redact, defaults.max_per_hour) == (
        "high",
        Redaction.ACCOUNTS,
        20,
    )
    for key, value in [
        ("PROHORI_NOTIFY_REDACT", "some"),
        ("PROHORI_NOTIFY_SMTP_TLS", "plain"),
        ("PROHORI_NOTIFY_MAX_PER_HOUR", "many"),
        ("PROHORI_NOTIFY_TIMEOUT", "0"),
    ]:
        with pytest.raises(ConfigError):
            NotifySettings.load(environ={key: value}, env_file=None)


def test_every_variable_is_documented() -> None:
    from prohori.notify.settings import ENV_VARS

    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    guide = (ROOT / "docs" / "NOTIFY.md").read_text(encoding="utf-8")
    for name in ENV_VARS:
        assert f"{name}=" in example, name
        assert name in guide, name


# ------------------------------------------------------------------------ content


def test_messages_are_redacted_and_allow_listed() -> None:
    message = _message()
    text = message.text + message.body().decode("utf-8") + message.subject
    assert ACCOUNT not in text
    assert "[user:" in text
    assert ADDRESS in text  # addresses are evidence; kept unless redaction is "all"
    assert "auth.signin.failure" not in text  # timeline descriptions are never sent
    assert message.document["format"] == FORMAT
    assert message.document["incident"]["rules"]
    assert message.document["redaction"] == "accounts"
    everything = _message(Redaction.ALL)
    assert ADDRESS not in everything.text + everything.body().decode("utf-8")
    raw = _message(Redaction.NONE)
    assert ACCOUNT in raw.text


def test_same_key_same_pseudonyms() -> None:
    builder = MessageBuilder(Redaction.ACCOUNTS, KEY)
    first, second = builder.build(sample()), builder.build(sample())
    assert first.text == second.text


def test_a_leaking_redaction_sends_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(message_module, "find_leaks", lambda text, values: ["x"])
    with pytest.raises(RedactionError):
        _message()


def test_the_subject_is_one_line() -> None:
    message = _message(title=INJECTION)
    assert "\r" not in message.subject
    assert "\n" not in message.subject


# ------------------------------------------------------------------------ webhook


def test_webhook_signs_the_exact_bytes_sent() -> None:
    server = FakeServer()
    channel = WebhookChannel(WEBHOOK, SECRET, client=server.client(), clock=lambda: 1_700_000_000)
    message = _message()
    channel.send(message)
    (request,) = server.requests
    body = request.content
    assert json.loads(body)["format"] == FORMAT
    signature = request.headers["X-Prohori-Signature"]
    assert signature.startswith("t=1700000000,v1=")
    expected = hmac.new(SECRET.encode(), b"1700000000." + body, hashlib.sha256).hexdigest()
    assert signature.endswith(expected)
    assert len(request.headers["X-Prohori-Delivery"]) == 32
    assert str(request.url) == WEBHOOK


def test_webhook_retries_with_the_same_delivery_id() -> None:
    sleeps = Sleeps()
    server = FakeServer(
        lambda r: httpx.Response(503),
        lambda r: httpx.Response(429, headers={"Retry-After": "999"}),
        lambda r: httpx.Response(204),
    )
    channel = WebhookChannel(WEBHOOK, SECRET, client=server.client(), sleep=sleeps)
    channel.send(_message())
    assert len(server.requests) == 3
    assert len({r.headers["X-Prohori-Delivery"] for r in server.requests}) == 1
    assert sleeps == [1.0, MAX_WAIT]


@pytest.mark.parametrize(
    ("handler", "tries", "reason"),
    [
        (lambda r: httpx.Response(404, text=WEBHOOK), 1, "HTTP 404"),
        (
            lambda r: httpx.Response(302, headers={"Location": "https://evil.example"}),
            1,
            "redirect",
        ),
        (lambda r: httpx.Response(500), ATTEMPTS, "HTTP 500 after 3 attempts"),
    ],
)
def test_webhook_failures_name_only_the_host(handler: Any, tries: int, reason: str) -> None:
    server = FakeServer(handler)
    channel = WebhookChannel(WEBHOOK, SECRET, client=server.client(), sleep=Sleeps())
    with pytest.raises(NotifyError, match=reason) as caught:
        channel.send(_message())
    assert len(server.requests) == tries
    assert str(caught.value).startswith("webhook (hooks.example.com): ")
    assert "receiver-token" not in str(caught.value)


def test_webhook_transport_errors_are_retried_then_reported() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot reach {WEBHOOK}", request=request)

    server = FakeServer(refuse)
    channel = WebhookChannel(WEBHOOK, SECRET, client=server.client(), sleep=Sleeps())
    with pytest.raises(NotifyError, match="connection failed") as caught:
        channel.send(_message())
    assert len(server.requests) == ATTEMPTS
    assert "receiver-token" not in str(caught.value)


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://hooks.example.com/x", "https"),
        ("https://user:pw@hooks.example.com/x", "user name or password"),
        ("https://hooks.example.com/x#frag", "not allowed"),
        ("https://exa mple.com/x", "ambiguous|not a valid"),
        ("ftp://hooks.example.com/x", "https"),
    ],
)
def test_only_plain_https_urls(url: str, message: str) -> None:
    with pytest.raises(NotifyConfigError, match=message) as caught:
        check_https(url, "PROHORI_NOTIFY_WEBHOOK_URL")
    assert "pw" not in str(caught.value)


def test_the_webhook_is_always_signed() -> None:
    with pytest.raises(NotifyConfigError, match="at least 32"):
        WebhookChannel(WEBHOOK, "short")


# ------------------------------------------------------------------------ Slack


def test_slack_payload_is_plain_text_without_mentions_or_previews() -> None:
    server = FakeServer()
    channel = SlackChannel(SLACK, client=server.client())
    channel.send(_message(title=INJECTION))
    payload = json.loads(server.requests[0].content)
    assert payload["unfurl_links"] is False
    assert payload["unfurl_media"] is False
    assert "<!channel>" not in payload["text"]
    assert "&lt;!channel&gt;" in payload["text"]
    block = payload["blocks"][0]["text"]
    assert block["type"] == "plain_text"
    assert len(block["text"]) <= 3000
    assert slack_escape("<@U1> & <x|y>") == "&lt;@U1&gt; &amp; &lt;x|y&gt;"


@pytest.mark.parametrize(
    "url",
    [
        "https://hooks.slack.com.evil.example/services/x",
        "https://evil.example/services/x",
        "https://hooks.slack.com/other/x",
    ],
)
def test_slack_needs_an_incoming_webhook_url(url: str) -> None:
    with pytest.raises(NotifyConfigError, match="Slack incoming webhook"):
        SlackChannel(url)


def test_slack_errors_hide_the_token() -> None:
    server = FakeServer(lambda r: httpx.Response(403, text="invalid_token"))
    with pytest.raises(NotifyError) as caught:
        SlackChannel(SLACK, client=server.client()).send(_message())
    assert "slack-token" not in str(caught.value)
    assert str(caught.value) == "Slack (hooks.slack.com): HTTP 403"


# ------------------------------------------------------------------------ email


class FakeSMTP:
    """Stands in for smtplib.SMTP and SMTP_SSL; records the calls in order."""

    calls: list[str]
    sent: list[str]
    starttls_offered = True
    fail: ClassVar[list[Exception]] = []

    def __init__(self, host: str, port: int, **kwargs: Any) -> None:
        type(self).calls.append(f"connect {host}:{port} {sorted(kwargs)}")

    def __enter__(self) -> "FakeSMTP":
        return self

    def __exit__(self, *args: object) -> None:
        type(self).calls.append("quit")

    def ehlo(self) -> None:
        type(self).calls.append("ehlo")

    def has_extn(self, name: str) -> bool:
        return type(self).starttls_offered

    def starttls(self, context: object) -> None:
        type(self).calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        type(self).calls.append(f"login {user}")

    def send_message(self, message: Any) -> None:
        if type(self).fail:
            raise type(self).fail.pop(0)
        type(self).calls.append("send")
        type(self).sent.append(message.as_string())


@pytest.fixture
def smtp() -> type[FakeSMTP]:
    FakeSMTP.calls, FakeSMTP.sent, FakeSMTP.fail = [], [], []
    FakeSMTP.starttls_offered = True
    return FakeSMTP


def _email(smtp: type[FakeSMTP], **kwargs: Any) -> EmailChannel:
    return EmailChannel(
        "smtp.example.com",
        sender="prohori@example.com",
        recipients=("soc@example.com",),
        user="prohori",
        password="hunter2-password",  # noqa: S106 - a fake, for leak tests
        sleep=Sleeps(),
        smtp=smtp,  # type: ignore[arg-type]
        smtp_ssl=smtp,  # type: ignore[arg-type]
        **kwargs,
    )


def test_email_over_implicit_tls(smtp: type[FakeSMTP]) -> None:
    _email(smtp).send(_message(title=INJECTION))
    assert smtp.calls[0].startswith("connect smtp.example.com:465")
    assert "context" in smtp.calls[0]
    assert smtp.calls[1:] == ["login prohori", "send", "quit"]
    parsed = message_from_string(smtp.sent[0])
    assert parsed["Bcc"] is None  # the title could not add a header
    assert parsed["To"] == "soc@example.com"
    assert "Bcc:" in parsed["Subject"]  # still there, as text (and the address redacted)


def test_email_starttls_comes_before_login(smtp: type[FakeSMTP]) -> None:
    _email(smtp, starttls=True).send(_message())
    assert smtp.calls[0].startswith("connect smtp.example.com:587")
    assert smtp.calls[1:] == ["ehlo", "starttls", "ehlo", "login prohori", "send", "quit"]


def test_email_without_starttls_is_refused_before_login(smtp: type[FakeSMTP]) -> None:
    smtp.starttls_offered = False
    with pytest.raises(NotifyError, match="does not offer STARTTLS"):
        _email(smtp, starttls=True).send(_message())
    assert not any(c.startswith("login") for c in smtp.calls)


def test_email_retries_temporary_failures_only(smtp: type[FakeSMTP]) -> None:
    smtp.fail = [smtplib.SMTPResponseException(451, b"try later")]
    _email(smtp).send(_message())
    assert smtp.calls.count("send") == 1
    smtp.fail = [smtplib.SMTPResponseException(550, b"no such user")]
    with pytest.raises(NotifyError, match="SMTP 550"):
        _email(smtp).send(_message())
    smtp.fail = [smtplib.SMTPAuthenticationError(535, b"bad")]
    with pytest.raises(NotifyError, match="login was refused") as caught:
        _email(smtp).send(_message())
    assert "hunter2" not in str(caught.value)


@pytest.mark.parametrize(
    ("sender", "recipients"),
    [
        ("no-at-sign", ("soc@example.com",)),
        ("a@example.com\r\nBcc: x@evil.example", ("soc@example.com",)),
        ("a@example.com", ()),
        ("a@example.com", ("b@example.com, c@example.com",)),
    ],
)
def test_email_addresses_must_be_plain(sender: str, recipients: tuple[str, ...]) -> None:
    with pytest.raises(NotifyConfigError):
        EmailChannel("smtp.example.com", sender=sender, recipients=recipients)


# ------------------------------------------------------------------------ the notifier


_OPEN: list[NotifyStore] = []


@pytest.fixture(autouse=True)
def close_stores() -> Any:
    yield
    while _OPEN:
        _OPEN.pop().close()


def _store(path: Path | None) -> NotifyStore:
    store = NotifyStore(path)
    _OPEN.append(store)
    return store


def _notifier(server: FakeServer, store: NotifyStore, **kwargs: Any) -> Notifier:
    settings = NotifySettings(max_per_hour=kwargs.pop("max_per_hour", 20))
    channel = WebhookChannel(WEBHOOK, SECRET, client=server.client(), sleep=Sleeps())
    return Notifier([channel], settings=settings, store=store, **kwargs)


def test_each_incident_is_sent_once_across_runs(tmp_path: Path) -> None:
    server = FakeServer()
    path = tmp_path / "state" / "notify.sqlite3"
    first = _notifier(server, _store(path))
    assert [d.status for d in first.notify(sample())] == [Status.SENT]
    second = _notifier(server, _store(path))
    (again,) = second.notify(sample())
    assert (again.status, again.reason) == (Status.SKIPPED, "already sent")
    forced = _notifier(server, _store(path), again=True)
    assert forced.notify(sample())[0].status is Status.SENT
    assert len(server.requests) == 2


def test_severity_filter_and_rate_limit() -> None:
    server = FakeServer()
    notifier = _notifier(server, _store(None), max_per_hour=2)
    low = notifier.notify(sample(severity="medium"))[0]
    assert (low.status, low.reason) == (Status.SKIPPED, "below high")
    results = [notifier.notify(sample(id=f"INC-{n:016x}"))[0] for n in range(3)]
    assert [r.status for r in results] == [Status.SENT, Status.SENT, Status.SKIPPED]
    assert results[2].reason == "over 2 per hour"
    assert len(server.requests) == 2


def test_failures_are_not_remembered() -> None:
    server = FakeServer(lambda r: httpx.Response(400), lambda r: httpx.Response(200))
    notifier = _notifier(server, _store(None))
    assert notifier.notify(sample())[0].status is Status.FAILED
    assert notifier.notify(sample())[0].status is Status.SENT


def test_dry_run_sends_and_stores_nothing() -> None:
    server = FakeServer()
    store = _store(None)
    notifier = _notifier(server, store, dry_run=True)
    (preview,) = notifier.notify(sample())
    assert preview.status is Status.PREVIEW
    assert json.loads(preview.preview)["format"] == FORMAT
    assert not server.requests
    assert not store.was_sent("webhook", sample().id)


def test_build_channels() -> None:
    with pytest.raises(NotifyConfigError, match="no notification channel"):
        build_channels(NotifySettings())
    settings = NotifySettings(slack_url=SLACK)
    assert [c.name for c in build_channels(settings)] == ["slack"]
    with pytest.raises(NotifyConfigError, match="not configured: email"):
        build_channels(settings, ["email"])
    with pytest.raises(NotifyConfigError, match="at least 32"):
        build_channels(NotifySettings(webhook_url=WEBHOOK))
