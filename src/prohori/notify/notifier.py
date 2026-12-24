# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Send incidents to the configured channels, once each, within a rate limit.

:class:`Notifier` is independent of the command line, so ``triage``, the pipeline and later the
endpoint service share it. For each incident and channel the result is a :class:`Delivery`:
``sent``, ``skipped`` (below the minimum severity, already sent, or over the hourly limit),
``failed`` (the reason never holds a URL or secret) or ``preview`` (a dry run).

A small SQLite file (:class:`NotifyStore`) remembers which incident went to which channel and
when, so a rerun or a pipeline restart (which rebuilds the same incidents) does not notify
again, and the hourly limit holds across runs. An entry is written only after a successful send.
"""

import sqlite3
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import httpx

from prohori.notify.channels import (
    Channel,
    EmailChannel,
    NotifyConfigError,
    NotifyError,
    SlackChannel,
    Sleep,
    WebhookChannel,
    own_authority,
)
from prohori.notify.message import Message, MessageBuilder
from prohori.notify.settings import NotifySettings, SmtpTls
from prohori.schema import Incident, Severity

HOUR = 3600.0


class Status(StrEnum):
    SENT = "sent"
    SKIPPED = "skipped"
    FAILED = "failed"
    PREVIEW = "preview"


@dataclass(frozen=True)
class Delivery:
    channel: str
    incident: str
    status: Status
    reason: str = ""
    preview: str = ""


class NotifyStore:
    """Which incident went to which channel, and when (for the hourly limit)."""

    def __init__(self, path: Path | None) -> None:
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path) if path is not None else ":memory:")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sent (channel TEXT NOT NULL, incident TEXT NOT NULL, "
            "at REAL NOT NULL, PRIMARY KEY (channel, incident))"
        )
        self._db.execute("CREATE INDEX IF NOT EXISTS sent_at ON sent (channel, at)")
        self._db.commit()

    def was_sent(self, channel: str, incident: str) -> bool:
        row = self._db.execute(
            "SELECT 1 FROM sent WHERE channel = ? AND incident = ?", (channel, incident)
        ).fetchone()
        return row is not None

    def sent_since(self, channel: str, since: float) -> int:
        row = self._db.execute(
            "SELECT COUNT(*) FROM sent WHERE channel = ? AND at >= ?", (channel, since)
        ).fetchone()
        return int(row[0])

    def record(self, channel: str, incident: str, at: float) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO sent (channel, incident, at) VALUES (?, ?, ?)",
            (channel, incident, at),
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()


def _own_client(authority: str, timeout: float) -> httpx.Client:
    """A client that trusts the authority in this file besides the usual ones."""
    return httpx.Client(timeout=timeout, follow_redirects=False, verify=own_authority(authority))


def build_channels(
    settings: NotifySettings, names: Sequence[str] | None = None, *, sleep: Sleep = time.sleep
) -> list[Channel]:
    """The channels configured in ``settings`` (only ``names``, if given).

    Raises:
        NotifyConfigError: if a named channel is not configured, a setting is not allowed, or
            nothing is configured at all.
    """
    configured: dict[str, Callable[[], Channel]] = {}
    own = settings.ca_file
    if settings.webhook_url or settings.webhook_secret:
        configured["webhook"] = lambda: WebhookChannel(
            settings.webhook_url,
            settings.webhook_secret,
            timeout=settings.timeout,
            sleep=sleep,
            client=_own_client(own, settings.timeout) if own else None,
        )
    if settings.slack_url:
        configured["slack"] = lambda: SlackChannel(
            settings.slack_url, timeout=settings.timeout, sleep=sleep
        )
    if settings.smtp_host or settings.email_to:
        configured["email"] = lambda: EmailChannel(
            settings.smtp_host,
            sender=settings.email_from,
            recipients=settings.email_to,
            port=settings.smtp_port,
            starttls=settings.smtp_tls is SmtpTls.STARTTLS,
            user=settings.smtp_user,
            password=settings.smtp_password,
            timeout=settings.timeout,
            sleep=sleep,
            context=own_authority(own) if own else None,
        )
    wanted = list(names) if names else list(configured)
    if not wanted:
        raise NotifyConfigError(
            "no notification channel is configured; set PROHORI_NOTIFY_WEBHOOK_URL, "
            "PROHORI_NOTIFY_SLACK_URL or PROHORI_NOTIFY_SMTP_HOST (see docs/NOTIFY.md)"
        )
    missing = [n for n in wanted if n not in configured]
    if missing:
        raise NotifyConfigError(f"not configured: {', '.join(missing)} (see docs/NOTIFY.md)")
    return [configured[n]() for n in wanted]


class Notifier:
    def __init__(
        self,
        channels: Sequence[Channel],
        *,
        settings: NotifySettings,
        store: NotifyStore,
        min_severity: Severity | None = None,
        dry_run: bool = False,
        again: bool = False,
        clock: Callable[[], float] = time.time,
        builder: MessageBuilder | None = None,
    ) -> None:
        self.channels = list(channels)
        self.settings = settings
        self.store = store
        self.min_severity = min_severity or settings.min_severity
        self.dry_run = dry_run
        self.again = again
        self.clock = clock
        self.builder = builder or MessageBuilder(settings.redact)

    def describe(self) -> str:
        return ", ".join(c.describe() for c in self.channels)

    def notify(self, incident: Incident) -> list[Delivery]:
        """Deliver ``incident`` to every channel.

        Raises:
            prohori.reports.RedactionError: if redaction would leave a personal value; nothing
                is sent for this incident.
        """
        if incident.severity.rank < self.min_severity.rank:
            reason = f"below {self.min_severity.value}"
            return [Delivery(c.name, incident.id, Status.SKIPPED, reason) for c in self.channels]
        message = self.builder.build(incident)
        results = []
        for channel in self.channels:
            results.append(self._deliver(channel, incident.id, message))
        return results

    def _deliver(self, channel: Channel, incident_id: str, message: Message) -> Delivery:
        if self.dry_run:
            return Delivery(
                channel.name, incident_id, Status.PREVIEW, preview=channel.preview(message)
            )
        if not self.again and self.store.was_sent(channel.name, incident_id):
            return Delivery(channel.name, incident_id, Status.SKIPPED, "already sent")
        now = self.clock()
        if self.store.sent_since(channel.name, now - HOUR) >= self.settings.max_per_hour:
            limit = f"over {self.settings.max_per_hour} per hour"
            return Delivery(channel.name, incident_id, Status.SKIPPED, limit)
        try:
            channel.send(message)
        except NotifyError as exc:
            return Delivery(channel.name, incident_id, Status.FAILED, str(exc))
        self.store.record(channel.name, incident_id, now)
        return Delivery(channel.name, incident_id, Status.SENT)

    def close(self) -> None:
        self.store.close()


def make_notifier(
    env_file: Path | None,
    *,
    channels: Sequence[str] | None = None,
    min_severity: Severity | None = None,
    dry_run: bool = False,
    again: bool = False,
    state_path: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Notifier:
    """A notifier from the environment and ``env_file``.

    ``state_path`` overrides the store's default location (the pipeline keeps it in its state
    directory); ``PROHORI_NOTIFY_STATE`` overrides both.

    Raises:
        prohori.enrich.config.ConfigError: if a setting has an invalid value.
        NotifyConfigError: if no channel, or a named channel, is configured.
    """
    settings = NotifySettings.load(environ=environ, env_file=env_file)
    built = build_channels(settings, channels)
    path = settings.state_path or state_path or settings.store_path
    store = NotifyStore(None if dry_run else path)
    return Notifier(
        built,
        settings=settings,
        store=store,
        min_severity=min_severity,
        dry_run=dry_run,
        again=again,
    )
