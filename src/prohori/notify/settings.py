# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Notification settings from environment variables and an optional ``.env`` file.

Webhook URLs, the signing secret and the SMTP password are secrets: they are read only from the
environment or ``.env`` (never from command-line flags, which other users can see in the process
list), kept out of ``repr`` and never printed. Environment variables win over ``.env``.
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import TypeVar

from prohori.enrich.cache import default_cache_path
from prohori.enrich.config import ConfigError, read_env_file
from prohori.parsers import sanitize
from prohori.schema import Severity

E = TypeVar("E", bound=StrEnum)

#: Every variable the notifiers read, with its meaning.
ENV_VARS: dict[str, str] = {
    "PROHORI_NOTIFY_WEBHOOK_URL": "https URL that receives a signed JSON document per incident",
    "PROHORI_NOTIFY_WEBHOOK_SECRET": "HMAC-SHA256 key for the webhook signature (32+ characters)",
    "PROHORI_NOTIFY_SLACK_URL": "Slack incoming-webhook URL (https://hooks.slack.com/services/...)",
    "PROHORI_NOTIFY_SMTP_HOST": "SMTP server for email",
    "PROHORI_NOTIFY_SMTP_PORT": "SMTP port (default 465 with ssl, 587 with starttls)",
    "PROHORI_NOTIFY_SMTP_TLS": "ssl (implicit TLS, default) or starttls; plain SMTP is refused",
    "PROHORI_NOTIFY_SMTP_USER": "SMTP user name (optional)",
    "PROHORI_NOTIFY_SMTP_PASSWORD": "SMTP password (optional)",
    "PROHORI_NOTIFY_EMAIL_FROM": "Sender address",
    "PROHORI_NOTIFY_EMAIL_TO": "Recipient addresses, separated by commas",
    "PROHORI_NOTIFY_MIN_SEVERITY": "Lowest severity sent: low, medium, high (default), critical",
    "PROHORI_NOTIFY_REDACT": "accounts (default), all (accounts and IP addresses) or none",
    "PROHORI_NOTIFY_MAX_PER_HOUR": "Notifications per channel per hour (default 20)",
    "PROHORI_NOTIFY_TIMEOUT": "Seconds to wait for one delivery attempt (default 10)",
    "PROHORI_NOTIFY_CA_FILE": "PEM file of an authority of your own, for the webhook and SMTP",
    "PROHORI_NOTIFY_LABEL": "A name for this PC in the service's messages (default: none)",
    "PROHORI_NOTIFY_STATE": "SQLite file of sent notifications (default: the cache folder)",
}


class Redaction(StrEnum):
    ACCOUNTS = "accounts"
    ALL = "all"
    NONE = "none"


class SmtpTls(StrEnum):
    SSL = "ssl"
    STARTTLS = "starttls"


def default_state_path() -> Path:
    return default_cache_path().parent / "notify.sqlite3"


@dataclass(frozen=True)
class NotifySettings:
    webhook_url: str = field(default="", repr=False)
    webhook_secret: str = field(default="", repr=False)
    slack_url: str = field(default="", repr=False)
    smtp_host: str = ""
    smtp_port: int | None = None
    smtp_tls: SmtpTls = SmtpTls.SSL
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    email_from: str = ""
    email_to: tuple[str, ...] = ()
    min_severity: Severity = Severity.HIGH
    redact: Redaction = Redaction.ACCOUNTS
    max_per_hour: int = 20
    timeout: float = 10.0
    ca_file: str = ""
    label: str = ""
    state_path: Path | None = None  # None: default_state_path()

    @classmethod
    def load(
        cls, environ: Mapping[str, str] | None = None, env_file: Path | None = Path(".env")
    ) -> "NotifySettings":
        """Build settings from ``environ`` (default ``os.environ``) over ``env_file``.

        Raises:
            ConfigError: if a setting has an invalid value.
        """
        values = read_env_file(env_file, ENV_VARS) if env_file is not None else {}
        source = os.environ if environ is None else environ
        values.update({k: v for k, v in source.items() if k in ENV_VARS})

        def get(key: str) -> str:
            return values.get(key, "").strip()

        tls = _choice(get("PROHORI_NOTIFY_SMTP_TLS"), "PROHORI_NOTIFY_SMTP_TLS", SmtpTls)
        state = get("PROHORI_NOTIFY_STATE")
        return cls(
            webhook_url=get("PROHORI_NOTIFY_WEBHOOK_URL"),
            webhook_secret=get("PROHORI_NOTIFY_WEBHOOK_SECRET"),
            slack_url=get("PROHORI_NOTIFY_SLACK_URL"),
            smtp_host=get("PROHORI_NOTIFY_SMTP_HOST"),
            smtp_port=_number(get("PROHORI_NOTIFY_SMTP_PORT"), "PROHORI_NOTIFY_SMTP_PORT", 1)
            or None,
            smtp_tls=tls or SmtpTls.SSL,
            smtp_user=get("PROHORI_NOTIFY_SMTP_USER"),
            smtp_password=get("PROHORI_NOTIFY_SMTP_PASSWORD"),
            email_from=get("PROHORI_NOTIFY_EMAIL_FROM"),
            email_to=tuple(
                a.strip() for a in get("PROHORI_NOTIFY_EMAIL_TO").split(",") if a.strip()
            ),
            min_severity=_choice(
                get("PROHORI_NOTIFY_MIN_SEVERITY"), "PROHORI_NOTIFY_MIN_SEVERITY", Severity
            )
            or Severity.HIGH,
            redact=_choice(get("PROHORI_NOTIFY_REDACT"), "PROHORI_NOTIFY_REDACT", Redaction)
            or Redaction.ACCOUNTS,
            max_per_hour=_number(
                get("PROHORI_NOTIFY_MAX_PER_HOUR"), "PROHORI_NOTIFY_MAX_PER_HOUR", 0
            )
            if get("PROHORI_NOTIFY_MAX_PER_HOUR")
            else 20,
            timeout=float(
                _number(get("PROHORI_NOTIFY_TIMEOUT"), "PROHORI_NOTIFY_TIMEOUT", 1) or 10
            ),
            ca_file=get("PROHORI_NOTIFY_CA_FILE"),
            label=sanitize(get("PROHORI_NOTIFY_LABEL"))[:60],
            state_path=Path(state) if state else None,
        )

    @property
    def store_path(self) -> Path:
        return self.state_path or default_state_path()


def _choice(raw: str, key: str, kind: type[E]) -> E | None:
    if not raw:
        return None
    try:
        return kind(raw.lower())
    except ValueError:
        allowed = ", ".join(m.value for m in kind)
        raise ConfigError(f"{key} must be one of {allowed}, not {raw[:40]!r}") from None


def _number(raw: str, key: str, minimum: int) -> int:
    if not raw:
        return 0
    try:
        number = int(raw)
    except ValueError:
        raise ConfigError(f"{key} must be a whole number, not {raw[:40]!r}") from None
    if number < minimum:
        raise ConfigError(f"{key} must be at least {minimum}")
    return number
