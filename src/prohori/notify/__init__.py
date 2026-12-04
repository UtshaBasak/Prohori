# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Incident notifications: a signed JSON webhook, Slack and email (see docs/NOTIFY.md).

Off unless a channel is configured. Notifications are redacted by default, filtered by severity,
sent once per incident and channel, rate-limited per hour and retried a bounded number of times.
"""

from prohori.notify.channels import (
    EmailChannel,
    NotifyConfigError,
    NotifyError,
    SlackChannel,
    WebhookChannel,
)
from prohori.notify.message import Message, MessageBuilder
from prohori.notify.notifier import Delivery, Notifier, NotifyStore, Status, make_notifier
from prohori.notify.settings import ENV_VARS, NotifySettings, Redaction

__all__ = [
    "ENV_VARS",
    "Delivery",
    "EmailChannel",
    "Message",
    "MessageBuilder",
    "Notifier",
    "NotifyConfigError",
    "NotifyError",
    "NotifySettings",
    "NotifyStore",
    "Redaction",
    "SlackChannel",
    "Status",
    "WebhookChannel",
    "make_notifier",
]
