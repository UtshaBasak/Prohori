# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The same messages as on the screen, sent to a webhook, Slack or by mail (step 80b, ADR-0155).

For whoever looks after somebody else's PC, or is away from their own. Off until an administrator
writes the channels into ``notify.env`` in the service's private folder: the addresses hold
passwords, so the policy file, which every user may read, is no place for them, and a program
of the user must not be able to turn the messages elsewhere.

Every channel has a queue, a limit and a retry of its own, on a thread of its own
(:class:`~prohori.endpoint.service.messages.Teller`), so that a mail server that does not answer
holds up neither the screen nor the webhook.

**What leaves the PC** is what the window says: the last part of a program's path, the rule's title,
its id and severity, and the time. No user name, no command line, no folder, no name of the PC;
``PROHORI_NOTIFY_LABEL`` is there to tell several PCs apart, in words the administrator chose.
"""

import ssl
from collections.abc import Callable, Container
from datetime import datetime
from pathlib import Path
from typing import Any

from prohori.endpoint.policy.model import MessageSettings
from prohori.endpoint.service.messages import (
    REMOTE_FOOTER,
    Note,
    Show,
    Shown,
    Teller,
    Telling,
)
from prohori.enrich.config import ConfigError
from prohori.notify.channels import Channel, NotifyConfigError, NotifyError
from prohori.notify.message import Message
from prohori.notify.notifier import build_channels
from prohori.notify.settings import NotifySettings, Redaction
from prohori.parsers import sanitize
from prohori.version import __version__

FORMAT = "prohori.message/1"
#: How long a channel that failed is left alone. What waits is kept for a day.
RETRY_SECONDS = 300.0
MAX_SUBJECT = 200


def message(telling: Telling, label: str) -> Message:
    """One message about everything in ``telling``."""
    first, more = telling.notes[0], len(telling.notes) - 1
    place = f" {label}:" if label else ""
    subject = f"[Prohori]{place} {first.what}" + (f" (and {more} more)" if more else "")
    return Message(
        incident_id=first.key,
        severity=first.severity,
        subject=sanitize(" ".join(subject.split()))[:MAX_SUBJECT],
        text=f"{label}\n\n{telling.text}" if label else telling.text,
        document={
            "format": FORMAT,
            "label": label,
            "messages": [_document(note) for note in telling.notes],
            "sent_by": f"prohori {__version__}",
        },
    )


def _document(note: Note) -> dict[str, Any]:
    return {
        "kind": note.kind.value,
        "what": note.what,
        "why": note.why,
        "rule": note.rule,
        "severity": note.severity,
        "time": note.when.isoformat().replace("+00:00", "Z"),
        "ids": list(note.ids),
        "lines": list(note.lines),
    }


def through(channel: Channel, label: str) -> Show:
    def show(telling: Telling) -> Shown:
        try:
            channel.send(message(telling, label))
        except NotifyError:  # its words name the host; the status says that it failed
            return Shown.FAILED
        return Shown.READ

    return show


class Remote:
    """The channels of ``notify.env``, each with its own queue."""

    def __init__(
        self,
        file: Path,
        policy: Callable[[], MessageSettings],
        clock: Callable[[], datetime],
        open_questions: Container[str],
    ) -> None:
        self.file = file
        self._policy = policy
        self._clock = clock
        self._open_questions = open_questions
        self.tellers: dict[str, Teller] = {}
        #: Why nothing is sent although the file is there.
        self.problem: str | None = None
        self.load()

    def load(self) -> None:
        """Read the file (at the start, and when the policy is loaded again)."""
        for teller in self.tellers.values():
            teller.stop()
        before, self.tellers, self.problem = self.tellers, {}, None
        if not self.file.is_file():
            return
        try:
            # Never the service's environment, and never a ``.env`` that lies about.
            settings = NotifySettings.load(environ={}, env_file=self.file)
            channels = build_channels(settings)
        except (ConfigError, NotifyConfigError, OSError, ssl.SSLError) as error:
            self.problem = str(error)[:200]
            return
        limits = MessageSettings(alerts=settings.min_severity, per_hour=settings.max_per_hour or 1)

        def current() -> MessageSettings:
            return MessageSettings(self._policy().send, limits.alerts, limits.per_hour)

        for channel in channels:
            self.tellers[channel.name] = Teller(
                through(channel, settings.label),
                current,
                self._clock,
                open_questions=self._open_questions,
                retry_seconds=RETRY_SECONDS,
                footer=REMOTE_FOOTER,
                hide_addresses=settings.redact is Redaction.ALL,
                name=channel.name,
            )
            if channel.name in before:
                self.tellers[channel.name].take_over(before[channel.name])

    def stop(self) -> None:
        for teller in self.tellers.values():
            teller.stop()

    def status(self) -> dict[str, Any]:
        channels = {name: teller.status() for name, teller in self.tellers.items()}
        return {"channels": channels, "problem": self.problem}


__all__ = ["FORMAT", "Remote", "message", "through"]
