# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori notify`` and the ``--notify`` option of ``triage`` and the pipeline."""

from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.report import _parse, _read, _select
from prohori.enrich.config import ConfigError
from prohori.notify import (
    Delivery,
    Notifier,
    NotifyConfigError,
    Status,
    make_notifier,
)
from prohori.parsers import sanitize
from prohori.reports import RedactionError
from prohori.schema import Incident, Severity


class ChannelName(StrEnum):
    WEBHOOK = "webhook"
    SLACK = "slack"
    EMAIL = "email"


NotifyFlag = Annotated[
    bool,
    typer.Option(
        "--notify",
        help="Send each incident to the configured channels (webhook, Slack, email); "
        "see docs/NOTIFY.md.",
    ),
]


def open_notifier(
    env_file: Path,
    *,
    channels: list[ChannelName] | None = None,
    min_severity: Severity | None = None,
    dry_run: bool = False,
    again: bool = False,
    state_path: Path | None = None,
) -> Notifier:
    """The notifier, or a usage error (exit 2) when the settings are missing or invalid."""
    try:
        return make_notifier(
            env_file,
            channels=[c.value for c in channels] if channels else None,
            min_severity=min_severity,
            dry_run=dry_run,
            again=again,
            state_path=state_path,
        )
    except (ConfigError, NotifyConfigError) as exc:
        raise typer.BadParameter(str(exc), param_hint="notification settings") from None


def report(deliveries: Iterable[Delivery]) -> int:
    """Print one line per delivery on stderr; return how many failed."""
    failed = 0
    for d in deliveries:
        if d.status is Status.PREVIEW:
            continue
        reason = f": {sanitize(d.reason)}" if d.reason else ""
        typer.echo(f"notify {d.incident} {d.channel}: {d.status.value}{reason}", err=True)
        failed += d.status is Status.FAILED
    return failed


def send(notifier: Notifier, incidents: Iterable[Incident]) -> tuple[int, int]:
    """Notify every incident; return (failed deliveries, incidents not sent for redaction)."""
    failed = unredacted = 0
    for incident in incidents:
        try:
            failed += report(notifier.notify(incident))
        except RedactionError as exc:
            unredacted += 1
            typer.echo(f"notify {incident.id}: {exc}; nothing was sent", err=True)
    return failed, unredacted


class PipelineNotify:
    """The incident stage's callback: notify, print the results, never raise."""

    def __init__(self, notifier: Notifier) -> None:
        self.notifier = notifier

    def __call__(self, incident: Incident) -> None:
        send(self.notifier, [incident])

    def close(self) -> None:
        self.notifier.close()


def notify_command(
    file: Annotated[
        str,
        typer.Argument(
            metavar="INCIDENT",
            help="Incident JSON, or JSON Lines from 'prohori incidents -f json'; '-' for stdin.",
        ),
    ],
    incident_id: Annotated[
        str | None,
        typer.Option("--incident", "-i", help="Send only this incident (default: every one)."),
    ] = None,
    channels: Annotated[
        list[ChannelName] | None,
        typer.Option(
            "--channel",
            "-c",
            help="Channel to use (repeatable; default: every configured one).",
            show_default=False,
        ),
    ] = None,
    min_severity: Annotated[
        Severity | None,
        typer.Option(
            help="Lowest severity sent (default: PROHORI_NOTIFY_MIN_SEVERITY, else high).",
            show_default=False,
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Print exactly what each channel would get; send nothing."),
    ] = False,
    again: Annotated[
        bool, typer.Option("--again", help="Send even if the incident was sent before.")
    ] = False,
    env_file: Annotated[
        Path, typer.Option(help="Settings file read under the environment variables.")
    ] = Path(".env"),
) -> None:
    """Send incidents to a signed webhook, Slack or email (redacted by default).

    Channels and secrets come only from the environment or .env (PROHORI_NOTIFY_*); see
    docs/NOTIFY.md. Each incident goes to each channel once (--again to resend), at most
    PROHORI_NOTIFY_MAX_PER_HOUR per channel per hour, if its severity is at least the minimum.
    Exit codes: 0 every delivery sent or skipped, 1 a delivery failed or redaction could not
    remove every personal value (nothing is sent for that incident), 2 invalid usage, input or
    settings.
    """
    notifier = open_notifier(
        env_file, channels=channels, min_severity=min_severity, dry_run=dry_run, again=again
    )
    try:
        data, _ = _read(file)
        incidents = _parse(data)
        if incident_id is not None:
            incidents = [_select(incidents, incident_id)]
        typer.echo(f"Notifying {notifier.describe()}.", err=True)
        failed = unredacted = 0
        for incident in incidents:
            try:
                deliveries = notifier.notify(incident)
            except RedactionError as exc:
                unredacted += 1
                typer.echo(f"notify {incident.id}: {exc}; nothing was sent", err=True)
                continue
            for d in deliveries:
                if d.status is Status.PREVIEW:
                    typer.echo(f"--- {d.channel}: {d.incident}")
                    typer.echo(d.preview)
            failed += report(deliveries)
    finally:
        notifier.close()
    if failed or unredacted:
        raise typer.Exit(ExitCode.NOTIFY_FAILED)
