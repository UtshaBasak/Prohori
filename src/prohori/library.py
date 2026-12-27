# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Prohori as a Python library: a handful of functions that stay the same within a major version.

Import them from ``prohori`` itself. Everything else in the package is internal and may change.
Nothing here uses the network unless a call says ``online=True``.
"""

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

import typer

from prohori.cli.incidents import ParseOptions, run_incidents
from prohori.cli.parse import parsed_events
from prohori.enrich import ConfigError, Enricher, EnrichmentReport, EnrichSettings, build_enricher
from prohori.incidents import IncidentSettings
from prohori.reports import RedactionError, ReportFormat, make_report_bytes
from prohori.rules import CompiledRule, RuleEngine, builtin_rules_dir
from prohori.rules import load_rules as _load_rules
from prohori.schema import Alert, Event, Incident

#: How far out of order the entries of a log may be.
LATENESS = timedelta(minutes=5)


class ProhoriError(ValueError):
    """Something cannot be done as asked: a file, a format, a rule or a setting. The message says
    which and why."""


@dataclass(frozen=True)
class LogCheck:
    """What was found in a log."""

    #: The incidents, the most serious first.
    incidents: tuple[Incident, ...]
    #: How many entries were read.
    events: int
    #: How many lines could not be read.
    unread: int
    #: How many alerts the incidents were made from.
    alerts: int


def read_log(
    path: str | Path, *, parser: str = "auto", timezone: str = "UTC", year: int | None = None
) -> Iterator[Event]:
    """The entries of a log file, one after another, in one common form.

    Lines that cannot be read are left out; ``check_log`` counts them.

    Args:
        path: The log file. It may be compressed.
        parser: The kind of log, such as ``auth_log``; ``auto`` finds out.
        timezone: For logs whose times name no zone.
        year: For logs whose times name no year. Without it, the date of the file helps.

    Raises:
        ProhoriError: if there is no such file, or it is no log Prohori knows.
    """
    try:
        with parsed_events(
            _file(path),
            parser,
            year=year,
            timezone=timezone,
            mapping=None,
            pattern=None,
            keep_query=False,
        ) as parsed:
            yield from parsed.events
    except typer.BadParameter as error:
        raise _said(error) from None
    except OSError as error:
        raise ProhoriError(f"cannot read {path}: {error.strerror or error}") from None


def load_rules(*paths: str | Path, builtin: bool = True) -> list[CompiledRule]:
    """The rules to look for attacks with: the built-in ones, and yours from files or folders.

    Raises:
        ProhoriError: if a rule is wrong. A part of the rules would miss attacks in silence.
    """
    places = [Path(p) for p in paths]
    missing = [str(p) for p in places if not p.exists()]
    if missing:
        raise ProhoriError(f"not found: {', '.join(missing)}")
    reports = _load_rules([*([builtin_rules_dir()] if builtin else []), *places])
    wrong = [f"{r.file}: {r.errors[0].message}" for r in reports if not r.ok]
    if wrong:
        raise ProhoriError("; ".join(wrong))
    rules = [r.rule for r in reports if r.rule is not None]
    if not rules:
        raise ProhoriError("there are no rules in what was named")
    return rules


def find_alerts(
    events: Iterable[Event], rules: Iterable[CompiledRule] | None = None
) -> Iterator[Alert]:
    """Look for attacks in entries from anywhere; without ``rules``, with the built-in ones."""
    chosen = list(rules) if rules is not None else load_rules()
    return RuleEngine(chosen, lateness=LATENESS, reference_time=datetime.now(UTC)).run(events)


def check_log(
    path: str | Path,
    *,
    rules: Iterable[CompiledRule] | None = None,
    parser: str = "auto",
    timezone: str = "UTC",
    year: int | None = None,
    online: bool = False,
) -> LogCheck:
    """Read a log, look for attacks, and put what belongs together into incidents.

    Args:
        path: The log file.
        rules: From ``load_rules``; without them, the built-in ones.
        parser: As for ``read_log``.
        timezone: As for ``read_log``.
        year: As for ``read_log``.
        online: Ask the services named in your environment about public addresses.

    Raises:
        ProhoriError: as for ``read_log``, or if a setting in the environment is wrong.
    """
    chosen = list(rules) if rules is not None else load_rules()
    try:
        run = run_incidents(
            _file(path),
            rules=chosen,
            enricher=_enricher(online),
            enrichment="online" if online else "offline",
            settings=IncidentSettings(),
            lateness=LATENESS,
            parse=ParseOptions(parser, year, timezone),
        )
    except typer.BadParameter as error:
        raise _said(error) from None
    except OSError as error:
        raise ProhoriError(f"cannot read {path}: {error.strerror or error}") from None
    order = sorted(run.incidents, key=lambda i: (-i.score, i.first_seen, i.id))
    return LogCheck(tuple(order), run.events, run.parse_errors, run.alerts)


def look_up(address: str, *, online: bool = False) -> EnrichmentReport:
    """What is known about an IP address. Private addresses are never sent anywhere.

    Raises:
        ProhoriError: if it is no IP address, or a setting in the environment is wrong.
    """
    with _enricher(online) as enricher:
        try:
            return enricher.enrich_ip(address)
        except ValueError:
            raise ProhoriError(f"{address!r} is not an IP address") from None


def make_report(
    incident: Incident,
    format: Literal["md", "html", "json", "csv", "pdf"] = "html",
    *,
    redact: bool = False,
    redact_ips: bool = False,
) -> bytes:
    """An incident as a report, ready to be written to a file.

    Args:
        incident: From ``check_log``.
        format: ``pdf`` needs ``prohori[pdf]``.
        redact: Replace account names, ids and mail addresses.
        redact_ips: Replace IP addresses as well.

    Raises:
        ProhoriError: if there is no such format, its extra is missing, or something personal would
            be left in a redacted report.
    """
    try:
        return make_report_bytes(
            incident, ReportFormat(format), redact=redact or redact_ips, redact_ips=redact_ips
        )
    except (ValueError, RedactionError, ImportError) as error:
        raise ProhoriError(str(error)) from None


def _said(error: typer.BadParameter) -> ProhoriError:
    """The message of the command line, with ``--parser`` as the argument it is here."""
    if "--mapping" in error.message:
        return ProhoriError(
            "Prohori does not know this layout. The command line reads it with a mapping of your "
            "fields: prohori triage LOG --mapping FILE"
        )
    return ProhoriError(re.sub(r"--([a-z]+)", r"\1=", error.message))


def _file(path: str | Path) -> str:
    """``-`` means the standard input on the command line; here it is a file's name."""
    if not Path(path).is_file():
        raise ProhoriError(f"file not found: {path}")
    return str(Path(path).absolute())


def _enricher(online: bool) -> Enricher:
    try:  # the environment only: the .env of a folder is for the command line
        return build_enricher(EnrichSettings.load(env_file=None), offline=not online)
    except ConfigError as error:
        raise ProhoriError(str(error)) from None
