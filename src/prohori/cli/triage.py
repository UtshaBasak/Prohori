# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori triage``: from a log file to incidents and reports in one command."""

import hashlib
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.detect import load_detection_rules, parse_lateness
from prohori.cli.exit_codes import ExitCode
from prohori.cli.incidents import IncidentRun, ParseOptions, make_enricher, run_incidents
from prohori.cli.models import ModelsOption
from prohori.cli.notify import NotifyFlag, open_notifier, send
from prohori.cli.parse import (
    KeepQueryOption,
    MappingOption,
    ParserOption,
    PatternOption,
    TimezoneOption,
    YearOption,
)
from prohori.cli.report import check_format
from prohori.cli.suppressions import SuppressionsOption, load_option
from prohori.enrich import Enricher
from prohori.incidents import IncidentSettings
from prohori.reports import (
    RedactionError,
    Redactor,
    ReportFormat,
    ReportSource,
    find_leaks,
    incident_strings,
    make_report_bytes,
    md_escape,
)
from prohori.rules import CompiledRule
from prohori.rules.model import parse_duration
from prohori.schema import Incident
from prohori.suppress import NO_SUPPRESSIONS, Suppressions

INCIDENTS_FILE = "incidents.jsonl"
SUMMARY_FILE = "summary.md"
_REPORT_NAME = re.compile(r"INC-[0-9a-f]{16}\.(?:md|html|json|csv|pdf)")


@dataclass(frozen=True)
class TriageResult:
    """What a triage run wrote."""

    run: IncidentRun
    out: Path
    reports: dict[str, Path]  # incident id -> report file
    incidents: list[Incident]  # as written (redacted when asked)


def triage_file(
    file: str,
    out: Path,
    *,
    rules: list[CompiledRule],
    enricher: Enricher | None,
    enrichment: str,
    settings: IncidentSettings,
    lateness: timedelta,
    parse: ParseOptions,
    fmt: ReportFormat,
    redact: bool = False,
    redact_ips: bool = False,
    models: bool = False,
    suppressions: Suppressions = NO_SUPPRESSIONS,
) -> TriageResult:
    """Build incidents from ``file`` and write ``incidents.jsonl``, one report each and a summary.

    With redaction every file is redacted with one key, so an account keeps its pseudonym across
    all reports of the run.

    Raises:
        RedactionError: if redaction would leave a personal value; nothing is written then.
    """
    run = run_incidents(
        file,
        rules=rules,
        enricher=enricher,
        enrichment=enrichment,
        settings=settings,
        lateness=lateness,
        parse=parse,
        models=models,
        suppressions=suppressions,
    )
    return write_triage(run, out, fmt, redact=redact, redact_ips=redact_ips)


def write_triage(
    run: IncidentRun,
    out: Path,
    fmt: ReportFormat,
    *,
    redact: bool = False,
    redact_ips: bool = False,
) -> TriageResult:
    """Write the incidents of ``run``, a report for each and the summary to ``out``."""
    key = os.urandom(32)
    written = [_redacted(i, key, redact_ips) if redact or redact_ips else i for i in run.incidents]
    lines = "".join(incident.model_dump_json() + "\n" for incident in written).encode("utf-8")
    source = ReportSource(name=INCIDENTS_FILE, sha256=hashlib.sha256(lines).hexdigest())
    texts = {
        incident.id: make_report_bytes(
            original, fmt, source=source, redact=redact, redact_ips=redact_ips, key=key
        )
        for incident, original in zip(written, run.incidents, strict=True)
    }
    out.mkdir(parents=True, exist_ok=True)
    remove_previous_outputs(out)
    (out / INCIDENTS_FILE).write_bytes(lines)
    reports: dict[str, Path] = {}
    for incident_id, text in texts.items():
        path = out / f"{incident_id}.{fmt.value}"
        path.write_bytes(text)
        reports[incident_id] = path
    summary = _summary(run, written, reports, fmt, redacted=redact or redact_ips)
    (out / SUMMARY_FILE).write_bytes(summary.encode("utf-8"))
    return TriageResult(run, out, reports, written)


def remove_previous_outputs(out: Path) -> None:
    """Delete what an earlier triage wrote to ``out``, and nothing else.

    Otherwise an unredacted report from an earlier run could sit next to redacted ones in a
    directory the user believes is safe to share.
    """
    for path in out.iterdir():
        if path.is_file() and (
            path.name in {INCIDENTS_FILE, SUMMARY_FILE} or _REPORT_NAME.fullmatch(path.name)
        ):
            path.unlink()


def _redacted(incident: Incident, key: bytes, ips: bool) -> Incident:
    redactor = Redactor(key, ips=ips)
    redacted = redactor.redact(incident)
    leaks = find_leaks("\n".join(incident_strings(redacted)), redactor.replaced)
    if leaks:
        raise RedactionError(len(leaks))
    return redacted


def _summary(
    run: IncidentRun,
    incidents: Sequence[Incident],
    reports: dict[str, Path],
    fmt: ReportFormat,
    *,
    redacted: bool,
) -> str:
    lines = [
        f"# Triage of {md_escape(run.name)}",
        "",
        f"{run.events} event(s), {run.parse_errors} parse error(s), {run.alerts} alert(s), "
        f"{len(incidents)} incident(s).",
        "",
    ]
    if run.alerts_not_kept:
        lines += [
            f"{run.alerts_not_kept:,} alert(s) were raised but not kept, so memory stays bounded; "
            "the incidents concerned say so in their limitations.",
            "",
        ]
    if run.suppressor.total:
        # Entries, rules and counts, never the alerts' entities. A reason may name an account,
        # so a redacted run leaves reasons and owners out (they are in the suppressions file).
        lines += [
            f"{run.suppressor.total:,} alert(s) were suppressed and kept out of the incidents"
            + (" (reasons and owners are in the suppressions file):" if redacted else ":"),
            "",
            "| Entry | Rule | Alerts | Expires |" + ("" if redacted else " Reason | Owner |"),
            "|-------|------|-------:|---------|" + ("" if redacted else "--------|-------|"),
        ]
        for entry, rule, count in run.suppressor.rows():
            # Entry ids and rule ids are restricted to [A-Za-z0-9_.-*]: safe in a code span.
            row = f"| `{entry.id}` | `{rule}` | {count:,} | {entry.expires.isoformat()} |"
            if not redacted:
                row += f" {md_escape(entry.reason)} | {md_escape(entry.owner)} |"
            lines.append(row)
        lines.append("")
    if incidents:
        lines += [
            "| Incident | Severity | Score | Confidence | Title | Report |",
            "|----------|----------|------:|------------|-------|--------|",
        ]
        for incident in sorted(incidents, key=lambda i: (-i.score, i.first_seen, i.id)):
            title = md_escape(incident.title)
            lines.append(
                f"| `{incident.id}` | {incident.severity.value} | {incident.score:g} | "
                f"{incident.confidence.value} | {title} | "
                f"[{reports[incident.id].name}]({reports[incident.id].name}) |"
            )
    else:
        lines.append("No incidents.")
    lines += [
        "",
        f"Reports are in `{fmt.value}` format; `{INCIDENTS_FILE}` holds the incidents as JSON Lines"
        + (" (redacted)." if redacted else "."),
        "",
    ]
    return "\n".join(lines)


def triage_command(
    file: Annotated[
        str, typer.Argument(metavar="FILE", help="Log file to triage, or '-' for standard input.")
    ],
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Directory for incidents, reports and summary.md.")
    ] = Path("triage"),
    output_format: Annotated[
        ReportFormat,
        typer.Option(
            "--format", "-f", help="Report format: md, html, json, csv or pdf (the pdf extra)."
        ),
    ] = ReportFormat.HTML,
    redact: Annotated[
        bool, typer.Option("--redact", help="Replace account names, ids and emails everywhere.")
    ] = False,
    redact_ips: Annotated[
        bool, typer.Option("--redact-ips", help="Also replace IP addresses (implies --redact).")
    ] = False,
    online: Annotated[
        bool,
        typer.Option(
            "--online", help="Look up public IPs with the configured providers (default: offline)."
        ),
    ] = False,
    no_enrich: Annotated[
        bool, typer.Option("--no-enrich", help="Do not enrich IP addresses at all.")
    ] = False,
    gap: Annotated[
        str, typer.Option(help="Alerts sharing an entity join one incident when this close.")
    ] = "30m",
    rules_paths: Annotated[
        list[Path] | None,
        typer.Option(
            "--rules",
            "-r",
            help="Extra rule file or directory (repeatable), run with the built-in rules.",
            show_default=False,
        ),
    ] = None,
    no_builtin: Annotated[
        bool, typer.Option("--no-builtin", help="Run only the rules given with --rules.")
    ] = False,
    lateness: Annotated[
        str, typer.Option(help="How far out of order events may arrive, such as 5m (0 for none).")
    ] = "5m",
    exit_zero: Annotated[
        bool, typer.Option("--exit-zero", help="Exit 0 even when incidents are found.")
    ] = False,
    env_file: Annotated[
        Path, typer.Option(help="Enrichment settings file read under the environment variables.")
    ] = Path(".env"),
    parser_name: ParserOption = "auto",
    year: YearOption = None,
    timezone: TimezoneOption = "UTC",
    mapping: MappingOption = None,
    pattern: PatternOption = None,
    keep_query: KeepQueryOption = False,
    models: ModelsOption = False,
    suppressions_path: SuppressionsOption = None,
    notify: NotifyFlag = False,
) -> None:
    """Triage a log file: parse, detect, enrich, build incidents and write a report for each.

    Writes incidents.jsonl, one report per incident and summary.md to --out. Enrichment is
    offline unless --online is given. Exit codes: 0 no incidents, 3 incidents found (0 with
    --exit-zero), 1 nothing could be parsed, a rule file is invalid or redaction failed (nothing
    is written), 2 invalid usage (including an invalid suppressions file). Suppressed alerts are
    listed per entry in summary.md. With --notify each incident is also sent to the
    configured channels; a failed notification is reported on stderr and does not change
    the exit code.
    """
    if out.exists() and not out.is_dir():
        raise typer.BadParameter(f"{out} exists and is not a directory", param_hint="--out")
    check_format(output_format)
    allowed_lateness = parse_lateness(lateness)
    try:
        settings = IncidentSettings(gap=parse_duration(gap))
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--gap") from exc
    rules = load_detection_rules(rules_paths or [], builtin=not no_builtin)
    suppressions = load_option(suppressions_path, rules)
    notifier = open_notifier(env_file) if notify else None  # settings checked first
    try:
        result = _run_triage(
            file,
            out,
            rules=rules,
            enricher=None if no_enrich else make_enricher(env_file, online=online),
            enrichment="none" if no_enrich else ("online" if online else "offline"),
            settings=settings,
            lateness=allowed_lateness,
            parse=ParseOptions(parser_name, year, timezone, mapping, pattern, keep_query),
            fmt=output_format,
            redact=redact,
            redact_ips=redact_ips,
            models=models,
            suppressions=suppressions,
        )
        print_result(result)
        if notifier is not None:
            send(notifier, result.run.incidents)
    finally:
        if notifier is not None:
            notifier.close()
    if result.run.events == 0 and result.run.parse_errors > 0:
        raise typer.Exit(ExitCode.NO_EVENTS)
    if result.incidents and not exit_zero:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _run_triage(file: str, out: Path, **kwargs: Any) -> TriageResult:  # noqa: ANN401
    """:func:`triage_file` with its errors turned into exit codes."""
    try:
        return triage_file(file, out, **kwargs)
    except RedactionError as exc:
        typer.echo(f"error: {exc}; nothing was written", err=True)
        raise typer.Exit(ExitCode.REDACTION_FAILED) from None
    except OSError as exc:  # such as a read-only or full --out directory
        raise typer.BadParameter(f"{exc.filename or out}: {exc.strerror or exc}") from None


def print_result(result: TriageResult, console: Console | None = None) -> None:
    """Print the incidents of a triage run and where their reports are."""
    console = console or Console(highlight=False)
    run = result.run
    console.print(
        Text(
            f"{run.name}: {run.events} events, {run.alerts} alerts, "
            f"{len(result.incidents)} incident(s)"
            + (f", {run.alerts_not_kept:,} alerts not kept" if run.alerts_not_kept else "")
            + (f", {run.suppressor.total:,} suppressed" if run.suppressor.total else "")
        )
    )
    if result.incidents:
        table = Table(show_header=True)
        table.add_column("incident", no_wrap=True)
        table.add_column("severity", no_wrap=True)
        table.add_column("score", justify="right")
        table.add_column("title", ratio=1, overflow="fold")
        table.add_column("report", overflow="fold")
        ordered = sorted(result.incidents, key=lambda i: (-i.score, i.first_seen, i.id))
        for incident in ordered:
            table.add_row(
                Text(incident.id),
                Text(incident.severity.value),
                Text(f"{incident.score:g}"),
                Text(incident.title),
                Text(str(result.reports[incident.id])),
            )
        console.print(table)
    console.print(Text(f"Summary: {result.out / SUMMARY_FILE}"))
