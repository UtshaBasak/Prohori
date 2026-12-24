# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori incidents``: parse a log file, run the rules and group the alerts into incidents."""

import json
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.detect import load_detection_rules, parse_lateness
from prohori.cli.exit_codes import ExitCode
from prohori.cli.models import ModelRun, ModelsOption
from prohori.cli.parse import (
    KeepQueryOption,
    MappingOption,
    OutputFormat,
    ParsedInput,
    ParserOption,
    PatternOption,
    TimezoneOption,
    YearOption,
    parsed_events,
)
from prohori.cli.suppressions import SuppressionsOption, load_option, print_suppressed
from prohori.enrich import ConfigError, Enricher, EnrichSettings, build_enricher
from prohori.incidents import EventContext, IncidentBuilder, IncidentSettings, cap
from prohori.incidents.cap import AlertCap
from prohori.incidents.provenance import with_provenance
from prohori.rules import CompiledRule, RuleEngine
from prohori.rules.model import parse_duration
from prohori.schema import Alert, Event, Incident, InputFile
from prohori.suppress import NO_SUPPRESSIONS, Suppressions, Suppressor


def incidents_command(
    file: Annotated[
        str, typer.Argument(metavar="FILE", help="Log file to scan, or '-' for standard input.")
    ],
    online: Annotated[
        bool,
        typer.Option(
            "--online",
            help="Look up public IPs with the configured providers (default: offline, no network).",
        ),
    ] = False,
    no_enrich: Annotated[
        bool, typer.Option("--no-enrich", help="Do not enrich IP addresses at all.")
    ] = False,
    gap: Annotated[
        str,
        typer.Option(
            help="Alerts sharing an entity join one incident when this close, such as 30m."
        ),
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
    output: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="table: a summary per incident; json: JSON Lines."),
    ] = OutputFormat.TABLE,
    lateness: Annotated[
        str,
        typer.Option(
            help="How far out of order events may arrive and still count, such as 5m (0 for none)."
        ),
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
) -> None:
    """Parse a log file, run the detection rules and group the alerts into scored incidents.

    Enrichment is offline by default: bundled demo data, local GeoLite2 data and cached answers,
    never the network. With --suppressions, suppressed alerts are counted per entry and never join
    an incident. Exit codes: 0 no incidents, 3 incidents found (0 with --exit-zero), 1 every
    non-blank line failed to parse or a rule file is invalid, 2 invalid usage or input (including
    an invalid suppressions file).
    """
    allowed_lateness = parse_lateness(lateness)
    try:
        settings = IncidentSettings(gap=parse_duration(gap))
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--gap") from exc
    rules = load_detection_rules(rules_paths or [], builtin=not no_builtin)
    suppressions = load_option(suppressions_path, rules)
    enricher = None if no_enrich else make_enricher(env_file, online=online)
    mode = "none" if no_enrich else ("online" if online else "offline")
    run = run_incidents(
        file,
        rules=rules,
        enricher=enricher,
        enrichment=mode,
        settings=settings,
        lateness=allowed_lateness,
        parse=ParseOptions(parser_name, year, timezone, mapping, pattern, keep_query),
        models=models,
        suppressions=suppressions,
    )
    incidents = run.incidents
    if output is OutputFormat.JSON:
        for incident in incidents:
            typer.echo(incident.model_dump_json())
        summary = {
            "input": run.name,
            "events": run.events,
            "parse_errors": run.parse_errors,
            "alerts": run.alerts,
            "incidents": len(incidents),
        }
        if run.alerts_not_kept:
            summary["alerts_not_kept"] = run.alerts_not_kept
        if run.suppressor:
            summary.update(run.suppressor.summary())
        typer.echo(json.dumps(summary), err=True)
    else:
        _print_tables(incidents, run.name, run.alerts)
        if run.suppressor:
            print_suppressed(Console(highlight=False), run.suppressor)
        if run.alerts_not_kept:
            typer.echo(_not_kept_note(run.alerts_not_kept), err=True)
    if run.events == 0 and run.parse_errors > 0:
        raise typer.Exit(ExitCode.NO_EVENTS)
    if incidents and not exit_zero:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


@dataclass(frozen=True)
class ParseOptions:
    """Parser options shared by the commands that read log files."""

    parser: str = "auto"
    year: int | None = None
    timezone: str = "UTC"
    mapping: Path | None = None
    pattern: str | None = None
    keep_query: bool = False


@dataclass(frozen=True)
class IncidentRun:
    """The outcome of parsing one input, running the rules and building incidents."""

    incidents: list[Incident]
    name: str
    events: int
    parse_errors: int
    alerts: int
    #: Alerts raised but not kept (see :mod:`prohori.incidents.cap`).
    alerts_not_kept: int = 0
    #: What the suppressions silenced (empty without a suppressions file). ``alerts`` does not
    #: count those alerts.
    suppressor: Suppressor = field(default_factory=Suppressor)


def run_incidents(
    file: str,
    *,
    rules: list[CompiledRule],
    enricher: Enricher | None,
    enrichment: str,
    settings: IncidentSettings,
    lateness: timedelta,
    parse: ParseOptions,
    models: bool = False,
    suppressions: Suppressions = NO_SUPPRESSIONS,
) -> IncidentRun:
    """Parse ``file`` ('-' for stdin), run ``rules`` and build incidents with provenance.

    With ``models`` the anomaly detectors run over the same events and their alerts join the
    rule alerts. Suppressed alerts are counted by the run's suppressor and kept out of the alert
    cap and the incidents. Closes ``enricher`` when done.
    """
    try:
        with parsed_events(
            file,
            parse.parser,
            year=parse.year,
            timezone=parse.timezone,
            mapping=parse.mapping,
            pattern=parse.pattern,
            keep_query=parse.keep_query,
        ) as parsed:
            run = incidents_from(
                parsed.events,
                name=parsed.name,
                # Asked at the end: the whole input has been read (and hashed) by then.
                inputs=lambda: [f for f in (_input_file(parsed),) if f is not None],
                rules=rules,
                enricher=enricher,
                enrichment=enrichment,
                settings=settings,
                lateness=lateness,
                models=models,
                suppressions=suppressions,
            )
    finally:
        if enricher is not None:
            enricher.close()
    return replace(run, events=parsed.stats.events, parse_errors=parsed.stats.errors)


def incidents_from(
    events: Iterable[Event],
    *,
    name: str,
    inputs: Callable[[], list[InputFile]],
    rules: list[CompiledRule],
    enricher: Enricher | None,
    enrichment: str,
    settings: IncidentSettings,
    lateness: timedelta,
    models: bool = False,
    suppressions: Suppressions = NO_SUPPRESSIONS,
) -> IncidentRun:
    """Run ``rules`` over events from anywhere and build incidents with provenance. The numbers of
    events and errors are the caller's to fill in."""
    context = EventContext()
    alert_cap = AlertCap()
    suppressor = Suppressor(suppressions)
    engine = RuleEngine(rules, lateness=lateness, reference_time=datetime.now(UTC))
    model_run = ModelRun(models)
    seen = context.observe(model_run.observe(suppressor.observe(events)))
    alert_cap.extend(_active(suppressor.apply_all(engine.run(seen))))
    alert_cap.extend(_active(suppressor.apply_all(model_run.alerts())))
    builder = IncidentBuilder(
        rules, context=context, enricher=enricher, settings=settings, suppressions=suppressions
    )
    incidents = with_provenance(
        alert_cap.apply(builder.build(alert_cap.alerts)),
        inputs=inputs(),
        rules=rules,
        enrichment=enrichment,
    )
    return IncidentRun(incidents, name, 0, 0, alert_cap.seen, alert_cap.dropped_total, suppressor)


def _active(alerts: Iterable[Alert]) -> Iterator[Alert]:
    """The alerts no suppression silenced."""
    return (alert for alert in alerts if alert.suppression is None)


def _not_kept_note(count: int) -> str:
    return (
        f"note: {count:,} alert(s) were raised but not kept (at most "
        f"{cap.MAX_ALERTS_PER_KEY:,} per rule and entities and {cap.MAX_ALERTS_PER_SEVERITY:,} "
        "of each severity); the incidents concerned say so"
    )


def _input_file(parsed: ParsedInput) -> InputFile | None:
    if parsed.reader is None:
        return None
    return InputFile(
        name=parsed.name,
        sha256=parsed.reader.hexdigest(),
        bytes=parsed.reader.bytes,
        events=parsed.stats.events,
        parser=parsed.parser,
    )


def make_enricher(env_file: Path, *, online: bool) -> Enricher:
    try:
        settings = EnrichSettings.load(env_file=env_file)
    except ConfigError as exc:
        raise typer.BadParameter(str(exc)) from exc
    return build_enricher(settings, offline=not online)


def _print_tables(incidents: Sequence[Incident], name: str, alerts: int) -> None:
    console = Console(highlight=False)
    if not incidents:
        console.print(f"No incidents in {name} ({alerts} alerts).")
        return
    for incident in incidents:
        table = Table(
            title=Text(f"{incident.id}  {incident.severity.value}  score {incident.score:g}"),
            title_justify="left",
            show_header=False,
        )
        table.add_column("field", no_wrap=True, style="bold")
        table.add_column("value", overflow="fold", ratio=1)
        # Text() never interprets markup, so log content cannot inject styles.
        table.add_row("title", Text(incident.title))
        table.add_row(
            "time (UTC)",
            Text(
                f"{incident.first_seen:%Y-%m-%d %H:%M:%S} - {incident.last_seen:%Y-%m-%d %H:%M:%S}"
            ),
        )
        table.add_row("confidence", Text(incident.confidence.value))
        table.add_row("rules", Text(", ".join(sorted({a.detector_id for a in incident.alerts}))))
        entities = "\n".join(f"{k}: {', '.join(v)}" for k, v in incident.entities.items())
        table.add_row("entities", Text(entities or "-"))
        table.add_row("ATT&CK", Text(", ".join(incident.attack) or "-"))
        breakdown = "\n".join(f"{c.points:+g}  {c.reason}" for c in incident.score_breakdown)
        table.add_row("score", Text(breakdown))
        table.add_row("actions", Text("\n".join(f"- {a}" for a in incident.recommended_actions)))
        table.add_row("limitations", Text("\n".join(f"- {x}" for x in incident.limitations)))
        console.print(table)
    console.print(f"{len(incidents)} incident(s) from {alerts} alert(s) in {name}.")
