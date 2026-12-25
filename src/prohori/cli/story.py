# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori story``: alerts that belong together, and what was touched (step 74)."""

import json
import time
from pathlib import Path
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.export import ExportFormat, ask_model, check_export, write_export
from prohori.cli.parse import ListFormatOption, OutputFormat
from prohori.parsers import sanitize

story_app = typer.Typer(
    name="story",
    help="What happened on this PC: alerts that belong together, told as one story.",
    add_completion=False,
    no_args_is_help=True,
)

_KINDS = {
    "programs": "Programs that ran",
    "files": "Files written or deleted",
    "registry": "Settings changed (registry)",
    "connections": "Connections",
    "devices": "Devices plugged in shortly before or meanwhile",
}
#: Lines of one kind in the text; the JSON output has all that are listed.
_SHOWN = 10


def _ask(**args: str) -> Any:  # noqa: ANN401 - JSON values
    client = service_cli.connect_service()
    answer = client.send("stories", **args) if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {sanitize(reason)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    return answer.result


def _say(text: str) -> None:
    typer.echo(sanitize(text))


def _time(text: str) -> str:
    return f"{text[:16].replace('T', ' ')} UTC"


@story_app.command("list")
def list_command(output: ListFormatOption = OutputFormat.TABLE) -> None:
    """The stories the Prohori service knows, the latest first."""
    stories = _ask()
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"stories": stories}, indent=2))
        return
    for story in stories:
        _say(f"  {story['id']}  {story['severity']}, {_time(story['last_alert'])}")
        _say(f"      {story['program']}")
        _say(f"      {story['alert_count']} alert(s): {', '.join(story['families'])}")
    typer.echo(f"{len(stories)} stories; `prohori story show ID` tells one")


@story_app.command("show")
def show_command(
    story_id: Annotated[str, typer.Argument(metavar="ID", help="For example story-3.")],
    output_format: Annotated[
        ExportFormat,
        typer.Option("--format", "-f", help="table, json, or a file to keep: html, pdf."),
    ] = ExportFormat.TABLE,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the html or pdf to this new file."),
    ] = None,
    summary: Annotated[
        bool,
        typer.Option(
            "--summary",
            help="Add a paragraph written by the model on this PC (PROHORI_LLM_PROVIDER=ollama). "
            "Never sent elsewhere.",
        ),
    ] = False,
) -> None:
    """One story: what started it, the alerts in order, what was touched, and what Prohori did."""
    check_export(output_format, output)
    story = _ask(id=story_id)
    written = _summary(story) if summary else None
    if output_format.export:
        from prohori.reports import story as report

        view = report.build_view(story, exported=time.time(), model_summary=written)
        pdf = output_format is ExportFormat.PDF
        write_export(report.render_pdf(view) if pdf else report.render_html(view), output)
        return
    if output_format is ExportFormat.JSON:
        if summary:
            told = {"text": written[0], "model": written[1]} if written else None
            story = {**story, "model_summary": told}
        typer.echo(json.dumps(story, indent=2))
        return
    _say(f"{story['id']}: {story['severity']}, {story['alert_count']} alert(s)")
    _say(f"  Began {_time(story['began'])} with {story['program'] or 'a program not seen'}")
    if story["starter"]:
        _say(f"  Started by {story['starter']}")
    typer.echo("\nAlerts")
    for alert in story["alerts"]:
        _say(f"  {_time(alert['time'])}  {alert['severity']}  {alert['rule']}  {alert['title']}")
    for kind, title in _KINDS.items():
        part = story["touched"][kind]
        if not part["count"]:
            continue
        typer.echo(f"\n{title} ({part['count']})")
        for what in part["listed"][:_SHOWN]:
            _say(f"  {what}")
        if part["count"] > _SHOWN:
            typer.echo(f"  and {part['count'] - _SHOWN} more")
    typer.echo("\nWhat Prohori did")
    for action in story["actions"]:
        _say(f"  {action['id']}  {action['action']}  {action['target']}: {action['state']}")
    for proposal in story["proposals"]:
        _say(f"  {proposal['id']}  {proposal['action']}: waits for your answer")
    if story["proposals"]:
        typer.echo("  Answer with: prohori respond approve ID, or respond decline ID")
    if not story["actions"] and not story["proposals"]:
        typer.echo("  Nothing: it only told you.")
    if written is not None:
        _say(f"\nSummary by {written[1]}, on this PC (it can be wrong)")
        _say(written[0])


def _summary(story: dict[str, Any]) -> tuple[str, str] | None:
    """The text of the model on this PC, and its name."""
    from prohori.llm.story import summarise

    found = ask_model(lambda provider, **limits: summarise(story, provider, **limits))
    return (found.text, str(found.model)) if found is not None else None
