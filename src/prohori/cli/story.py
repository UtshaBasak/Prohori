# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori story``: alerts that belong together, and what was touched (step 74a)."""

import json
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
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
def list_command(output: OutputFormat = OutputFormat.TABLE) -> None:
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
    output: OutputFormat = OutputFormat.TABLE,
) -> None:
    """One story: what started it, the alerts in order, what was touched, and what Prohori did."""
    story = _ask(id=story_id)
    if output is OutputFormat.JSON:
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
    if not story["actions"] and not story["proposals"]:
        typer.echo("  Nothing: it only told you.")
