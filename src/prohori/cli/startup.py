# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori startup``: what starts by itself on this PC, and since when (step 65a)."""

import json
from typing import Annotated, Any

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import ListFormatOption, OutputFormat
from prohori.endpoint.service import admin
from prohori.parsers import sanitize

startup_app = typer.Typer(
    name="startup",
    help="What starts by itself on this PC, what is new, and how to switch it off.",
    add_completion=False,
    no_args_is_help=True,
)


@startup_app.command("list")
def list_command(
    new: Annotated[
        bool, typer.Option("--new", help="Only what came after the first look.")
    ] = False,
    odd: Annotated[bool, typer.Option("--odd", help="Only what looks odd.")] = False,
    output: ListFormatOption = OutputFormat.TABLE,
) -> None:
    """The programs, scripts, tasks and services that start by themselves, as the Prohori service
    saw them last; the newest first."""
    client = service_cli.connect_service()
    answer = client.send("startup") if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    entries = [
        e
        for e in answer.result.get("startup") or []
        if (e.get("since") or not new) and (e.get("odd") or not odd)
    ]
    if output is OutputFormat.JSON:
        off = answer.result.get("switched_off") or []
        typer.echo(json.dumps({"startup": entries, "switched_off": off}, indent=2))
        return
    if not answer.result.get("time"):
        typer.echo("The service has not looked yet; it does so a few minutes after its start.")
        return
    for entry in entries:
        since = f", since {entry['since'][:16]}" if entry.get("since") else ""
        typer.echo(sanitize(f"  {entry['id']}  {entry['name']} ({entry['place']}{since})"))
        typer.echo(sanitize(f"      {entry['command']}"))
        if entry.get("odd"):
            typer.echo(sanitize(f"      look at this: {entry['odd']}"))
    typer.echo(f"{len(entries)} shown")
    off = answer.result.get("switched_off") or []
    for action in off:
        typer.echo(sanitize(f"  switched off by Prohori: {action['target']}"))
        typer.echo(f"      put it back: prohori startup restore {sanitize(action['id'])}")


@startup_app.command("disable")
def disable_command(
    entry: Annotated[str, typer.Argument(metavar="ID", help="As `startup list` shows it.")],
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask.")] = False,
) -> None:
    """Switch off one thing that starts by itself: a sign-in entry, scheduled task, service, sign-in
    program or library in every program. It can be put back exactly. What runs already runs on. What
    belongs to Windows is refused. Asks you, then for administrator rights."""
    found = _entry(entry)
    typer.echo(sanitize(f"  {found['name']} ({found['place']})"))
    typer.echo(sanitize(f"      {found['command']}"))
    if not yes and not typer.confirm("Switch it off?"):
        typer.echo("Nothing was changed.")
        return
    before = {action["id"] for action in _asked("startup").get("switched_off") or []}
    _admin(admin.admin_arguments("startup-disable", action_id=entry))
    new = [a for a in _asked("startup")["switched_off"] if a["id"] not in before]
    typer.echo("It is switched off and does not start by itself any more.")
    for action in new:
        typer.echo(f"To put it back: prohori startup restore {sanitize(action['id'])}")


@startup_app.command("restore")
def restore_command(
    action: Annotated[
        str, typer.Argument(metavar="ID", help="The act-... that `startup list` names.")
    ],
) -> None:
    """Put back what Prohori switched off, exactly as it was. Needs administrator rights."""
    if action not in {a["id"] for a in _asked("startup").get("switched_off") or []}:
        raise typer.BadParameter(f"nothing that is switched off has the id {action!r}")
    _admin(admin.admin_arguments("undo", action_id=action))
    typer.echo("It is back and starts by itself again.")


def _asked(cmd: str) -> dict[str, Any]:
    client = service_cli.connect_service()
    answer = client.send(cmd) if client is not None else None
    if answer is None or not answer.ok:
        reason = answer.message if answer is not None else service_cli.NOT_RUNNING
        typer.echo(f"error: {sanitize(reason)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    return dict(answer.result)


def _entry(wanted: str) -> dict[str, Any]:
    for entry in _asked("startup").get("startup") or []:
        if entry.get("id") == wanted:
            return dict(entry)
    raise typer.BadParameter(f"nothing that starts by itself has the id {wanted!r}")


def _admin(arguments: list[str]) -> None:
    code = service_cli.run_admin(service_cli.installed_executable(), arguments)
    if code == admin.AdminExit.OK:
        return
    # The service keeps the reason of the last refusal; the prompt can only pass on a number.
    refused = [a for a in _asked_list("actions") if a.get("state") in {"refused", "failed"}]
    why = str(refused[-1].get("error") or "") if refused else ""
    if code != admin.AdminExit.NOT_CONTAINED or not why:
        why = admin.message(code)
    typer.echo(f"error: {sanitize(why)}", err=True)
    raise typer.Exit(ExitCode.SERVICE_FAILED)


def _asked_list(cmd: str) -> list[dict[str, Any]]:
    client = service_cli.connect_service()
    answer = client.send(cmd, all=True) if client is not None else None
    return list(answer.result or []) if answer is not None and answer.ok else []
