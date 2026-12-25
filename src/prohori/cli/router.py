# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori router``: what the router lets in from the internet (step 86c). It asks only the
router."""

import json
from dataclasses import asdict
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint import netstate, router
from prohori.endpoint.router import Door, RouterError
from prohori.parsers import sanitize

ADVICE = (
    "Whoever is on the internet can reach these devices there. If you do not know a door, or do "
    "not need it any more,\nclose it in the router's own settings (port forwarding, UPnP). There "
    "you can also switch UPnP off, so that no\nprogram can open doors by itself; some games and "
    "calls then need a door you open by hand."
)


def _own_addresses() -> set[str]:
    import psutil

    return {a.address for cards in psutil.net_if_addrs().values() for a in cards}


def router_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """What the router lets in: asks your router which doors it holds open for the internet, and
    to which device each leads. One call into your own network and questions to the router;
    nothing is changed and nothing goes to the internet. Exit code 3 when there are doors."""
    address = netstate.read().router
    if not address:
        typer.echo("error: this PC knows of no router now", err=True)
        raise typer.Exit(ExitCode.USAGE)
    try:
        place = router.find(address)
        found = router.doors(place, address) if place else []
    except (OSError, RouterError) as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    own = _own_addresses() if found else set()
    if output is OutputFormat.JSON:
        rows = [{**asdict(d), "leads_to": d.leads_to, "this_pc": d.device in own} for d in found]
        typer.echo(json.dumps({"router": address, "asked": bool(place), "doors": rows}, indent=2))
    elif not place:
        typer.echo(
            f"The router {address} does not answer such questions (UPnP is off). No program can "
            "open doors in it by itself.\nDoors somebody opened by hand are only in its own "
            "settings."
        )
    elif not found:
        typer.echo(
            f"The router {address} holds no door open that a program asked for.\nDoors somebody "
            "opened by hand may only be in its own settings."
        )
    else:
        typer.echo(f"The router {address} passes calls from the internet on:\n")
        for door in found:
            typer.echo(f"  {_line(door, this_pc=door.device in own)}")
        typer.echo(f"\n{ADVICE}")
    if any(d.enabled for d in found):
        raise typer.Exit(ExitCode.ALERTS_FOUND)


def _line(door: Door, *, this_pc: bool) -> str:
    device = f"{sanitize(door.device)} (this PC)" if this_pc else sanitize(door.device)
    text = f"{door.protocol} {door.outside} -> {device}, port {door.inside}"
    if door.words:
        text += f'  "{sanitize(door.words)}"'
    if door.leads_to:
        text += f"  LOOK AT THIS: {door.leads_to}"
    return text if door.enabled else f"{text}  (switched off)"
