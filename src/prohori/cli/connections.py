# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori connections``: who talks to whom, by program (step 86b). Reads only, sends nothing."""

import json
import re
from typing import Annotated, Any

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint import connections
from prohori.endpoint.connections import Program, by_program
from prohori.endpoint.os.provenance import Signature, check_signature
from prohori.endpoint.service.trust import installed
from prohori.parsers import sanitize

SHOWN = 6
IN_WINDOWS = re.compile(r"[a-z]:\\windows\\", re.IGNORECASE)
WORDS = {
    Signature.VALID: "signed",
    Signature.NONE: "no signature",
    Signature.BROKEN: "broken signature",
    Signature.UNTRUSTED: "signed by a stranger",
    Signature.UNKNOWN: "not known",
}


def _vouched(program: str) -> str:
    if IN_WINDOWS.match(program) and installed(program):
        return "part of Windows"  # signed in lists of Windows, not in the files themselves
    return WORDS[_signature(program)]


def _signature(program: str) -> Signature:
    return check_signature(program) if "\\" in program else Signature.UNKNOWN


def _listed(address: str, store: Any) -> str:  # noqa: ANN401 - the store or ``None``
    found = store.lookup_ip(address) if store is not None else []
    return "; ".join(f"{m.meta.name}: {m.meta.category}" for m in found)


def _store() -> Any:  # noqa: ANN401
    from prohori.enrich.config import EnrichSettings
    from prohori.intel.formats import ListType
    from prohori.intel.store import IntelStore

    store = IntelStore(EnrichSettings.load().intel_directory)
    return store if store.has(ListType.IP) else None


def _row(program: Program, store: Any) -> dict[str, Any]:  # noqa: ANN401
    peers = [
        {"address": address, "port": port, "listed": _listed(address, store)}
        for address, port in sorted(program.peers)
    ]
    return {
        "program": program.program,
        "pids": sorted(program.pids),
        "signature": _vouched(program.program),
        "open_ports": sorted(program.open_ports),
        "own_ports": sorted(program.own_ports),
        "connected_to": peers,
    }


def _weight(row: dict[str, Any]) -> tuple[int, str]:
    """Listed addresses first, then programs without a signature, then the rest by name."""
    if any(p["listed"] for p in row["connected_to"]):
        rank = 0
    else:
        rank = 1 if row["signature"] in {"no signature", "broken signature"} else 2
    return rank, str(row["program"]).casefold()


def connections_command(
    everything: Annotated[
        bool, typer.Option("--all", "-a", help="Also programs that only this PC can reach.")
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Who talks to whom: for each program the addresses it is connected to now, the ports it
    waits at, and whether it is signed. Addresses on the lists of ``prohori intel update`` are
    marked. Reads only and sends nothing; an administrator prompt names more programs."""
    try:
        programs = by_program(connections.read())
        store = _store()
    except OSError as error:
        typer.echo(f"error: the connections cannot be read ({error})", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    rows = [_row(p, store) for p in programs if everything or p.peers or p.open_ports]
    rows.sort(key=_weight)
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        typer.echo("No program is connected or waits for calls.")
        return
    for row in rows:
        name = sanitize(row["program"]) or "a program that could not be named"
        typer.echo(f"{name}  ({row['signature']})")
        if row["open_ports"]:
            typer.echo(f"    waits for calls at port {_some(map(str, row['open_ports']))}")
        if everything and row["own_ports"]:
            typer.echo(f"    only for this PC: port {_some(map(str, row['own_ports']))}")
        if row["connected_to"]:
            peers = [_place(p["address"], p["port"]) for p in row["connected_to"]]
            typer.echo(f"    connected to {_some(peers)}")
        for peer in row["connected_to"]:
            if peer["listed"]:
                typer.echo(f"    ON A BLOCKLIST: {peer['address']} ({sanitize(peer['listed'])})")
    if store is None:
        typer.echo("\nNo blocklists yet: `prohori intel update` downloads some to compare with.")


def _place(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _some(values: Any) -> str:  # noqa: ANN401 - any iterable of texts
    listed = list(values)
    more = f" and {len(listed) - SHOWN} more" if len(listed) > SHOWN else ""
    return ", ".join(listed[:SHOWN]) + more
