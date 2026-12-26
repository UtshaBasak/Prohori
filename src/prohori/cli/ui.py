# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori ui``: read incidents, alerts, rules and this PC in the browser (step 97, ADR-0191)."""

from pathlib import Path
from typing import Annotated

import typer

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.pipeline import DEFAULT_STATE
from prohori.ownfolder import config_folder
from prohori.parsers import sanitize

#: Where the data usually are when none is named: what ``triage`` and ``pipeline`` write here.
USUAL = (Path("triage"), DEFAULT_STATE / "prohori.duckdb")


def ui_command(
    source: Annotated[
        Path | None,
        typer.Argument(
            metavar="[SOURCE]",
            help="A folder of 'prohori triage' or 'prohori demo', a file of incidents, or the "
            "DuckDB file of 'prohori pipeline'. Default: ./triage, else the pipeline's file here.",
            show_default=False,
        ),
    ] = None,
    port: Annotated[
        int, typer.Option("--port", min=0, max=65535, help="The port to use; 0 takes a free one.")
    ] = 8737,
    host: Annotated[
        str,
        typer.Option(
            "--host",
            help="The address to answer on. Anything but this PC sends the pages unencrypted "
            "through your network.",
        ),
    ] = "127.0.0.1",
    open_it: Annotated[
        bool, typer.Option("--open/--no-open", help="Open the browser, or only print the link.")
    ] = True,
    online: Annotated[
        bool,
        typer.Option(
            "--online",
            help="Let connected programs look up public addresses with your configured providers "
            "(default: offline, no network).",
        ),
    ] = False,
    env_file: Annotated[
        Path, typer.Option(help="Lookup settings file read under the environment variables.")
    ] = Path(".env"),
    show_token: Annotated[
        bool,
        typer.Option("--show-token", help="Print the token of the lookup API and end."),
    ] = False,
    forget: Annotated[
        bool,
        typer.Option(
            "--forget-browsers", help="End every connection and make a new token, then end."
        ),
    ] = False,
) -> None:
    """Read incidents, alerts, rules and what happens on this PC in your browser. Nothing can be
    changed there.

    The pages answer on this PC only, and only to a browser that has the printed link. They
    are there until you press Ctrl+C. Needs the ui extra.
    """
    from prohori.cli.learn import _progress
    from prohori.enrich import ConfigError, EnrichSettings, build_enricher
    from prohori.intel.store import IntelStore
    from prohori.ui import server
    from prohori.ui.access import Access, is_loopback, names_for
    from prohori.ui.data import SourceError, open_source, usual_source
    from prohori.ui.lookup import Lookups
    from prohori.ui.pages import build_app
    from prohori.ui.pc import ThisPc
    from prohori.ui.tokens import FILE_NAME, TokenError, TokenFile

    tokens = TokenFile(config_folder() / FILE_NAME)
    try:
        if forget:
            number = tokens.forget()
            typer.echo(f"Ended {number} connection(s), and made a new token.")
        if show_token:
            typer.echo(tokens.token())
    except TokenError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    if forget or show_token:
        return
    try:
        settings = EnrichSettings.load(env_file=env_file)
    except ConfigError as error:
        raise typer.BadParameter(str(error)) from None
    lookups = Lookups(
        lambda: build_enricher(settings, offline=not online),
        online=online,
        lists=IntelStore(settings.intel_directory),
    )
    try:
        data = open_source(source) if source is not None else usual_source(USUAL)
    except SourceError as error:
        raise typer.BadParameter(sanitize(str(error)), param_hint="SOURCE") from None
    try:
        listener = server.listen(host, port)
    except server.AddressError as error:
        raise typer.BadParameter(sanitize(str(error)), param_hint="--port") from None
    names, any_address = names_for(host, [server.own_name()])
    access = Access(listener.getsockname()[1], names, any_address)
    pc = ThisPc(service_cli.connect_service, service_cli.data_dir() / "audit")
    app = build_app(data, access, lookups, tokens, pc, _progress())
    address = server.address_of(listener, host)
    if not is_loopback(host):
        typer.echo(
            "warning: other computers in your network can reach these pages, and what is sent is "
            "not encrypted. Use it in a network you trust only.",
            err=True,
        )
    opened = open_it and server.open_browser(server.link(address, access.ticket()))
    where = "Prohori is open in your browser; the link is" if opened else "Open this link:"
    typer.echo(f"{where} {server.link(address, access.key)} (Ctrl+C here stops it)")
    try:
        server.serve(app, listener)
    finally:
        lookups.close()
