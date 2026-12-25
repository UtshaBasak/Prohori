# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori team``: a small team without a server looks at all its PCs together (step 76)."""

import socket
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

from prohori.cli import check_pc
from prohori.cli.check_pc import refuse_existing, save
from prohori.cli.exit_codes import ExitCode
from prohori.cli.incidents import incidents_from, make_enricher
from prohori.cli.triage import print_result, write_triage
from prohori.incidents import IncidentSettings
from prohori.parsers import sanitize
from prohori.reports import ReportFormat
from prohori.team.bundle import (
    SUFFIX,
    Bundle,
    BundleError,
    MissingTeamExtraError,
    Names,
    Records,
    new_key,
    open_bundle,
    read_key,
    seal,
)
from prohori.team.merge import TEAM_FILE, inputs, merge, team_page

if TYPE_CHECKING:
    from prohori.endpoint.lookback.logs import Report

team_app = typer.Typer(
    name="team",
    help="Look at several PCs together without a server: each makes a sealed file, one reads all.",
    add_completion=False,
    no_args_is_help=True,
)
KeyOption = Annotated[
    Path, typer.Option("--key", "-k", help="The team's key file, from `prohori team new-key`.")
]


def _stop(message: str) -> typer.Exit:
    typer.echo(f"error: {sanitize(message)}", err=True)
    return typer.Exit(ExitCode.USAGE)


@team_app.command("new-key")
def new_key_command(
    file: Annotated[Path, typer.Argument(metavar="FILE", help="Where to write the new key.")],
) -> None:
    """Make the key the team shares. Whoever has it can read the bundles and find out which name is
    behind a code word: carry it by hand, and never send it with the bundles."""
    refuse_existing(file)
    save(file, f"{new_key()}\n".encode("ascii"))


@team_app.command("collect")
def collect_command(
    output: Annotated[
        Path, typer.Option("--output", "-o", help=f"The bundle to write, such as pc1{SUFFIX}.")
    ],
    key_file: KeyOption,
    days: Annotated[int, typer.Option("--days", min=1, max=90, help="How far to look back.")] = 7,
    name: Annotated[
        str,
        typer.Option(
            "--name", help="A name for this PC in the report, such as reception. Shown as it is."
        ),
    ] = "",
    encrypt: Annotated[
        bool,
        typer.Option("--encrypt/--no-encrypt", help="Without it, anybody can read the bundle."),
    ] = True,
) -> None:
    """Read the logs of this PC (Windows, Linux or a Mac) and write them to a sealed file for the
    team. Accounts, PCs and email addresses become code words. Only reads, and sends nothing. Run it
    in an administrator prompt, or with sudo, to include everything."""
    refuse_existing(output)
    if len(name) > 40 or not name.isprintable():
        raise typer.BadParameter("at most 40 characters of text", param_hint="--name")
    try:
        key = read_key(key_file)
        if encrypt:
            key.cipher()  # before the logs are read
        records = read_records(days)
        data = seal(records, key, made=datetime.now(UTC), label=name, encrypt=encrypt)
    except (BundleError, MissingTeamExtraError) as error:
        raise _stop(str(error)) from None
    save(output, data)
    missing = [log["log"] for log in records.logs if not log["read"]]
    typer.echo(f"{len(records.events):,} events of the last {days} day(s).")
    if missing:
        typer.echo(f"Not read: {', '.join(missing)}. An administrator prompt, or sudo, may help.")
    if not encrypt:
        typer.echo("Not encrypted: programs, addresses and times in it can be read by anybody.")


def _windows_report(days: int, until: datetime) -> "tuple[Report, dict[str, str]]":
    from prohori.endpoint.lookback.logs import SHAREABLE_LOGS, look_back
    from prohori.endpoint.lookback.places import judge
    from prohori.endpoint.os.provenance import check_signature
    from prohori.endpoint.scenario import builtin

    history = check_pc.open_history()
    typer.echo("Reading Windows' logs; this can take a minute ...", err=True)
    report = look_back(history, builtin(), until, days, SHAREABLE_LOGS)
    places = check_pc.read_places()
    report.findings += judge(places, check_signature)
    return report, places.not_read


def _linux_report(days: int, until: datetime) -> "tuple[Report, dict[str, str]]":
    from prohori.endpoint.lookback import linux
    from prohori.endpoint.scenario import builtin

    typer.echo("Reading this PC's logs; this can take a minute ...", err=True)
    report = linux.look_back(builtin(), until, days)
    places, tree = linux.read_places()
    report.findings += linux.judge(places, tree)
    return report, linux.not_read(places)


def _mac_report(days: int, until: datetime) -> "tuple[Report, dict[str, str]]":
    from prohori.endpoint.lookback import linux, macos
    from prohori.endpoint.lookback.logs import Report
    from prohori.endpoint.scenario import builtin

    typer.echo("Reading this Mac's log; this can take some minutes ...", err=True)
    since = until - timedelta(days=days)
    report = Report(since, until)
    coverage, found = macos.read_log(since, linux.run_program)
    linux.judge_events(report, coverage, found, builtin(), until)
    return report, {}


def on_mac() -> bool:
    """Replaced in tests."""
    return sys.platform == "darwin"


def read_records(days: int) -> Records:
    """This PC's logs, as ``prohori check-pc`` reads them. Replaced in tests."""
    from prohori.endpoint.sensors.hub import ChannelState

    until = datetime.now(UTC)
    if check_pc.on_linux():
        report, not_read = _linux_report(days, until)
    elif on_mac():
        report, not_read = _mac_report(days, until)
    else:
        report, not_read = _windows_report(days, until)
    report.sort()
    findings: list[dict[str, Any]] = [
        {"verdict": f.verdict.value, "kind": f.kind, "what": f.what, "count": f.count}
        for f in report.findings
    ]
    logs = [
        {
            "log": c.log,
            "read": c.state is ChannelState.READING,
            "oldest": c.oldest.isoformat() if c.oldest else None,
            "records": c.records,
        }
        for c in report.coverage
    ]
    # Places that could not be read are told like logs: silence must not look like "nothing there".
    logs += [{"log": place, "read": False, "oldest": None, "records": 0} for place in not_read]
    return Records(
        socket.gethostname(), until - timedelta(days=days), until, report.events, findings, logs
    )


@team_app.command("report")
def report_command(
    bundles: Annotated[
        list[Path], typer.Argument(metavar="BUNDLE...", help="The files of the PCs.")
    ],
    key_file: KeyOption,
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Folder for the team report and the incidents.")
    ] = Path("team"),
    output_format: Annotated[
        ReportFormat, typer.Option("--format", "-f", help="Format of the incident reports.")
    ] = ReportFormat.HTML,
    exit_zero: Annotated[
        bool, typer.Option("--exit-zero", help="Exit 0 even when incidents are found.")
    ] = False,
) -> None:
    """Check the bundles, put their events together and find incidents, also those that show only
    across several PCs. Writes team.md and a report for each incident. One bundle that was changed
    or made with another key stops everything. Exit code 3: incidents were found."""
    from prohori.endpoint.scenario import builtin

    if out.exists() and not out.is_dir():
        raise typer.BadParameter(f"{out} exists and is not a directory", param_hint="--out")
    opened: list[Bundle] = []
    try:
        key = read_key(key_file)
        for path in bundles:
            try:
                opened.append(open_bundle(path, key))
            except BundleError as error:
                msg = f"{path.name}: {error}; nothing was used"
                raise BundleError(msg) from None
        merged = merge(opened)
    except (BundleError, MissingTeamExtraError) as error:
        raise _stop(str(error)) from None
    with make_enricher(Path(".env"), online=False) as enricher:
        run = incidents_from(
            merged.events,
            name="team bundles",
            inputs=lambda: inputs(opened),
            rules=builtin(),
            enricher=enricher,
            enrichment="offline",
            settings=IncidentSettings(),
            lateness=timedelta(0),
        )
    try:
        result = write_triage(run, out, output_format)
        reports = {incident: path.name for incident, path in result.reports.items()}
        page = team_page(opened, merged, result.incidents, reports)
        (out / TEAM_FILE).write_text(page, encoding="utf-8", newline="\n")
    except OSError as error:
        raise typer.BadParameter(f"{out}: {error.strerror or error}", param_hint="--out") from None
    print_result(result)
    typer.echo(f"Team report: {out / TEAM_FILE}")
    if result.incidents and not exit_zero:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


@team_app.command("word")
def word_command(
    name: Annotated[str, typer.Argument(metavar="NAME", help="An account or a PC.")],
    key_file: KeyOption,
) -> None:
    """Tell the code words of an account or PC, to find it in a team report."""
    try:
        names = Names(read_key(key_file))
    except BundleError as error:
        raise _stop(str(error)) from None
    found: dict[str, None] = {}
    for kind in ("user", "pc", "email"):
        names.words.clear()
        names.learn(kind, name)
        found |= dict.fromkeys(names.words.values())
    for word in found:
        typer.echo(word)
    if not found:
        typer.echo("This name is not replaced: every PC has it.")
