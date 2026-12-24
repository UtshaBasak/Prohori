# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Root Typer application. Feature commands are registered here as they are built."""

import hashlib
import io
import platform
import sys
from typing import Annotated

import typer

from prohori.cli.agents import agents_app
from prohori.cli.audit import audit_app
from prohori.cli.check_pc import check_pc_command
from prohori.cli.checkup import checkup_app
from prohori.cli.credentials import credentials_app
from prohori.cli.decoys import decoys_app
from prohori.cli.demo import demo_command
from prohori.cli.detect import detect_command
from prohori.cli.downloads import downloads_app
from prohori.cli.drill import drill_app
from prohori.cli.enrich import enrich_command
from prohori.cli.exit_codes import ExitCode
from prohori.cli.explain import ask_command, explain_command
from prohori.cli.extensions import extensions_app
from prohori.cli.guard import guard_app
from prohori.cli.help_me import help_me_command
from prohori.cli.incidents import incidents_command
from prohori.cli.intel import intel_app
from prohori.cli.mcp import mcp_app
from prohori.cli.model import model_app
from prohori.cli.neighbours import neighbours_app
from prohori.cli.notify import notify_command
from prohori.cli.parse import parse_command
from prohori.cli.pipeline import pipeline_app
from prohori.cli.pkg import pkg_app
from prohori.cli.policy import policy_app
from prohori.cli.report import report_command
from prohori.cli.respond import respond_app
from prohori.cli.rules import rules_app
from prohori.cli.scan import scan_command
from prohori.cli.score import score_command
from prohori.cli.senses import senses_command
from prohori.cli.service import service_app
from prohori.cli.simulate import simulate_command
from prohori.cli.startup import startup_app
from prohori.cli.story import story_app
from prohori.cli.team import team_app
from prohori.cli.triage import triage_command
from prohori.cli.url import url_app
from prohori.cli.vault import vault_app
from prohori.rules import builtin_rules_dir
from prohori.rules.attack import ATTACK_VERSION
from prohori.version import COPYRIGHT, LICENCE_SUMMARY, __version__

app = typer.Typer(
    name="prohori",
    help="Prohori: from raw logs to detections, enriched incidents and analyst-ready reports.",
    no_args_is_help=True,
    add_completion=False,
    # A crash must never print local variables: they can hold API keys and log content.
    pretty_exceptions_show_locals=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"prohori {__version__}")
        raise typer.Exit


@app.callback()
def root(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Prohori command-line tool."""


@app.command("version")
def version_command() -> None:
    """Show the Prohori version, the ATT&CK release and the built-in rule set."""
    rules = sorted(builtin_rules_dir().glob("*.yml"))
    rule_files = [r for r in rules if not r.name.endswith(".tests.yml")]
    digest = hashlib.sha256()
    for path in rule_files:
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    typer.echo(f"prohori {__version__}")
    typer.echo(f"ATT&CK Enterprise v{ATTACK_VERSION}")
    typer.echo(f"built-in rules: {len(rule_files)} (rule set {digest.hexdigest()[:12]})")
    typer.echo(f"Python {platform.python_version()} on {platform.system()}")
    typer.echo(f"Licence: {LICENCE_SUMMARY}")
    typer.echo(COPYRIGHT)


app.command("parse")(parse_command)
app.command("detect")(detect_command)
app.command("enrich")(enrich_command)
app.command("incidents")(incidents_command)
app.command("report")(report_command)
app.command("explain")(explain_command)
app.command("ask")(ask_command)
app.command("simulate")(simulate_command)
app.command("score")(score_command)
app.command("triage")(triage_command)
app.command("demo")(demo_command)
app.command("notify")(notify_command)
app.command("scan")(scan_command)
app.command("senses")(senses_command)
app.command("check-pc")(check_pc_command)
app.command("help-me")(help_me_command)
app.add_typer(rules_app)
app.add_typer(intel_app)
app.add_typer(pipeline_app)
app.add_typer(policy_app)
app.add_typer(audit_app)
app.add_typer(respond_app)
app.add_typer(service_app)
app.add_typer(checkup_app)
app.add_typer(guard_app)
app.add_typer(mcp_app)
app.add_typer(agents_app)
app.add_typer(drill_app)
app.add_typer(pkg_app)
app.add_typer(model_app)
app.add_typer(extensions_app)
app.add_typer(url_app)
app.add_typer(downloads_app)
app.add_typer(decoys_app)
app.add_typer(vault_app)
app.add_typer(startup_app)
app.add_typer(story_app)
app.add_typer(team_app)
app.add_typer(credentials_app)
app.add_typer(neighbours_app)


#: The optional part of Prohori (its extra) that brings a package.
EXTRAS = {
    "pywintypes": "endpoint",
    "win32api": "endpoint",
    "win32con": "endpoint",
    "win32pipe": "endpoint",
    "win32security": "endpoint",
    "win32ts": "endpoint",
    "psutil": "endpoint",
    "keyring": "endpoint",
    "cryptography": "team",
    "duckdb": "pipeline",
}


def main() -> None:
    """Console-script entry point."""
    # Log content can contain characters the console encoding cannot show; never crash on them.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    try:
        app()
    except ModuleNotFoundError as error:
        extra = EXTRAS.get((error.name or "").partition(".")[0])
        if extra is None:
            raise
        typer.echo(
            f"error: this command needs a part of Prohori that is not installed. Install it with:\n"
            f'  pipx install --force "prohori[{extra}]"     (or: pip install "prohori[{extra}]")',
            err=True,
        )
        raise SystemExit(ExitCode.USAGE) from None
