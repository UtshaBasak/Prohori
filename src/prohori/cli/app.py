# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Root Typer application. Feature commands are named here and loaded when they are called."""

import hashlib
import io
import os
import platform
import sys
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.lazy import lazy_group
from prohori.version import COPYRIGHT, LICENCE_SUMMARY, __version__

#: Every command but ``version``, in the order ``--help`` shows, and where it is.
PLACES = {
    "parse": "prohori.cli.parse:parse_command",
    "detect": "prohori.cli.detect:detect_command",
    "enrich": "prohori.cli.enrich:enrich_command",
    "incidents": "prohori.cli.incidents:incidents_command",
    "report": "prohori.cli.report:report_command",
    "explain": "prohori.cli.explain:explain_command",
    "ask": "prohori.cli.explain:ask_command",
    "simulate": "prohori.cli.simulate:simulate_command",
    "score": "prohori.cli.score:score_command",
    "triage": "prohori.cli.triage:triage_command",
    "demo": "prohori.cli.demo:demo_command",
    "notify": "prohori.cli.notify:notify_command",
    "ui": "prohori.cli.ui:ui_command",
    "learn": "prohori.cli.learn:learn_app",
    "scan": "prohori.cli.scan:scan_command",
    "summary": "prohori.cli.summary:summary_command",
    "senses": "prohori.cli.senses:senses_command",
    "check-pc": "prohori.cli.check_pc:check_pc_command",
    "help-me": "prohori.cli.help_me:help_me_command",
    "rules": "prohori.cli.rules:rules_app",
    "intel": "prohori.cli.intel:intel_app",
    "pipeline": "prohori.cli.pipeline:pipeline_app",
    "policy": "prohori.cli.policy:policy_app",
    "audit": "prohori.cli.audit:audit_app",
    "respond": "prohori.cli.respond:respond_app",
    "service": "prohori.cli.service:service_app",
    "checkup": "prohori.cli.checkup:checkup_app",
    "guard": "prohori.cli.guard:guard_app",
    "mcp": "prohori.cli.mcp:mcp_app",
    "agents": "prohori.cli.agents:agents_app",
    "drill": "prohori.cli.drill:drill_app",
    "pkg": "prohori.cli.pkg:pkg_app",
    "model": "prohori.cli.model:model_app",
    "extensions": "prohori.cli.extensions:extensions_app",
    "url": "prohori.cli.url:url_app",
    "file": "prohori.cli.file:file_app",
    "mail": "prohori.cli.mail:mail_app",
    "secrets": "prohori.cli.secrets:secrets_app",
    "outdated": "prohori.cli.outdated:outdated_command",
    "password": "prohori.cli.password:password_app",
    "downloads": "prohori.cli.downloads:downloads_app",
    "decoys": "prohori.cli.decoys:decoys_app",
    "vault": "prohori.cli.vault:vault_app",
    "startup": "prohori.cli.startup:startup_app",
    "story": "prohori.cli.story:story_app",
    "team": "prohori.cli.team:team_app",
    "credentials": "prohori.cli.credentials:credentials_app",
    "neighbours": "prohori.cli.neighbours:neighbours_app",
    "connections": "prohori.cli.connections:connections_command",
    "router": "prohori.cli.router:router_command",
}

app = typer.Typer(
    name="prohori",
    cls=lazy_group(PLACES),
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
    from prohori.rules import builtin_rules_dir
    from prohori.rules.attack import ATTACK_VERSION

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
    "starlette": "ui",
    "uvicorn": "ui",
}


def _nobody_reads() -> bool:
    """Whether the program this one's output goes to has stopped reading."""
    try:
        sys.stdout.flush()
    except OSError:
        return True
    return False


def main() -> None:
    """Console-script entry point."""
    # Log content can contain characters the console encoding cannot show; never crash on them.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    try:
        Path.cwd()
    except OSError:  # a folder this user may not read: rich would end here
        os.chdir(Path(sys.executable).anchor)
    try:
        # On Windows the arguments are expanded as a Unix shell would have done; a path the
        # guard hands to "guard rm --literal" is a name already, and app/[id] is not app/i.
        app(windows_expand_args=sys.argv[1:4] != ["guard", "rm", "--literal"])
    except OSError:
        if not _nobody_reads():
            raise
        # "prohori ... | head": Linux ends such a program quietly, Windows reports an odd error.
        sys.stdout = Path(os.devnull).open("w", encoding="utf-8")  # noqa: SIM115 - until the end
        raise SystemExit(1) from None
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
