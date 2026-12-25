# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori respond``: what the response engine did, and undoing it.

``list`` and ``recovery-script`` only read. ``undo`` and ``release`` act on this PC: through the
running service when there is one (it holds the audit log), otherwise through the Windows
backend directly. They are for the owner to run (R12), never for tests, which replace
:func:`make_machine` with ``FakeOS`` and the service connection with a loopback client.
"""

import json
import sys
from importlib import resources
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.audit import (
    AuditError,
    AuditLog,
    KeyStore,
    KeyStoreError,
    verify,
)
from prohori.endpoint.os import OperatingSystem
from prohori.endpoint.response import ResponseEngine, UndoReason, UndoResult, load_journal
from prohori.endpoint.service import Client, ErrorCode, admin
from prohori.endpoint.service.layout import keys_for, lock_for
from prohori.parsers import sanitize

RECOVERY_SCRIPT = "prohori-recover.ps1"

respond_app = typer.Typer(
    name="respond",
    help="See what Prohori did, answer what it asks, undo it, and get the recovery script.",
    no_args_is_help=True,
    add_completion=False,
)


OptionalDirOption = Annotated[
    Path | None,
    typer.Option(
        "--dir",
        envvar="PROHORI_AUDIT_DIR",
        help="The audit folder, when the service is not running (default: PROHORI_AUDIT_DIR).",
        show_default=False,
    ),
]


@respond_app.command("list")
def list_command(
    directory: OptionalDirOption = None,
    show_all: Annotated[
        bool,
        typer.Option("--all", help="Also list actions that were undone, failed or refused."),
    ] = False,
    use_key: Annotated[
        bool,
        typer.Option(
            "--key/--no-key",
            help="Check the log's signatures with the audit key (the service's key file for "
            "the installed log, otherwise the credential store).",
        ),
    ] = True,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """List the actions still in effect (with --all, every action). Asks the running Prohori
    service; without one, or with --dir, it reads the undo journal in the audit folder."""
    if directory is None:
        client = service_cli.connect_service()
        if client is not None:
            _list_from_service(client, show_all=show_all, output=output)
            return
        directory = _installed_folder()
    if not directory.is_dir():
        raise typer.BadParameter(f"not a folder: {directory}", param_hint="--dir")
    key = None
    if use_key:
        try:
            key = keys_for(directory).get()  # read only, as in `prohori audit verify`
        except KeyStoreError:
            key = None
    report = verify(directory, key=key)
    journal = load_journal(directory)
    actions = [a for a in journal.actions.values() if show_all or a.in_effect]
    if output is OutputFormat.JSON:
        problems = [p.message for p in report.problems]
        _echo_json(problems, journal.breaker_tripped, [a.as_dict() for a in actions])
        return
    if not report.ok:
        typer.echo(
            "warning: the audit log is broken, so this list cannot be trusted: "
            f"{sanitize(report.problems[0].message)} (run `prohori audit verify`)",
            err=True,
        )
    _show([a.as_dict() for a in actions], show_all=show_all, limited=journal.breaker_tripped)


def _installed_folder() -> Path:
    """The audit folder of the installed service, for when it does not run."""
    folder = service_cli.data_dir() / "audit"
    try:
        found = folder.is_dir()
    except OSError:
        found = False
    if not found:
        typer.echo(
            f"{service_cli.NOT_RUNNING} There is no audit folder of it that you may read either; "
            "name another one with --dir.",
            err=True,
        )
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    return folder


def _list_from_service(client: Client, *, show_all: bool, output: OutputFormat) -> None:
    status = service_cli.send(client, "status")
    answer = service_cli.send(client, "actions", all=show_all)
    for each in (status, answer):
        if not each.ok:
            typer.echo(f"error: {sanitize(each.message)}", err=True)
            raise typer.Exit(ExitCode.SERVICE_DOWN)
    problems = [str(p) for p in status.result.get("journal_problems") or []]
    limited = bool(status.result.get("breaker_tripped"))
    rows = list(answer.result or [])
    if output is OutputFormat.JSON:
        _echo_json(problems, limited, rows)
        return
    for problem in problems:
        typer.echo(f"warning: audit log problem: {sanitize(problem)}", err=True)
    _show(rows, show_all=show_all, limited=limited)


def _echo_json(problems: list[str], limited: bool, actions: list[dict[str, Any]]) -> None:
    data = {
        "journal_trusted": not problems,
        "problems": problems,
        "breaker_tripped": limited,
        "actions": actions,
    }
    typer.echo(json.dumps(data, indent=2))


def _show(actions: list[dict[str, Any]], *, show_all: bool, limited: bool) -> None:
    if limited:
        typer.echo(
            "Prohori limited itself (too many actions) and asks before acting; "
            "`prohori respond reset-limit` lets it act again.",
            err=True,
        )
    title = "Actions" if show_all else "Actions in effect"
    table = Table(title=f"{title} ({len(actions)})")
    for column in ("id", "action", "state", "target", "rule", "since (UTC)", "expires (UTC)"):
        table.add_column(column, overflow="fold")
    for action in actions:
        table.add_row(
            *(
                Text(sanitize(str(action.get(k) or "")))
                for k in ("id", "action", "state", "target", "rule", "time", "expires")
            )
        )
    Console(highlight=False).print(table)


# ---------------------------------------------------------------------- acting on this PC


class ReadOnlyKeys:
    """The stored audit key, never a new one: undoing must not create a credential entry."""

    def __init__(self, keys: KeyStore) -> None:
        self.keys = keys

    def get(self) -> bytes | None:
        return self.keys.get()

    def get_or_create(self) -> bytes:
        key = self.keys.get()
        if key is None:
            msg = "no audit key was found, so the journal cannot be checked"
            raise KeyStoreError(msg)
        return key


def make_machine() -> OperatingSystem:
    """This PC. Replaced in tests; refused anywhere but on Windows and Linux."""
    if sys.platform == "win32":
        from prohori.endpoint.os.windows import WindowsOS

        return WindowsOS()
    elif sys.platform == "linux":
        from prohori.endpoint.os.linux import LinuxOS

        return LinuxOS()
    elif sys.platform == "darwin":
        from prohori.endpoint.os.macos import MacOS

        return MacOS()
    else:  # every branch written out, so mypy checks each platform without dead code
        typer.echo("error: undoing actions works on Windows, Linux and macOS only", err=True)
        raise typer.Exit(ExitCode.USAGE)


def _engine(directory: Path) -> tuple[AuditLog, ResponseEngine]:
    if not directory.is_dir():
        raise typer.BadParameter(f"not a folder: {directory}", param_hint="--dir")
    machine = make_machine()
    try:
        audit = AuditLog(
            directory,
            clock=machine.now,
            keys=ReadOnlyKeys(keys_for(directory)),
            lock_file=lock_for(directory),
        )
    except (KeyStoreError, AuditError) as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.UNDO_FAILED) from None
    engine = ResponseEngine(machine, audit)
    if engine.journal_problems:
        audit.close()
        typer.echo(
            "error: the audit log does not verify, so Prohori will not act on its journal: "
            f"{sanitize(engine.journal_problems[0])}. Use prohori-recover.ps1 or the manual steps "
            "in docs/ENDPOINT.md#recovery.",
            err=True,
        )
        raise typer.Exit(ExitCode.UNDO_FAILED)
    return audit, engine


def _report(results: list[UndoResult]) -> None:
    for result in results:
        mark = "OK  " if result.ok else "FAIL"
        record = result.record
        typer.echo(
            f"{mark} {record.id} {record.action} {sanitize(record.target)}: "
            f"{sanitize(result.detail)}"
        )
    if any(not r.ok for r in results):
        raise typer.Exit(ExitCode.UNDO_FAILED)


def _through_service(cmd: str, **args: object) -> bool:
    """Ask the running service to do it (it holds the audit log); ``False`` if none runs."""
    client = service_cli.connect_service()
    if client is None:
        return False
    answer = service_cli.send(client, cmd, **args)
    if cmd in _DONE_WORDS and answer.error is ErrorCode.NOT_PERMITTED:
        _behind_the_prompt(cmd, str(args["id"]))
        return True
    if not answer.ok:
        typer.echo(f"error: {sanitize(answer.message)}", err=True)
        if answer.error is ErrorCode.NOT_FOUND:
            raise typer.Exit(ExitCode.USAGE)
        raise typer.Exit(ExitCode.UNDO_FAILED)
    results = list(answer.result or [])
    if not results:
        typer.echo("Nothing is in effect.")
    for item in results:
        mark = "OK  " if item.get("ok") else "FAIL"
        typer.echo(
            f"{mark} {sanitize(str(item.get('id')))} {sanitize(str(item.get('action')))}: "
            f"{sanitize(str(item.get('detail')))}"
        )
    if any(not item.get("ok") for item in results):
        raise typer.Exit(ExitCode.UNDO_FAILED)
    return True


#: What needs administrator rights for one id, and how it is told when it is done.
_DONE_WORDS = {"undo": "was undone", "approve": "was done", "decline": "was declined"}


def _behind_the_prompt(cmd: str, action_id: str) -> None:
    """An ordinary prompt may not do this; ask for administrator rights, for this alone."""
    executable = service_cli.installed_executable()
    code = service_cli.run_admin(executable, admin.admin_arguments(cmd, action_id=action_id))
    if code != admin.AdminExit.OK:
        typer.echo(f"error: {admin.message(code)}", err=True)
        raise typer.Exit(ExitCode.UNDO_FAILED)
    typer.echo(f"OK   {sanitize(action_id)} {_DONE_WORDS[cmd]}")


def _need_dir(directory: Path | None) -> Path:
    if directory is None:
        raise typer.BadParameter(
            "the service is not running; give the audit folder with --dir", param_hint="--dir"
        )
    return directory


@respond_app.command("undo")
def undo_command(
    action_id: Annotated[str, typer.Argument(help="The action id, as `respond list` shows it.")],
    directory: OptionalDirOption = None,
) -> None:
    """Undo one action on this PC (through the service when it runs). Windows asks for
    administrator rights."""
    if _through_service("undo", id=action_id):
        return
    audit, engine = _engine(_need_dir(directory))
    with audit:
        if action_id not in engine.actions:
            raise typer.BadParameter(f"no action {action_id!r} in the journal")
        _report([engine.undo(action_id, UndoReason.USER)])


def _running() -> Client:
    client = service_cli.connect_service()
    if client is None:
        typer.echo(f"error: {service_cli.NOT_RUNNING}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    return client


@respond_app.command("waiting")
def waiting_command(
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """What Prohori wants to do and asks you about (mode `ask`). Answer with `respond approve ID` or
    `respond decline ID`; a question nobody answers is closed after 12 hours."""
    answer = service_cli.send(_running(), "proposals")
    if not answer.ok:
        typer.echo(f"error: {sanitize(answer.message)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_DOWN)
    rows = list(answer.result or [])
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(rows, indent=2))
        return
    if not rows:
        typer.echo("Prohori asks nothing.")
        return
    table = Table(title=f"Prohori asks ({len(rows)})")
    keys = ("id", "action", "target", "title", "rule", "asked", "until")
    for column in ("id", "wants to", "about", "because", "rule", "asked (UTC)", "until (UTC)"):
        table.add_column(column, overflow="fold")
    for row in rows:
        table.add_row(*(Text(sanitize(str(row.get(k) or ""))) for k in keys))
    Console(highlight=False).print(table)
    typer.echo("Yes: prohori respond approve ID    No: prohori respond decline ID")
    typer.echo("After a no, a downloaded or untrusted program may run without a question.")


ProposalArgument = Annotated[
    str, typer.Argument(metavar="ID", help="The id, as `respond waiting` shows it.")
]


@respond_app.command("approve")
def approve_command(proposal_id: ProposalArgument) -> None:
    """Say yes: Prohori does what it asked about. Needs administrator rights; `respond undo` takes
    it back."""
    _running()
    _through_service("approve", id=proposal_id)


@respond_app.command("decline")
def decline_command(proposal_id: ProposalArgument) -> None:
    """Say no: nothing is done, and a downloaded or untrusted program may run from now on without
    a question. Needs administrator rights, so that no program answers for you."""
    _running()
    _through_service("decline", id=proposal_id)


@respond_app.command("reset-limit")
def reset_limit_command() -> None:
    """Let Prohori act by itself again after it limited itself (more than 10 actions in a minute).
    Look at `respond list --all` first: something made it act that often."""
    _simple("reset-limit", "Prohori acts by itself again where your policy says so.")


def _simple(action: str, done: str) -> None:
    _running()
    executable = service_cli.installed_executable()
    code = service_cli.run_admin(executable, admin.admin_arguments(action))
    if code != admin.AdminExit.OK:
        typer.echo(f"error: {admin.message(code)}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED)
    typer.echo(done)


@respond_app.command("release")
def release_command(
    directory: OptionalDirOption = None,
    release_all: Annotated[
        bool, typer.Option("--all", help="Required: undo every action still in effect.")
    ] = False,
) -> None:
    """Undo every action still in effect on this PC (through the service when it runs)."""
    if not release_all:
        raise typer.BadParameter("say --all to undo every action still in effect")
    if _through_service("release_all"):
        return
    audit, engine = _engine(_need_dir(directory))
    with audit:
        results = engine.release_all()
        if not results:
            typer.echo("Nothing is in effect.")
        _report(results)


def recovery_script() -> str:
    """The text of ``prohori-recover.ps1``, which undoes Prohori's actions without Python."""
    package = resources.files("prohori.endpoint.response")
    return (package / RECOVERY_SCRIPT).read_text(encoding="utf-8")


@respond_app.command("recovery-script")
def recovery_script_command(
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write it to this file instead of printing it."),
    ] = None,
) -> None:
    """Print prohori-recover.ps1: plain PowerShell that undoes Prohori's actions without Python."""
    text = recovery_script()
    if output is None:
        typer.echo(text, nl=False)
        return
    if output.exists():
        raise typer.BadParameter(f"{output} exists; choose another name", param_hint="--output")
    output.write_text(text, encoding="utf-8-sig", newline="\r\n")
    typer.echo(f"Wrote {output}. Run it in an administrator PowerShell: powershell -File {output}")
