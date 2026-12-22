# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori agents check``: which AI agents and AI apps are on this PC, what each may do
without asking, which MCP servers they start, and what in that setup is risky (step 51a).

Only reads, as the user who runs it: their own agent settings are what matter. A password or
key found in a file is never printed, only where it is and what kind. Exit 3 when something
needs attention, 0 when nothing does.

``prohori agents fix ID`` (step 51b) makes the fix for one finding, after showing the change
and asking at the terminal; each fix is recorded first, and ``--undo FIX`` takes it back.

``prohori agents sessions`` and ``prohori agents session ID`` (step 54a) tell what the agents
the guard watches did, session by session. They only read. ``prohori agents rollback ID``
(step 54b) undoes one session, after showing what it would do and asking at the terminal.
``prohori agents session ID -f html|pdf`` (step 54c) writes the whole session to a file.
"""

import json
import sqlite3
import sys
import time
from collections.abc import Mapping
from datetime import tzinfo
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated

import typer

from prohori.cli import guard as guard_cli
from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.agents import fixes, inventory
from prohori.endpoint.agents.credentials import KeyringCredentials
from prohori.endpoint.agents.model import FileStatus, Inventory
from prohori.endpoint.audit import read_records
from prohori.endpoint.guard import record as record_module
from prohori.endpoint.guard import registry as registry_module
from prohori.endpoint.guard import sessions as sessions_module
from prohori.endpoint.guard import undo as undo_module
from prohori.endpoint.guard.model import Decision, Verdict
from prohori.endpoint.guard.registry import Registry
from prohori.endpoint.guard.sessionlog import SessionLog
from prohori.endpoint.guard.snapshot import Outcome, SnapshotStore
from prohori.endpoint.guard.staging import Store
from prohori.endpoint.os.windows import Completed
from prohori.parsers import sanitize

if TYPE_CHECKING:
    from prohori.llm.explain import Explanation

agents_app = typer.Typer(
    name="agents",
    help="Check the AI agents and AI apps on this PC: what they may do and what is risky.",
    add_completion=False,
    no_args_is_help=True,
)


def _echo(found: Inventory, *, details: bool) -> None:
    if not found.agents:
        typer.echo("No AI agents or AI apps found in the places Prohori knows.")
    else:
        typer.echo("AI agents and AI apps found")
    for agent in found.agents:
        checked = sum(f.status is FileStatus.CHECKED for f in agent.files)
        servers = len(agent.servers)
        extra = f", {servers} MCP server{'s' * (servers != 1)}" if servers else ""
        typer.echo(f"  {agent.name}: {checked} settings file{'s' * (checked != 1)} read{extra}")
        if details:
            for evidence in agent.evidence:
                typer.echo(f"      found: {sanitize(evidence)}")
            for server in agent.servers:
                how = server.command or server.transport
                proxy = ", behind Prohori's proxy" if server.wrapped else ""
                typer.echo(f"      MCP {sanitize(server.name)}: {sanitize(how)}{proxy}")
        for file in agent.files:
            if file.status is FileStatus.NOT_CHECKED:
                typer.echo(f"      not checked: {sanitize(file.path)} ({sanitize(file.reason)})")
    for what in found.not_checked:
        typer.echo(f"  Not checked: {sanitize(what)}")
    ordered = found.ordered()
    if not ordered:
        typer.echo("\nNothing needs attention.")
    else:
        typer.echo("\nWhat needs attention (most important first)")
        for number, f in enumerate(ordered, 1):
            typer.echo(f"{number:>3}. [{f.risk.value}] {f.title}")
            place = f"{sanitize(f.path)}" + (f" -> {sanitize(f.where)}" if f.where else "")
            if f.path or f.where:
                typer.echo(f"     Where: {place}")
            if f.detail:
                typer.echo(f"     Set to: {sanitize(f.detail)}")
            typer.echo(f"     Why it matters: {f.why}")
            typer.echo(f"     What to do: {f.fix}")
            if f.fix_kind:
                typer.echo(f"     Prohori can fix it: prohori agents fix {f.id}")
            elif f.command:
                typer.echo(f"     Prohori can help: {sanitize(f.command)}")
    counts = {r: sum(f.risk.value == r for f in ordered) for r in ("high", "medium", "low")}
    typer.echo(
        f"\nSummary: {len(found.agents)} agent(s), {len(ordered)} finding(s) "
        f"({counts['high']} high, {counts['medium']} medium, {counts['low']} low)."
    )
    typer.echo("Prohori changed nothing; the check only reads. Secrets are never shown.")


@agents_app.command("check")
def check_command(
    project: Annotated[
        list[str] | None,
        typer.Option(
            "--project",
            "-p",
            help="Also check this project folder (repeatable). The current folder and the "
            "projects Claude Code knows are always checked.",
        ),
    ] = None,
    details: Annotated[
        bool, typer.Option("--details", help="Also list each agent's MCP servers and evidence.")
    ] = False,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """Check the AI agents and AI apps on this PC: settings that skip approval, MCP servers
    from unpinned packages, keys in plain text, missing Prohori protection, model servers open
    to the network, and agent files other users may change. Read-only."""
    found = inventory.check(inventory.Places.here(project or ()))
    if output is OutputFormat.JSON:
        typer.echo(json.dumps(found.as_dict(), indent=2))
    else:
        _echo(found, details=details)
    if found.findings:
        raise typer.Exit(ExitCode.ALERTS_FOUND)


ProjectOption = Annotated[
    list[str] | None,
    typer.Option("--project", "-p", help="Also check this project folder (repeatable)."),
]


def make_fixer() -> fixes.Fixer:
    """The fixer for this PC (replaced in tests)."""
    from prohori.endpoint.os.windows import WindowsOS

    registry = _user_registry()
    env_changed = _broadcast_environment if registry is not None else _no_broadcast
    return fixes.Fixer(
        WindowsOS(runner=_no_runner, processes=object(), registry=_NoRegistry(), lock=_no_lock),
        root=fixes.default_root(),
        python=sys.executable,
        hook_settings=guard_cli.hook_settings(sys.executable),
        registry=registry,
        credential_store=KeyringCredentials(),
        env_changed=env_changed,
    )


def _user_registry() -> Registry | None:
    """The real registry on Windows; ``None`` elsewhere (no environment fixes there)."""
    from prohori.endpoint.guard.registry import WinRegistry

    try:
        return WinRegistry()
    except ImportError:  # no winreg: not Windows
        return None


def _no_runner(args: list[str], *, env: Mapping[str, str] | None = None) -> Completed:
    msg = f"agents fix runs no programs ({args[:1]}, {bool(env)})"
    raise RuntimeError(msg)


def _no_lock() -> None:
    return None


class _NoRegistry:
    """The fixes change the registry through :class:`~prohori.endpoint.guard.registry.Registry`
    (typed values), never through the response engine's string-only one."""

    def _refuse(self) -> None:
        msg = "agents fix does not use this registry"
        raise RuntimeError(msg)

    def read(self, path: str) -> str | None:
        self._refuse()
        return path

    def write(self, path: str, data: str) -> None:
        self._refuse()

    def delete(self, path: str) -> None:
        self._refuse()

    def values(self, key: str) -> list[tuple[str, str]]:
        self._refuse()
        return [(key, key)]


def _no_broadcast() -> None:
    return None


def _broadcast_environment() -> None:
    """Tell running programs that the environment changed (new ones read it anyway)."""
    try:
        import ctypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)  # type: ignore[attr-defined,unused-ignore]
        result = ctypes.c_ulong()
        user32.SendMessageTimeoutW(
            0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result)
        )
    except (AttributeError, OSError):
        return


def _list_fixes(fixer: fixes.Fixer, output: OutputFormat) -> None:
    found = fixer.fixes()
    if output is OutputFormat.JSON:
        typer.echo(json.dumps({"fixes": [f.as_dict() for f in found]}, indent=2))
        return
    if not found:
        typer.echo("Prohori has made no fixes to AI agent settings.")
        return
    for f in found:
        kind = f.action.removeprefix("agents.")
        typer.echo(f"  {f.id}  {kind:<9} {f.state.value:<8} {f.time[:19]}  {sanitize(f.target)}")
    typer.echo("Undo one with `prohori agents fix --undo ID`.")


@agents_app.command("fix")
def fix_command(
    finding_id: Annotated[
        str | None, typer.Argument(help="The finding to fix, as `prohori agents check` shows it.")
    ] = None,
    undo: Annotated[
        str | None, typer.Option("--undo", help="Take back the fix with this id (see --list).")
    ] = None,
    list_fixes: Annotated[
        bool, typer.Option("--list", help="List the fixes Prohori made and whether they hold.")
    ] = False,
    version: Annotated[
        str | None,
        typer.Option("--version", help="The exact version to pin a package at (fix pin)."),
    ] = None,
    project: ProjectOption = None,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format (for --list).")
    ] = OutputFormat.TABLE,
) -> None:
    """Fix one finding of `prohori agents check`, or undo a fix. The change is shown and you
    are asked at the terminal; it is recorded before it is made, so `--undo` can take it back.
    Fixes: add Prohori's hook to Claude Code, run MCP servers behind Prohori's proxy, pin an MCP
    package's version, make Ollama listen on this PC only, move an MCP server's key into Windows
    Credential Manager."""
    fixer = make_fixer()
    if list_fixes or (finding_id is None and undo is None):
        _list_fixes(fixer, output)
        return
    if undo is not None:
        record = fixer.journal().actions.get(undo)
        if record is not None:
            typer.echo(
                f"This takes back fix {undo} ({record.action.removeprefix('agents.')}) "
                f"to {sanitize(record.target)}."
            )
        if not guard_cli._confirm("Undo it?"):
            typer.echo("Nothing changed.")
            raise typer.Exit(ExitCode.GUARD_REFUSED)
        try:
            typer.echo(sanitize(fixer.undo(undo)))
        except fixes.FixError as error:
            typer.echo(f"error: {sanitize(str(error))}", err=True)
            raise typer.Exit(ExitCode.UNDO_FAILED) from None
        return
    places = inventory.Places.here(project or ())
    found = inventory.check(places)
    finding = next((f for f in found.findings if f.id == finding_id), None)
    if finding is None:
        typer.echo(
            f"error: no finding {finding_id!r} now; run `prohori agents check` for the ids",
            err=True,
        )
        raise typer.Exit(ExitCode.USAGE)
    try:
        plan = fixer.plan(finding, places, version)
    except fixes.FixError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    typer.echo(f"{finding.title}")
    typer.echo(f"Prohori would change {sanitize(plan.target)}:")
    for line in plan.lines:
        typer.echo(f"  - {sanitize(line)}")
    typer.echo("The change is recorded first and can be undone.")
    if not guard_cli._confirm("Make this change?"):
        typer.echo("Nothing changed.")
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    try:
        action_id = fixer.apply(plan)
    except fixes.FixError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.SERVICE_FAILED) from None
    typer.echo(f"Done (fix {action_id}). To take it back: prohori agents fix --undo {action_id}")
    if plan.after:
        typer.echo(plan.after)


# ---------------------------------------------------------------- sessions (step 54a)


class SessionFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    HTML = "html"
    PDF = "pdf"

    @property
    def export(self) -> bool:
        return self in (SessionFormat.HTML, SessionFormat.PDF)


#: Steps shown at a time by ``prohori agents session``.
PAGE_STEPS = 50

AuditOption = Annotated[
    Path | None,
    typer.Option(
        "--dir",
        envvar="PROHORI_AUDIT_DIR",
        help="Also read this audit folder, and link each step to its signed record.",
        show_default=False,
    ),
]


def _sessions(audit: Path | None) -> list[sessions_module.Session]:
    if audit is not None and not audit.is_dir():
        raise typer.BadParameter(f"not a folder: {audit}", param_hint="--dir")
    try:
        rows = SessionLog().rows()
    except (sqlite3.Error, OSError) as error:
        typer.echo(
            f"warning: the session log cannot be read ({error}); showing what the snapshots hold",
            err=True,
        )
        rows = []
    try:
        records = None if audit is None else read_records(audit)
    except OSError as error:
        typer.echo(f"error: cannot read the audit log ({error})", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    return sessions_module.build(rows, SnapshotStore().snapshots(), Store().stagings(), records)


@agents_app.command("sessions")
def sessions_command(
    limit: Annotated[
        int, typer.Option("--limit", "-n", min=1, help="Show this many, the latest first.")
    ] = 20,
    audit: AuditOption = None,
    output: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.TABLE,
) -> None:
    """List the AI agent sessions Prohori's guard saw: when, in which project, and how many files
    they changed, commands they ran, and actions were refused or staged. Read-only."""
    found = _sessions(audit)
    shown = found[:limit]
    if output is OutputFormat.JSON:
        rows = [sessions_module.as_dict(s, steps=False) for s in shown]
        typer.echo(json.dumps(rows, indent=2))
        return
    if not found:
        typer.echo("No agent sessions recorded. Prohori sees the agents that use its guard hook.")
        return
    for session in shown:
        typer.echo(sanitize(sessions_module.headline(session)))
        typer.echo(f"    prohori agents session {sanitize(session.id)}")
    if len(found) > limit:
        typer.echo(f"{len(found) - limit} older session(s) not shown (--limit).")


@agents_app.command("session")
def session_command(
    session_id: Annotated[
        str, typer.Argument(metavar="ID", help="The session, or the start of its id.")
    ],
    page: Annotated[
        int, typer.Option("--page", min=1, help=f"Which {PAGE_STEPS} steps to show.")
    ] = 1,
    every_file: Annotated[
        bool, typer.Option("--files", help="List every changed file, however many there are.")
    ] = False,
    audit: AuditOption = None,
    output_format: Annotated[
        SessionFormat,
        typer.Option(
            "--format",
            "-f",
            help="table, json, html (one self-contained file) or pdf (the pdf extra).",
        ),
    ] = SessionFormat.TABLE,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o", help="With -f html or pdf: write to this new file (default: stdout)."
        ),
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
    """Tell what one agent session did: the files it changed, the hosts it named, and every
    command and change in order, with the guard's answer and how to put it back. With -f html or
    pdf, the whole session as a file to keep or show. Changes nothing the session touched."""
    _check_export(output_format, output, page)
    try:
        session = sessions_module.find(_sessions(audit), session_id)
    except sessions_module.SessionError as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    written = _model_summary(session) if summary else None
    if output_format.export:
        _export(session, output_format, output, written)
        return
    if output_format is SessionFormat.JSON:
        data = sessions_module.as_dict(session)
        if summary:
            data["model_summary"] = (
                {"text": written.text, "model": written.model} if written else None
            )
        typer.echo(json.dumps(data, indent=2))
        return
    pages = (len(session.steps) + PAGE_STEPS - 1) // PAGE_STEPS
    if page > pages:
        raise typer.BadParameter(f"there are {pages} page(s)", param_hint="--page")
    for line in session_lines(session, page=page, every_file=every_file):
        typer.echo(sanitize(line))
    if written is not None:
        typer.echo(f"\nSummary by {sanitize(str(written.model))}, on this PC (it can be wrong)")
        typer.echo(sanitize(written.text))


def _check_export(fmt: SessionFormat, output: Path | None, page: int) -> None:
    """Refuse options that cannot work, before anything is read."""
    if not fmt.export:
        if output is not None:
            raise typer.BadParameter("needs --format html or pdf", param_hint="--output")
        return
    from prohori.cli import report
    from prohori.reports import ReportFormat

    if page != 1:
        raise typer.BadParameter("an export has every step", param_hint="--page")
    if output is not None:
        report._check_output(output, "-")
    report.check_format(ReportFormat(fmt.value))
    report.refuse_binary_terminal(ReportFormat(fmt.value), output)


def _export(
    session: sessions_module.Session,
    fmt: SessionFormat,
    output: Path | None,
    written: "Explanation | None",
) -> None:
    from prohori.reports import session as report

    model_summary = (written.text, str(written.model)) if written else None
    view = report.build_view(session, exported=time.time(), model_summary=model_summary)
    data = report.render_pdf(view) if fmt is SessionFormat.PDF else report.render_html(view)
    if output is None:
        # Bytes, not text: the console code page could not encode every character.
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    try:
        with output.open("xb") as file:
            file.write(data)
    except FileExistsError:
        msg = f"{output} exists; choose another name"
        raise typer.BadParameter(msg, param_hint="--output") from None
    except OSError as error:
        msg = f"cannot write {output}: {error.strerror or error}"
        raise typer.BadParameter(msg, param_hint="--output") from None
    typer.echo(f"wrote {output}. It shows file names and commands: read it before you share it.")


def _model_summary(session: sessions_module.Session) -> "Explanation | None":
    """A paragraph from the model on this PC; ``None``, saying why, when there is none."""
    from prohori.enrich.cache import EnrichmentCache
    from prohori.enrich.config import ConfigError, EnrichSettings
    from prohori.enrich.ratelimit import DailyBudget
    from prohori.llm.provider import ProviderError
    from prohori.llm.session import local_provider, summarise
    from prohori.llm.settings import LLMSettings

    try:
        settings = LLMSettings.load()
        cache = EnrichSettings.load().cache_path
        provider = local_provider(settings)
    except ConfigError as error:
        raise typer.BadParameter(str(error)) from None
    except ProviderError as error:
        typer.echo(f"No summary by a model: {sanitize(str(error))}.", err=True)
        return None
    typer.echo(f"Asking {settings.model} on this PC; nothing leaves it.", err=True)
    found = summarise(
        session,
        provider,
        budget=DailyBudget(f"llm:{provider.name}", settings.daily_requests, EnrichmentCache(cache)),
        max_input_tokens=settings.max_input_tokens,
        max_output_tokens=settings.max_output_tokens,
    )
    if not found.text:
        typer.echo(f"No summary by a model: {sanitize(str(found.reason))}.", err=True)
        return None
    return found


def session_lines(
    session: sessions_module.Session,
    *,
    page: int = 1,
    every_file: bool = False,
    zone: tzinfo | None = None,
) -> list[str]:
    """The timeline as text; ``zone`` is this PC's unless given."""
    lines = [sessions_module.headline(session, zone), f"Session {session.id}"]
    if session.project:
        lines.append(f"Project folder: {session.project}")
    if not session.one_session:
        lines.append(sessions_module.SEVERAL)
    files = sessions_module.file_lines(session, every=every_file)
    if files:
        lines += ["", "Files changed", *(f"  {line}" for line in files)]
    hosts = session.hosts()
    if hosts:
        lines += ["", "Network: hosts its commands named"]
        lines += [f"  {host}: {n} call{'s' * (n != 1)}" for host, n in sorted(hosts.items())]
    first = (page - 1) * PAGE_STEPS
    steps = session.steps[first : first + PAGE_STEPS]
    total = len(session.steps)
    where = f" ({first + 1} to {first + len(steps)} of {total})" if total > PAGE_STEPS else ""
    lines += ["", f"What happened{where}"]
    day = ""
    for step in steps:
        today = sessions_module.clock(step.at, zone, "%Y-%m-%d")
        if today != day:
            day = today
            lines.append(f"  {day}")
        moment = sessions_module.clock(step.at, zone, "%H:%M:%S")
        text = sessions_module.step_line(step, session.project)
        lines.append(f"  {moment}  {step.outcome:<12}  {text}")
        lines += [f"{'':26}{note}" for note in sessions_module.step_notes(step)]
    if first + len(steps) < total:
        lines.append(f"More: --page {page + 1}")
    undo = sessions_module.undo_command(session)
    if undo:
        lines += ["", f"Undo all of it: {undo}"]
    notes = sessions_module.audit_notes(session)
    return [*lines, "", *notes] if notes else lines


# ---------------------------------------------------------------- rolling a session back (54b)

#: A session active this recently may still be running.
STILL_ACTIVE_SECONDS = 300
#: Targets listed one by one before the question.
MAX_LISTED = 50


def _listed(title: str, lines: list[str]) -> None:
    if not lines:
        return
    typer.echo(f"\n{title}")
    for line in lines[:MAX_LISTED]:
        typer.echo(f"  {sanitize(line)}")
    if len(lines) > MAX_LISTED:
        typer.echo(f"  and {len(lines) - MAX_LISTED} more")


def _show_plan(todo: undo_module.Plan) -> None:
    _listed(
        "Prohori would put these back",
        [f"{m.target}: move back from the staging folder" for m in todo.moves]
        + [f"{folder}: make the empty folder again" for folder in todo.bare]
        + [f"{o.target}: {o.words}" for o in todo.ops]
        + [f"{folder}: remove the folder (the session made it)" for folder in todo.made],
    )
    if todo.already:
        typer.echo(f"\n{todo.already} other(s) are already as they were before the session.")
    _listed("Left as they are", [f"{x.target}: {x.why}" for x in todo.left])
    if any(x.why in (undo_module.CHANGED, undo_module.UNKNOWN) for x in todo.left):
        typer.echo(
            "  To put one of these back anyway, see its steps in the session and use "
            "`prohori guard rollback SNAPSHOT --force`."
        )
    _listed("Prohori cannot undo these; check them yourself", todo.by_hand)


def _show_outcomes(outcomes: list[Outcome]) -> None:
    for outcome in outcomes:
        detail = f": {sanitize(outcome.detail)}" if outcome.detail else ""
        typer.echo(f"{outcome.result:10} {outcome.kind:11} {sanitize(outcome.target)}{detail}")


@agents_app.command("rollback")
def rollback_command(
    session_id: Annotated[
        str, typer.Argument(metavar="ID", help="The session, or the start of its id.")
    ],
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Only show what would be put back.")
    ] = False,
) -> None:
    """Undo one agent session: put back the files, registry keys, environment variables, git state
    and staged deletes it changed. What anything else changed since is left alone and listed, never
    overwritten. Shows everything first and asks at your terminal; the rollback itself can be
    undone. Exit code 0: everything Prohori could plan was put back; 1: something was left; 4:
    you did not confirm."""
    snapshots = SnapshotStore(registry=registry_module.system_registry())
    store = Store()
    try:
        session = sessions_module.find(_sessions(None), session_id)
        todo = undo_module.plan(session, snapshots, store.stagings())
    except (sessions_module.SessionError, undo_module.UndoError) as error:
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    typer.echo(sanitize(sessions_module.headline(session)))
    _show_plan(todo)
    if todo.empty:
        typer.echo("\nNothing to put back.")
        raise typer.Exit(ExitCode.UNDO_FAILED if todo.left else ExitCode.OK)
    if dry_run:
        typer.echo("\nNothing changed (--dry-run).")
        return
    if time.time() - session.end < STILL_ACTIVE_SECONDS:
        typer.echo("\nThis session was active a moment ago: stop the agent first.")
    if not guard_cli._confirm(f"\nPut back {todo.count} item(s)?"):
        typer.echo("Nothing changed.")
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    try:
        done = undo_module.apply(todo, snapshots, store)
    except undo_module.UndoError as error:
        _show_outcomes(error.done)
        typer.echo(f"error: {sanitize(str(error))}", err=True)
        raise typer.Exit(ExitCode.UNDO_FAILED) from None
    _show_outcomes(done.outcomes)
    if done.undo is not None:
        typer.echo(f"To undo this rollback: prohori guard rollback {done.undo.id}")
    _record_rollback(session, done)
    raise typer.Exit(ExitCode.OK if done.complete and not todo.left else ExitCode.UNDO_FAILED)


def _record_rollback(session: sessions_module.Session, done: undo_module.Result) -> None:
    """Tell the service, when it runs, so its signed audit log has the rollback too."""
    record_module.send(
        record_module.build(
            session=session.id,
            tool=sessions_module.ROLLBACK_TOOL,
            decision=Decision(Verdict.ALLOW, (), changes=True),
            cwd=str(Path.cwd()),
            command=None,
            programs=[],
            snapshot=done.undo,
        )
    )
