# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori guard``: the AI-agent guard (step 48).

- ``check COMMAND`` shows what the guard decides about a command line, as the hook would.
- ``hook-config`` prints the settings that wire the hook into Claude Code; it writes nothing.
- ``exec -- COMMAND`` runs a command for an agent without hooks, under the same decision: a
  refusal stops it, a question is asked at your terminal, a delete it asks about is staged.
- ``rm`` stages a delete (what the hook rewrites a delete to); ``staged``, ``restore`` and
  ``purge`` manage the staging folder.
- ``status`` and ``resume`` show and end the velocity breaker's pauses.
- ``integrity`` lists the agent's instruction, memory and settings files against their approved
  copies; ``--accept`` approves them (at a terminal), ``--restore PATH`` puts one back (49c).
- ``snapshots``, ``show ID`` and ``rollback ID`` list the copies taken before agent changes,
  compare one with how things are now, and put it back (step 49a).
- ``destinations`` lists the hosts agents' commands connected to, per session, from the audit
  log (step 53a).

What only the user may do (``resume``, ``purge``, approving in ``exec``) is asked at a terminal:
an answer piped in, as a program would send, is not accepted.
"""

import json
import shlex
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.cli.terminal import asks_somebody
from prohori.endpoint.audit import read_records
from prohori.endpoint.content import hook as content_hook
from prohori.endpoint.guard import (
    Decision,
    Environment,
    Shell,
    Verdict,
    adapters,
    agentfiles,
    check_command,
    dlp,
    gshell,
    network,
    packages,
)
from prohori.endpoint.guard import registry as registry_module
from prohori.endpoint.guard import staging as staging_module
from prohori.endpoint.guard.classify import classify
from prohori.endpoint.guard.decide import FileCounter, check_commands
from prohori.endpoint.guard.destinations import allowed as host_allowed
from prohori.endpoint.guard.hook import POLICY_FILE, breaker_for, git_top, installed_settings
from prohori.endpoint.guard.model import combine
from prohori.endpoint.guard.settings import GuardSettings
from prohori.endpoint.guard.shell import Command, parse
from prohori.endpoint.guard.snapshot import Limits, SnapshotError, SnapshotStore, sha256_bytes
from prohori.endpoint.guard.staging import Staging, StagingError, Store
from prohori.endpoint.guard.state import BreakerBusyError, BreakerResetError
from prohori.endpoint.guard.touches import Touch, TouchKind
from prohori.ownprogram import own_interpreter
from prohori.parsers import sanitize

guard_app = typer.Typer(
    name="guard",
    help="Check what an AI agent wants to do: allow, ask you, or refuse; undo its deletes.",
    no_args_is_help=True,
    add_completion=False,
)

_SAYS = {
    Verdict.ALLOW: "allow: no objection (the agent's own permission rules still apply)",
    Verdict.ASK: "ask: you would be asked first",
    Verdict.DENY: "deny: refused",
}

FormatOption = Annotated[OutputFormat, typer.Option("--format", "-f", help="Output format.")]
ShellOption = Annotated[
    Shell | None,
    typer.Option(
        "--shell", "-s", help="The shell it runs in (default: PowerShell on Windows, else bash)."
    ),
]
CwdOption = Annotated[
    Path | None, typer.Option("--cwd", help="The agent's working folder (default: here).")
]


def _default_shell() -> Shell:
    return Shell.POWERSHELL if sys.platform == "win32" else Shell.BASH


def _settings(policy: Path | None = None) -> GuardSettings:
    if policy is not None and not policy.is_file():
        raise typer.BadParameter(f"not found: {policy}", param_hint="--policy")
    return installed_settings(policy) if policy else installed_settings()


def _with_secrets(
    text: str, shell: Shell, env: Environment, decision: Decision, settings: GuardSettings
) -> Decision:
    """The decision with the secret checks added (as the hook adds them)."""
    found = dlp.check_command(text, shell, env, decision, settings.secret_allow_paths)
    return combine([*decision.findings, *found], decision.changes) if found else decision


def _with_network(
    commands: list[Command], decision: Decision, settings: GuardSettings, agent: str = ""
) -> tuple[Decision, list[str]]:
    """The decision with the network mode's findings and those about packages added, and the
    hosts reached."""
    read = classify(commands)
    reached = network.judge(read.destinations, settings, agent)
    found = [*reached.findings, *packages.judge(read.installs, settings)]
    if found:
        decision = combine([*decision.findings, *found], decision.changes)
    return decision, reached.hosts


def _counter(settings: GuardSettings) -> FileCounter:
    limit = settings.bulk_delete_files
    return FileCounter(limit, lambda path: staging_module.count_files(path, limit))


def at_terminal() -> bool:
    """Whether a person can answer here: standard input and error are a terminal."""
    return asks_somebody() and sys.stderr.isatty()


def _confirm(question: str) -> bool:
    if not at_terminal():
        typer.echo(
            "this needs your answer at a terminal (PowerShell, cmd, Windows Terminal or the VS "
            "Code terminal; on Windows, Git Bash's own window does not count as one); an answer "
            "piped in is not accepted",
            err=True,
        )
        return False
    return typer.confirm(question, default=False, err=True)


# ---------------------------------------------------------------- check and hook-config


@guard_app.command("check")
def check_cmd(
    command: Annotated[
        list[str],
        typer.Argument(metavar="COMMAND...", help="The command line, as the agent would run it."),
    ],
    shell: ShellOption = None,
    cwd: CwdOption = None,
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help=f"Use this policy's guard settings (default: {POLICY_FILE}, if it exists).",
        ),
    ] = None,
    agent: Annotated[
        str,
        typer.Option(
            "--agent",
            help="The agent whose network mode applies (claude-code, cursor, gemini, codex, "
            "cline; default: the policy's general mode).",
        ),
    ] = "",
    project: Annotated[
        Path | None,
        typer.Option(
            "--project",
            help="The agent's project folder: writes outside it are asked about (default: none).",
        ),
    ] = None,
    output_format: FormatOption = OutputFormat.TABLE,
) -> None:
    """Show the guard's decision for COMMAND. Exit code 0: no objection; 3: ask or deny.

    Quote the command so your own shell passes it unchanged, for example
    ``prohori guard check --shell bash 'rm -rf ~/Documents'``. Recursive deletes are checked
    against the files on this PC, as the hook does.
    """
    settings = _settings(policy)
    env = Environment.from_os(
        cwd=str(cwd) if cwd else None,
        extra_protected=settings.extra_protected,
        project=str(project) if project else "",
        boundary=settings.boundary_mode,
        boundary_allow=settings.boundary_allow,
    )
    chosen = shell or _default_shell()
    text = " ".join(command)
    decision = check_command(text, chosen, env, _counter(settings))
    decision = _with_secrets(text, chosen, env, decision, settings)
    decision, hosts = _with_network(parse(text, chosen), decision, settings, agent)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps({**_as_json(decision, chosen), "hosts": hosts}, indent=2))
    else:
        _print(decision)
        if hosts:
            typer.echo(f"connects to: {sanitize(', '.join(hosts))}")
    raise typer.Exit(ExitCode.OK if decision.verdict is Verdict.ALLOW else ExitCode.ALERTS_FOUND)


def _as_json(decision: Decision, shell: Shell) -> dict[str, object]:
    return {
        "shell": shell.value,
        "verdict": decision.verdict.value,
        "reason": decision.reason,
        "findings": [
            {"check": f.check.value, "verdict": f.verdict.value, "reason": f.reason}
            for f in decision.findings
        ],
    }


def _print(decision: Decision) -> None:
    typer.echo(_SAYS[decision.verdict])
    for finding in decision.findings:
        typer.echo(
            f"  {finding.verdict.value:5}  {finding.check.value:17} {sanitize(finding.reason)}"
        )


#: The tools the guard has an opinion on; other calls (MCP, web search) do not start it.
HOOK_MATCHER = "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|Glob|WebFetch"


def hook_settings(python: str) -> dict[str, object]:
    """The Claude Code settings that run the guard before the tools it checks.

    ``args`` makes Claude Code start Python directly, with no shell, so the same settings work
    with Git Bash, PowerShell or neither, and a path with spaces needs no quoting. ``-P`` keeps
    Python from looking for its modules in the current folder: that is the project, where the agent
    may write, and a file there would stand in for the guard.
    ``onFailure: block`` stops the call if the hook cannot start, fails or times out, so a
    broken guard does not let actions through. After a fetch, a search, a shell command or an
    MCP tool, a second hook reads the result for hidden instructions and warns (step 50a); it
    also notes, after commands and file changes, that they ran or failed (step 54a). It never
    stops a call.
    """
    afterwards = {
        "type": "command",
        "command": python,
        "args": ["-P", "-m", "prohori.endpoint.content.hook"],
        "timeout": 30,
    }
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": HOOK_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": python,
                            "args": ["-P", "-m", "prohori.endpoint.guard.hook"],
                            "timeout": 30,
                            "onFailure": "block",
                        }
                    ],
                }
            ],
            "PostToolUse": [{"matcher": content_hook.AFTER_MATCHER, "hooks": [afterwards]}],
            "PostToolUseFailure": [
                {"matcher": content_hook.FAILURE_MATCHER, "hooks": [afterwards]}
            ],
        }
    }


@guard_app.command("hook-config")
def hook_config_cmd(
    agent: Annotated[
        str,
        typer.Option(
            "--agent",
            help="The agent: claude (Claude Code, the default), cursor, gemini, codex or cline.",
        ),
    ] = "claude",
) -> None:
    """Print the settings that add the guard's hook to an AI agent (nothing is written).

    For Claude Code, merge the printed "hooks" into ~/.claude/settings.json (every project) or
    a project's .claude/settings.json; for the others, where it goes is printed to standard
    error. The command uses this Python, so Prohori must stay installed there.
    """
    if agent.lower() == "claude":
        typer.echo(json.dumps(hook_settings(own_interpreter()), indent=2))
        return
    which = adapters.agent_named(agent)
    if which is None:
        raise typer.BadParameter("use claude, cursor, gemini, codex or cline", param_hint="--agent")
    windows = sys.platform == "win32"
    if which is adapters.Agent.CLINE:
        typer.echo(adapters.cline_script(own_interpreter(), windows), nl=False)
    else:
        command = adapters.hook_command(own_interpreter(), which, windows)
        build = {
            adapters.Agent.CURSOR: adapters.cursor_settings,
            adapters.Agent.GEMINI: adapters.gemini_settings,
            adapters.Agent.CODEX: adapters.codex_settings,
        }[which]
        typer.echo(json.dumps(build(command), indent=2))
    typer.echo(adapters.WHERE[which], err=True)


# ---------------------------------------------------------------- exec


@guard_app.command(
    "exec",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def exec_cmd(
    command: Annotated[
        list[str],
        typer.Argument(
            metavar="-- COMMAND...",
            help="One word: a command line for --shell. Several: a program and its arguments.",
        ),
    ],
    shell: ShellOption = None,
    session: Annotated[
        str, typer.Option("--session", help="Name for the velocity breaker's count.")
    ] = "exec",
    cwd: CwdOption = None,
) -> None:
    """Run COMMAND for an agent that has no hooks, if the guard allows it.

    Refused: exit code 4 and nothing runs. Asked: you answer at this terminal (an answer piped
    in is refused); a delete it asks about is moved to the staging folder instead. Otherwise
    the command runs and its exit code is returned.
    """
    settings = installed_settings()
    folder = str(cwd) if cwd else None
    env = Environment.from_os(
        cwd=folder,
        extra_protected=settings.extra_protected,
        project=git_top(folder or str(Path.cwd())),
        boundary=settings.boundary_mode,
        boundary_allow=settings.boundary_allow,
    )
    chosen = shell or _default_shell()
    if len(command) == 1:
        line, argv = command[0], _shell_argv(chosen, command[0])
        decision = check_command(line, chosen, env, _counter(settings))
        decision = _with_secrets(line, chosen, env, decision, settings)
        decision, _hosts = _with_network(parse(line, chosen), decision, settings)
    else:
        line, argv = shlex.join(command), list(command)
        chosen = Shell.BASH  # words passed straight to a program: read them literally
        words = [Command(tuple(command), Shell.BASH)]
        decision = check_commands(words, env, _counter(settings))
        decision, _hosts = _with_network(words, decision, settings)
    _exec_breaker(settings, session, decision)
    if decision.verdict is Verdict.DENY:
        typer.echo(f"refused: {sanitize(decision.reason)}", err=True)
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    if decision.verdict is Verdict.ASK:
        plan = staging_module.plan(line, chosen, env)
        typer.echo(f"Prohori asks: {sanitize(decision.reason)}", err=True)
        question = (
            f"Move the {len(plan.paths)} item(s) to the staging folder instead of deleting them?"
            if plan
            else "Run it?"
        )
        if not _confirm(question):
            typer.echo("not run", err=True)
            raise typer.Exit(ExitCode.GUARD_REFUSED)
        if plan:
            staged = Store().stage(
                list(plan.paths), recursive=plan.recursive, session=session, missing_ok=True
            )
            _report_stage(staged)
            raise typer.Exit(ExitCode.OK if staged.state == "staged" else 1)
    try:
        completed = subprocess.run(argv, cwd=folder, check=False)  # noqa: S603 - the user's command
    except OSError as error:
        what = sanitize(f"{argv[0]}: {error.strerror or error}")
        typer.echo(f"error: it could not be started ({what})", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    raise typer.Exit(completed.returncode)


# ---------------------------------------------------------------- shell


def shell_program() -> str:
    """Where ``prohori-shell`` is: next to this Python (``Scripts`` on Windows, ``bin``)."""
    folder = Path(sys.executable).parent
    name = "prohori-shell.exe" if sys.platform == "win32" else "prohori-shell"
    return str(folder / name)


def shell_setup(program: str, windows: bool) -> str:
    """How to point an agent at the guarded shell."""
    if windows:
        lines = [
            f"The guarded shell: {program}",
            "",
            "Point an agent's shell setting at it, or start the agent with it as COMSPEC, which",
            'Node.js and Python use for commands they run "in a shell" (cmd /d /s /c ...):',
            "",
            f"  $env:COMSPEC = '{program}'; <the agent's command>",
            "",
            "It runs cmd /c, powershell -Command and bash -c forms; set",
            "PROHORI_SHELL_AS=powershell when the agent passes -c to PowerShell 7, and",
            "PROHORI_SHELL_SESSION to name the session the velocity breaker counts.",
        ]
    else:
        lines = [
            f"The guarded shell: {program}",
            "",
            "Point an agent's shell setting at it, or start the agent with it as SHELL:",
            "",
            f"  SHELL='{program}' <the agent's command>",
            "",
            "It runs bash -c forms; PROHORI_SHELL_SESSION names the session the velocity",
            "breaker counts.",
        ]
    return "\n".join(lines)


@guard_app.command(
    "shell",
    context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
)
def shell_cmd(
    arguments: Annotated[
        list[str] | None,
        typer.Argument(
            metavar="[-- -c COMMAND | -Command COMMAND | /c COMMAND]",
            help="A shell invocation to check and run; none prints how to set it up.",
        ),
    ] = None,
) -> None:
    """The guarded shell for agents that let you choose their shell (prohori-shell).

    With no arguments, prints where prohori-shell is and how to point an agent at it. With a
    shell invocation, checks it and runs it as prohori-shell does: refused (exit code 4) or
    asked at this terminal, otherwise run in the real shell with its exit code returned.
    """
    if not arguments:
        typer.echo(shell_setup(shell_program(), sys.platform == "win32"))
        return
    code = gshell.run(arguments, sys.stderr, terminal=at_terminal())
    raise typer.Exit(code)


def _shell_argv(shell: Shell, line: str) -> list[str]:
    if shell is Shell.BASH:
        return ["bash", "-c", line]
    if shell is Shell.CMD:
        return ["cmd", "/d", "/c", line]
    program = "powershell" if sys.platform == "win32" else "pwsh"
    return [program, "-NoProfile", "-NonInteractive", "-Command", line]


def _exec_breaker(settings: GuardSettings, session: str, decision: Decision) -> None:
    try:
        pause = breaker_for(settings).check(
            session, decision.changes and decision.verdict is not Verdict.DENY
        )
    except (BreakerBusyError, BreakerResetError) as exc:
        typer.echo(f"warning: the velocity breaker could not count this ({exc})", err=True)
        return
    if pause is not None and decision.changes:
        typer.echo(
            f"refused: session {sanitize(session)!r} is paused ({pause.reason}); "
            f"run `prohori guard resume {sanitize(session)}` yourself to go on",
            err=True,
        )
        raise typer.Exit(ExitCode.GUARD_REFUSED)


# ---------------------------------------------------------------- staging


@guard_app.command("rm")
def rm_cmd(
    paths: Annotated[list[str], typer.Argument(metavar="PATH...", help="Files or folders.")],
    recursive: Annotated[
        bool, typer.Option("--recursive", "-r", "-R", help="Stage folders too.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", "-f", help="Skip paths that do not exist.")
    ] = False,
    session: Annotated[str, typer.Option("--session", help="The agent session, if any.")] = "",
    literal: Annotated[
        bool, typer.Option("--literal", help="Take every PATH as written.", hidden=True)
    ] = False,  # read by main(), before Windows' wildcards would be expanded
) -> None:
    """Move PATHs to the staging folder instead of deleting them; restore with `restore ID`.

    Exit code 0: everything staged; 1: something was left in place (each one says why).
    """
    staged = Store().stage(paths, recursive=recursive, session=session, missing_ok=force)
    _report_stage(staged)
    failed = any(item.state == "failed" for item in staged.items)
    raise typer.Exit(1 if failed else ExitCode.OK)


def _report_stage(staged: Staging) -> None:
    for item in staged.items:
        if item.state == "staged":
            typer.echo(f"staged  {sanitize(item.original)}")
        else:
            typer.echo(f"left    {sanitize(item.original)}: {sanitize(item.error)}", err=True)
    if staged.files or any(i.state == "staged" for i in staged.items):
        typer.echo(
            f"staging {staged.id}: {staged.files} file(s), {_size(staged.bytes)}; "
            f"restore with: prohori guard restore {staged.id}"
        )


def _size(count: int) -> str:
    size = float(count)
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GiB"  # pragma: no cover - the loop always returns


@guard_app.command("staged")
def staged_cmd(output_format: FormatOption = OutputFormat.TABLE) -> None:
    """List the stagings: what each holds, its size, and whether it was restored."""
    stagings = Store().stagings()
    if output_format is OutputFormat.JSON:
        rows = [
            {
                "id": s.id,
                "created": s.created,
                "state": s.state,
                "session": s.session,
                "files": s.files,
                "bytes": s.bytes,
                "items": [{"original": i.original, "state": i.state} for i in s.items],
            }
            for s in stagings
        ]
        typer.echo(json.dumps(rows, indent=2))
        return
    if not stagings:
        typer.echo("nothing is staged")
        return
    for s in stagings:
        first = sanitize(s.items[0].original) if s.items else ""
        more = f" and {len(s.items) - 1} more" if len(s.items) > 1 else ""
        typer.echo(f"{s.id}  {s.state:14} {s.files:>7} file(s) {_size(s.bytes):>10}  {first}{more}")
    held = sum(s.bytes for s in stagings)
    typer.echo(f"staged in total: {_size(held)}")


@guard_app.command("restore")
def restore_cmd(staging_id: Annotated[str, typer.Argument(metavar="ID")]) -> None:
    """Move a staging's items back where they were (never over something there now)."""
    try:
        restored = Store().restore(staging_id)
    except StagingError as exc:
        typer.echo(f"error: {sanitize(str(exc))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    failed = False
    for item in restored.items:
        if item.state == "restored" and not item.error:
            typer.echo(f"restored  {sanitize(item.original)}")
        elif item.state == "staged":
            failed = True
            typer.echo(f"left      {sanitize(item.original)}: {sanitize(item.error)}", err=True)
    raise typer.Exit(1 if failed else ExitCode.OK)


@guard_app.command("purge")
def purge_cmd(
    staging_id: Annotated[str | None, typer.Argument(metavar="[ID]")] = None,
    older_than: Annotated[
        int | None, typer.Option("--older-than", help="Every staging older than this many days.")
    ] = None,
) -> None:
    """Delete staged items for good, after asking you at this terminal."""
    store = Store()
    if (staging_id is None) == (older_than is None):
        raise typer.BadParameter("give an ID or --older-than DAYS")
    try:
        if staging_id is not None:
            chosen = [store.get(staging_id)]
        else:
            cutoff = datetime.now(UTC) - timedelta(days=older_than or 0)
            chosen = [s for s in store.stagings() if datetime.fromisoformat(s.created) < cutoff]
    except StagingError as exc:
        typer.echo(f"error: {sanitize(str(exc))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    chosen = [s for s in chosen if any(i.state == "staged" for i in s.items)]
    if not chosen:
        typer.echo("nothing to purge")
        return
    total = sum(s.bytes for s in chosen)
    if not _confirm(f"Delete {len(chosen)} staging(s), {_size(total)}, for good?"):
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    for staging in chosen:
        result = store.purge(staging.id)
        typer.echo(f"purged {result.id}")


# ---------------------------------------------------------------- the velocity breaker


@dataclass
class _Seen:
    session: str
    agent: str
    host: str
    first: str
    calls: int = 0
    verdict: str = "allow"


def destination_log(records: list[dict[str, Any]], session: str | None = None) -> list[_Seen]:
    """Every host agents' calls connected to, once per session, from the audit log's ``agent``
    records (step 53a), in the order first seen."""
    seen: dict[tuple[str, str], _Seen] = {}
    ranks = {"allow": 0, "ask": 1, "deny": 2}
    for item in records:
        data = item.get("data")
        if item.get("kind") != "agent" or not isinstance(data, dict):
            continue
        name = str(data.get("session", ""))
        hosts = data.get("hosts")
        if (session and name != session) or not isinstance(hosts, list):
            continue
        verdict = str(data.get("verdict", "allow"))
        for host in dict.fromkeys(str(h) for h in hosts):
            entry = seen.setdefault(
                (name, host),
                _Seen(name, str(data.get("agent") or "?"), host, str(item.get("time", ""))),
            )
            entry.calls += 1
            if ranks.get(verdict, 0) > ranks.get(entry.verdict, 0):
                entry.verdict = verdict
    return list(seen.values())


@guard_app.command("destinations")
def destinations_cmd(
    directory: Annotated[
        Path,
        typer.Option(
            "--dir",
            envvar="PROHORI_AUDIT_DIR",
            help="The audit folder (default: PROHORI_AUDIT_DIR).",
            show_default=False,
        ),
    ],
    session: Annotated[
        str | None, typer.Option("--session", help="Only this agent session.")
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option("--policy", help=f"Judge against this policy (default: {POLICY_FILE})."),
    ] = None,
    output_format: FormatOption = OutputFormat.TABLE,
) -> None:
    """List the hosts agents' commands connected to, per session, from the audit log.

    "listed" says whether the host is on that agent's network allow-list now. Run `prohori
    audit verify` to know the log can be trusted.
    """
    if not directory.is_dir():
        raise typer.BadParameter(f"not a folder: {directory}", param_hint="--dir")
    settings = _settings(policy)
    rows = destination_log(read_records(directory), session)
    listed = {
        (r.session, r.host): r.host != "?"
        and host_allowed(r.host, network.limits_for(settings, r.agent).hosts)
        for r in rows
    }
    if output_format is OutputFormat.JSON:
        for r in rows:
            typer.echo(json.dumps({**asdict(r), "listed": listed[(r.session, r.host)]}))
        return
    if not rows:
        typer.echo("no destinations recorded")
        return
    table = Table(title=f"Destinations ({len(rows)})")
    for column in ("session", "agent", "host", "first seen (UTC)", "calls", "verdict", "listed"):
        table.add_column(column, overflow="fold")
    for r in rows:
        table.add_row(
            Text(sanitize(r.session)[:40]),
            Text(sanitize(r.agent)),
            Text(sanitize(r.host)),
            Text(sanitize(r.first)),
            Text(str(r.calls)),
            Text(r.verdict),
            Text("yes" if listed[(r.session, r.host)] else "no"),
        )
    Console(highlight=False).print(table)


@guard_app.command("status")
def status_cmd(output_format: FormatOption = OutputFormat.TABLE) -> None:
    """Agent sessions the velocity breaker counted or paused, and what is staged."""
    settings = installed_settings()
    breaker = breaker_for(settings)
    try:
        sessions = breaker.sessions()
    except (BreakerBusyError, BreakerResetError) as exc:
        typer.echo(f"error: the breaker's record cannot be read ({exc})", err=True)
        raise typer.Exit(1) from None
    stagings = Store().stagings()
    held = [s for s in stagings if any(i.state == "staged" for i in s.items)]
    if output_format is OutputFormat.JSON:
        data = {
            "limit": {"actions": breaker.limit, "seconds": breaker.window},
            "bulk_delete_files": settings.bulk_delete_files,
            "sessions": [
                {
                    "session": s.session,
                    "recent": s.recent,
                    "paused": s.paused.reason if s.paused else None,
                }
                for s in sessions
            ],
            "staged": {"stagings": len(held), "bytes": sum(s.bytes for s in held)},
            "state": str(staging_module.default_root()),
        }
        typer.echo(json.dumps(data, indent=2))
        return
    typer.echo(
        f"limit: {breaker.limit} changing calls in {breaker.window:g} s; bulk deletes over "
        f"{settings.bulk_delete_files} files are asked about"
    )
    typer.echo(f"state: {staging_module.default_root()}")
    for s in sessions:
        state = f"PAUSED: {s.paused.reason}" if s.paused else f"{s.recent} recent"
        typer.echo(f"  {sanitize(s.session)}  {state}")
    if not sessions:
        typer.echo("  no agent session counted recently")
    typer.echo(f"staged: {len(held)} staging(s), {_size(sum(s.bytes for s in held))}")


@guard_app.command("resume")
def resume_cmd(
    session: Annotated[str | None, typer.Argument(metavar="[SESSION]")] = None,
    all_sessions: Annotated[bool, typer.Option("--all", help="End every pause.")] = False,
    reset: Annotated[
        bool, typer.Option("--reset", help="Start the breaker's record again (if it is broken).")
    ] = False,
) -> None:
    """End a paused agent session's pause, after asking you at this terminal."""
    if not (session or all_sessions or reset):
        raise typer.BadParameter("give a SESSION, --all or --reset")
    what = "every pause" if all_sessions or reset else f"the pause of {session}"
    if not _confirm(f"End {what}? Check what the agent did first."):
        raise typer.Exit(ExitCode.GUARD_REFUSED)
    breaker = breaker_for(installed_settings())
    if reset:
        breaker.reset()
        typer.echo("the breaker's record was started again")
        return
    try:
        ended = breaker.resume(None if all_sessions else session)
    except (BreakerBusyError, BreakerResetError) as exc:
        typer.echo(f"error: {exc}; run `prohori guard resume --reset`", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"ended {ended} pause(s)")


# ---------------------------------------------------------------- snapshots and rollback


def _snapshot_store() -> SnapshotStore:
    return SnapshotStore(registry=registry_module.system_registry())


@guard_app.command("snapshots")
def snapshots_cmd(
    session: Annotated[str | None, typer.Option("--session", help="Only this session's.")] = None,
    output_format: FormatOption = OutputFormat.TABLE,
) -> None:
    """List the snapshots taken before agent changes, oldest first."""
    found = [s for s in _snapshot_store().snapshots() if session is None or s.session == session]
    if output_format is OutputFormat.JSON:
        rows = [
            {
                "id": s.id,
                "created": s.created,
                "origin": s.origin,
                "session": s.session,
                "tool": s.tool,
                "summary": s.summary,
                "bytes": s.bytes,
                "items": [
                    {"kind": i.kind, "target": i.target, "kept": i.kept, "reason": i.reason}
                    for i in s.items
                ],
                "unknown": s.unknown,
                "rolled_back": len(s.rollbacks),
            }
            for s in found
        ]
        typer.echo(json.dumps(rows, indent=2))
        return
    if not found:
        typer.echo("no snapshots")
        return
    for s in found:
        summary = sanitize(s.summary)
        summary = summary if len(summary) <= 60 else summary[:57] + "..."
        mark = " (rolled back)" if s.rollbacks else ""
        typer.echo(
            f"{s.id}  {s.origin:8} {len(s.items):>3} item(s) {_size(s.bytes):>10}  {summary}{mark}"
        )
    typer.echo(f"kept in total: {_size(sum(s.bytes for s in found))}")


@guard_app.command("show")
def show_cmd(
    snapshot_id: Annotated[str, typer.Argument(metavar="ID")],
    output_format: FormatOption = OutputFormat.TABLE,
) -> None:
    """Compare a snapshot with how things are now; check its diffs against their hashes."""
    store = _snapshot_store()
    try:
        snapshot = store.get(snapshot_id)
        statuses = store.status(snapshot_id)
    except SnapshotError as exc:
        typer.echo(f"error: {sanitize(str(exc))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    diffs = _diff_checks(store, snapshot_id)
    if output_format is OutputFormat.JSON:
        data = {
            "id": snapshot.id,
            "created": snapshot.created,
            "origin": snapshot.origin,
            "session": snapshot.session,
            "tool": snapshot.tool,
            "summary": snapshot.summary,
            "unknown": snapshot.unknown,
            "items": [
                {"kind": s.kind, "target": s.target, "state": s.state, "lines": list(s.lines)}
                for s in statuses
            ],
            "diffs": diffs,
            "rollbacks": snapshot.rollbacks,
        }
        typer.echo(json.dumps(data, indent=2))
        return
    typer.echo(f"snapshot {snapshot.id} ({snapshot.origin}, {snapshot.created})")
    typer.echo(f"  {sanitize(snapshot.tool)}: {sanitize(snapshot.summary)}")
    if snapshot.session:
        typer.echo(f"  session: {sanitize(snapshot.session)}")
    for text in snapshot.unknown:
        typer.echo(f"  not known before it ran: {sanitize(text)}")
    for status in statuses:
        typer.echo(f"{status.state:12} {status.kind:11} {sanitize(status.target)}")
        for line in status.lines:
            typer.echo(f"    {sanitize(line)}")
    for name, result in diffs.items():
        typer.echo(f"recorded diff {name}: {result}")
    for done in snapshot.rollbacks:
        typer.echo(f"rolled back {done['time']} (undo with snapshot {done['undo']})")


def _diff_checks(store: SnapshotStore, snapshot_id: str) -> dict[str, str]:
    """Each recorded diff, checked against the hash written in the manifest (and sent to the
    service's audit log)."""
    results: dict[str, str] = {}
    folder = store.folder(snapshot_id)
    for item in store.get(snapshot_id).items:
        name, wanted = item.data.get("diff"), item.data.get("diff_sha256")
        if not name or not wanted:
            continue
        try:
            actual = sha256_bytes((folder / name).read_bytes())
        except OSError:
            results[name] = "missing"
            continue
        results[name] = "matches its recorded hash" if actual == wanted else "DAMAGED"
    return results


@guard_app.command("rollback")
def rollback_cmd(
    snapshot_id: Annotated[str, typer.Argument(metavar="ID")],
    force: Annotated[
        bool,
        typer.Option(
            "--force", help="Put files back even where they were changed after the agent's write."
        ),
    ] = False,
) -> None:
    """Put back what a snapshot kept. What it overwrites is snapshotted first."""
    try:
        done = _snapshot_store().rollback(snapshot_id, force=force)
    except SnapshotError as exc:
        typer.echo(f"error: {sanitize(str(exc))}", err=True)
        raise typer.Exit(ExitCode.USAGE) from None
    problems = False
    for outcome in done.outcomes:
        detail = f": {sanitize(outcome.detail)}" if outcome.detail else ""
        line = f"{outcome.result:10} {outcome.kind:11} {sanitize(outcome.target)}{detail}"
        if outcome.result in ("conflict", "failed"):
            problems = True
            typer.echo(line, err=True)
        else:
            typer.echo(line)
    for item in done.snapshot.not_kept:
        typer.echo(f"{'not kept':10} {item.kind:11} {sanitize(item.target)}: {item.reason}")
    if done.undo_id:
        typer.echo(f"what was there is kept in snapshot {done.undo_id} (roll that back to undo)")
    raise typer.Exit(1 if problems else ExitCode.OK)


# ---------------------------------------------------------------- the agent's own files


@guard_app.command("integrity")
def integrity_cmd(
    accept: Annotated[
        bool,
        typer.Option("--accept", help="Approve what the files hold now (asked at this terminal)."),
    ] = False,
    restore: Annotated[
        str | None,
        typer.Option("--restore", metavar="PATH", help="Put the approved copy of PATH back."),
    ] = None,
    paths: Annotated[
        list[str] | None,
        typer.Argument(metavar="[PATH]...", help="Only these files (with --accept)."),
    ] = None,
    output_format: FormatOption = OutputFormat.TABLE,
) -> None:
    """The agent's instruction, memory and settings files against their approved copies."""
    store = agentfiles.IntegrityStore()
    if restore is not None:
        _restore_agent_file(store, restore)
        return
    if accept:
        chosen = [str(Path(p).absolute()) for p in paths] if paths else None
        count = len(chosen) if chosen is not None else len(store.files())
        if not _confirm(f"Approve what {count} agent file(s) hold now?"):
            raise typer.Exit(ExitCode.GUARD_REFUSED)
        for path in store.accept(chosen):
            typer.echo(f"approved  {sanitize(path)}")
        asked = None if chosen is None else {store.key(p) for p in chosen}
        for state in store.states():
            if state.problems.too_big and (asked is None or store.key(state.path) in asked):
                typer.echo(f"not approved  {sanitize(state.path)}: {state.problems.words()}")
        return
    states = store.states()
    if output_format is OutputFormat.JSON:
        rows = [
            {
                "path": s.path,
                "kind": s.kind,
                "state": s.state,
                "problems": s.problems.words(excerpts=True),
            }
            for s in states
        ]
        typer.echo(json.dumps(rows, indent=2))
    elif not states:
        typer.echo("no agent files found")
    for state in states if output_format is OutputFormat.TABLE else []:
        found = state.problems.words(excerpts=True)
        problem = f"  ({sanitize(found)})" if found else ""
        typer.echo(f"{state.state:9} {state.kind:13} {sanitize(state.path)}{problem}")
    bad = any(s.state == "changed" or s.problems for s in states)
    raise typer.Exit(ExitCode.ALERTS_FOUND if bad else ExitCode.OK)


def _restore_agent_file(store: agentfiles.IntegrityStore, target: str) -> None:
    path = str(Path(target).absolute())

    def keep(file: str) -> str | None:
        snapshot = SnapshotStore().take(
            [Touch(TouchKind.FILE, file)],
            tool="prohori guard integrity",
            summary=f"before restoring {file}",
            limits=Limits(2**62, 2**62),
            origin="rollback",
        )
        return snapshot.id

    try:
        kept = store.restore(path, keep)
    except (LookupError, OSError) as exc:
        typer.echo(f"error: {sanitize(str(exc))}", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"restored  {sanitize(path)}")
    if kept:
        typer.echo(f"what was there is kept in snapshot {kept} (prohori guard rollback {kept})")
