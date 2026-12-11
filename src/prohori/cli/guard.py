# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori guard``: the AI-agent guard (step 48).

``prohori guard check COMMAND`` shows what the guard decides about a command line, exactly as
the Claude Code hook would. ``prohori guard hook-config`` prints the settings that wire the hook
into Claude Code; it writes nothing, so adding the hook stays the user's choice.
"""

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from prohori.cli.exit_codes import ExitCode
from prohori.cli.parse import OutputFormat
from prohori.endpoint.guard import Decision, Environment, Shell, Verdict, check_command
from prohori.endpoint.guard.hook import POLICY_FILE, installed_protected_paths
from prohori.parsers import sanitize

guard_app = typer.Typer(
    name="guard",
    help="Check what an AI agent wants to do: allow, ask you, or refuse.",
    no_args_is_help=True,
    add_completion=False,
)

_SAYS = {
    Verdict.ALLOW: "allow: no objection (the agent's own permission rules still apply)",
    Verdict.ASK: "ask: you would be asked first",
    Verdict.DENY: "deny: refused",
}


def _default_shell() -> Shell:
    return Shell.POWERSHELL if sys.platform == "win32" else Shell.BASH


@guard_app.command("check")
def check_cmd(
    command: Annotated[
        list[str],
        typer.Argument(metavar="COMMAND...", help="The command line, as the agent would run it."),
    ],
    shell: Annotated[
        Shell | None,
        typer.Option(
            "--shell",
            "-s",
            help="The shell it runs in (default: PowerShell on Windows, else bash).",
        ),
    ] = None,
    cwd: Annotated[
        Path | None, typer.Option("--cwd", help="The agent's working folder (default: here).")
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option(
            "--policy",
            help=f"Add this policy's protected_paths (default: {POLICY_FILE}, if it exists).",
        ),
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = (OutputFormat.TABLE),
) -> None:
    """Show the guard's decision for COMMAND. Exit code 0: no objection; 3: ask or deny.

    Quote the command so your own shell passes it unchanged, for example
    ``prohori guard check --shell bash 'rm -rf ~/Documents'``.
    """
    if policy and not policy.is_file():
        raise typer.BadParameter(f"not found: {policy}", param_hint="--policy")
    extra = installed_protected_paths(policy) if policy else installed_protected_paths()
    env = Environment.from_os(cwd=str(cwd) if cwd else None, extra_protected=extra)
    text = " ".join(command)
    chosen = shell or _default_shell()
    decision = check_command(text, chosen, env)
    if output_format is OutputFormat.JSON:
        typer.echo(json.dumps(_as_json(decision, chosen), indent=2))
    else:
        _print(decision)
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


#: The tools the guard has an opinion on; other calls (MCP, web) do not start it.
HOOK_MATCHER = "Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|Grep|Glob"


def hook_settings(python: str) -> dict[str, object]:
    """The Claude Code settings that run the guard before the tools it checks.

    ``args`` makes Claude Code start Python directly, with no shell, so the same settings work
    with Git Bash, PowerShell or neither, and a path with spaces needs no quoting.
    ``onFailure: block`` stops the call if the hook cannot start, fails or times out, so a
    broken guard does not let actions through.
    """
    return {
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": HOOK_MATCHER,
                    "hooks": [
                        {
                            "type": "command",
                            "command": python,
                            "args": ["-m", "prohori.endpoint.guard.hook"],
                            "timeout": 30,
                            "onFailure": "block",
                        }
                    ],
                }
            ]
        }
    }


@guard_app.command("hook-config")
def hook_config_cmd() -> None:
    """Print the Claude Code settings that add the guard's hook (nothing is written).

    Merge the printed "hooks" into ~/.claude/settings.json (every project) or a project's
    .claude/settings.json. The command uses this Python, so Prohori must stay installed there.
    """
    typer.echo(json.dumps(hook_settings(sys.executable), indent=2))
