# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Claude Code hook: ``python -m prohori.endpoint.guard.hook``.

Claude Code runs the hook before every tool call (``PreToolUse``) with the call as JSON on
standard input. The hook answers on standard output:

- **No objection:** nothing, exit 0. The hook never answers ``allow``, because that would skip
  Claude Code's own permission prompt: the guard only ever adds questions and refusals.
- **Ask:** ``permissionDecision: ask`` with the reason; Claude Code asks the user. In
  ``bypassPermissions`` mode, where a prompt is not promised, the guard refuses instead.
- **Deny:** ``permissionDecision: deny`` with the reason, which Claude reads.

It fails closed: if the guard itself fails on a call it asks, and input it cannot read at all
blocks the call (exit 2, the reason on standard error).

Step 48b adds two things that look at this PC, not only at the command:

- **Staged deletes.** A delete the guard asks about (a wide, home-folder or bulk delete) that
  is a single plain delete command is rewritten with ``updatedInput`` to ``prohori guard rm``,
  still with ``ask``: if the user allows it, the files go to the staging folder instead of
  being deleted. Bulk means more files than the policy's ``guard.bulk_delete_files``.
- **The velocity breaker.** Each changing call is counted per Claude Code session; above
  ``guard.velocity`` the session is paused and its changes refused until the user runs
  ``prohori guard resume``.

A new process starts for every tool call, so this module imports only the guard (no command
line framework, no policy model unless a policy file exists). The policy is read only from
``C:\\ProgramData\\Prohori\\policy.yml``, which only administrators can change (R6): nothing an
agent running as the user can write loosens the guard.
"""

import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from prohori.endpoint.guard import staging
from prohori.endpoint.guard.decide import FileCounter, check_command, check_paths
from prohori.endpoint.guard.model import (
    Check,
    Decision,
    Finding,
    PathKind,
    PathOp,
    Verdict,
    combine,
)
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS, GuardSettings
from prohori.endpoint.guard.shell import Shell
from prohori.endpoint.guard.state import Breaker, BreakerBusyError, BreakerResetError

#: The installed service's policy (``Layout.policy_file``); only administrators can change it.
POLICY_FILE = Path("C:\\ProgramData\\Prohori\\policy.yml")
#: Larger input is refused rather than read (Claude Code's own calls are far smaller).
MAX_INPUT_BYTES = 8 * 1024 * 1024
PREFIX = "Prohori guard: "
#: Permission modes in which Claude Code's documentation does not promise that a hook's "ask"
#: reaches a person; there the guard refuses instead (``dontAsk`` already turns asks into
#: refusals).
NO_PROMPT_MODES = frozenset({"bypassPermissions"})

_SHELL_TOOLS = {"Bash": Shell.BASH, "PowerShell": Shell.POWERSHELL}
#: File tools and the input field that names the file.
_WRITE_TOOLS = {
    "Write": "file_path",
    "Edit": "file_path",
    "MultiEdit": "file_path",
    "NotebookEdit": "notebook_path",
}
_READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
#: Asks that a staged delete answers: the delete can be taken back.
_STAGEABLE = frozenset({Check.DELETE_WIDE, Check.DELETE_HOME, Check.BULK_DELETE})


@dataclass(frozen=True)
class Context:
    """What the hook needs besides the payload; tests build their own."""

    env: Environment
    settings: GuardSettings = DEFAULT_SETTINGS
    breaker: Breaker | None = None
    counter: FileCounter | None = None
    #: The Python a staged delete runs ``prohori guard rm`` with.
    python: str = sys.executable


def check_tool(
    tool_name: str,
    tool_input: Mapping[str, Any],
    env: Environment,
    counter: FileCounter | None = None,
) -> Decision:
    """The guard's decision for one Claude Code tool call; unknown tools get no objection."""
    if tool_name in _SHELL_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return Decision(Verdict.ALLOW)
        return check_command(command, _SHELL_TOOLS[tool_name], env, counter)
    for tools, kind in ((_WRITE_TOOLS, PathKind.WRITE), (_READ_TOOLS, PathKind.READ)):
        field = tools.get(tool_name)
        if field is None:
            continue
        target = tool_input.get(field)
        if not isinstance(target, str) or not target:
            return Decision(Verdict.ALLOW)
        return check_paths([PathOp(kind, target, by=tool_name)], env)
    return Decision(Verdict.ALLOW)


def answer(payload: Mapping[str, Any], ctx: Context) -> dict[str, Any] | None:
    """The hook's JSON answer to one payload, or ``None`` for no objection."""
    if payload.get("hook_event_name") != "PreToolUse":
        return None
    raw_input = payload.get("tool_input")
    tool_input = raw_input if isinstance(raw_input, Mapping) else {}
    tool_name = str(payload.get("tool_name", ""))
    session = str(payload.get("session_id") or "unknown")
    decision = check_tool(tool_name, tool_input, ctx.env, ctx.counter)
    decision, paused = _breaker(ctx, session, decision)
    if paused is not None:
        return _output(Verdict.DENY, paused)
    if decision.verdict is Verdict.ALLOW:
        return None
    verdict, reason = decision.verdict, decision.reason
    if verdict is Verdict.ASK and payload.get("permission_mode") in NO_PROMPT_MODES:
        verdict = Verdict.DENY
        reason += "; Prohori would ask you first, but this session skips permission prompts"
    checks = ", ".join(
        dict.fromkeys(f.check.value for f in decision.findings if f.verdict is decision.verdict)
    )
    output = _output(verdict, f"{reason} [{checks}]")
    if verdict is Verdict.ASK:
        _stage_instead(output, decision, tool_name, tool_input, session, ctx)
    return output


def _breaker(ctx: Context, session: str, decision: Decision) -> tuple[Decision, str | None]:
    """Count a changing call; the refusal to give when the session is paused."""
    if ctx.breaker is None:
        return decision, None
    counts = decision.changes and decision.verdict is not Verdict.DENY
    try:
        pause = ctx.breaker.check(session, counts)
    except BreakerBusyError:
        extra = "the velocity breaker's record was busy, so this call could not be counted"
        return _add(decision, extra), None
    except BreakerResetError:
        extra = "the velocity breaker's record could not be read and was started again"
        return _add(decision, extra), None
    if pause is None or not decision.changes:
        return decision, None
    reason = (
        f"this agent session is paused ({pause.reason}), so Prohori refuses its changes. "
        f"Tell the user; they can check what happened and run "
        f"`prohori guard resume {session}` at their own terminal [{Check.PAUSED.value}]"
    )
    return decision, reason


def _add(decision: Decision, reason: str) -> Decision:
    extra = Finding(Check.PAUSED, Verdict.ASK, reason)
    return combine([*decision.findings, extra], decision.changes)


def _stage_instead(
    output: dict[str, Any],
    decision: Decision,
    tool_name: str,
    tool_input: Mapping[str, Any],
    session: str,
    ctx: Context,
) -> None:
    """Rewrite a plain delete the guard asks about into ``prohori guard rm`` (staged)."""
    shell = _SHELL_TOOLS.get(tool_name)
    asked = {f.check for f in decision.findings if f.verdict is Verdict.ASK}
    command = tool_input.get("command")
    if shell is None or not isinstance(command, str) or not asked <= _STAGEABLE:
        return
    plan = staging.plan(command, shell, ctx.env)
    if plan is None:
        return
    specific = output["hookSpecificOutput"]
    specific["updatedInput"] = {
        **tool_input,
        "command": staging.command_for(plan, shell, ctx.python, session),
    }
    specific["permissionDecisionReason"] += (
        f". If you allow it, Prohori moves the {len(plan.paths)} item(s) to its staging folder "
        "instead of deleting them; `prohori guard restore` brings them back"
    )


def _output(verdict: Verdict, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": verdict.value,
            "permissionDecisionReason": PREFIX + reason,
        }
    }


def context(payload: Mapping[str, Any]) -> Context:
    """Where the call runs: the payload's working folder, this user, the installed policy."""
    cwd = payload.get("cwd")
    settings = installed_settings()
    env = Environment.from_os(
        cwd=cwd if isinstance(cwd, str) and cwd else None,
        extra_protected=settings.extra_protected,
    )
    limit = settings.bulk_delete_files
    return Context(
        env=env,
        settings=settings,
        breaker=breaker_for(settings),
        counter=FileCounter(limit, lambda path: staging.count_files(path, limit)),
    )


def breaker_for(settings: GuardSettings) -> Breaker:
    """The velocity breaker in this user's Prohori folder, with the policy's limits."""
    return Breaker(
        staging.default_root() / "breaker.db",
        settings.velocity_actions,
        settings.velocity_window_seconds,
    )


def installed_settings(file: Path = POLICY_FILE) -> GuardSettings:
    """The installed policy's guard settings; the defaults when there is no readable policy."""
    if not file.is_file():
        return DEFAULT_SETTINGS
    from prohori.endpoint.policy import PolicyFileError, load_policy  # only when needed: slow

    try:
        policy = load_policy(file)
    except (PolicyFileError, OSError):
        return DEFAULT_SETTINGS
    return GuardSettings(
        extra_protected=policy.extra_protected_paths,
        bulk_delete_files=policy.guard_bulk_delete_files,
        velocity_actions=policy.guard_velocity_actions,
        velocity_window_seconds=policy.guard_velocity_window.total_seconds(),
    )


def run(stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    """Read one payload, write the answer; the exit code for Claude Code."""
    try:
        text = stdin.read(MAX_INPUT_BYTES + 1)
        if len(text) > MAX_INPUT_BYTES:
            raise ValueError("the hook input is too large")
        payload = json.loads(text)
        if not isinstance(payload, dict):
            raise ValueError("the hook input is not a JSON object")
    except (ValueError, OSError, RecursionError) as exc:
        stderr.write(f"{PREFIX}cannot read the hook input ({exc}); the call is blocked\n")
        return 2
    try:
        result = answer(payload, context(payload))
    except Exception as exc:
        result = _output(
            Verdict.ASK, f"the check failed ({type(exc).__name__}), so you are asked instead"
        )
    if result is not None:
        stdout.write(json.dumps(result))
        stdout.write("\n")
    return 0


def main() -> None:
    # Claude Code sends UTF-8; Windows consoles default to a legacy code page, and a PowerShell
    # pipe adds a byte-order mark, which utf-8-sig drops.
    for stream, encoding in (
        (sys.stdin, "utf-8-sig"),
        (sys.stdout, "utf-8"),
        (sys.stderr, "utf-8"),
    ):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding=encoding)
    raise SystemExit(run(sys.stdin, sys.stdout, sys.stderr))


if __name__ == "__main__":
    main()
