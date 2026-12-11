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

A new process starts for every tool call, so this module imports only the guard (no command
line framework, no policy model unless a policy file exists). The policy is read only from
``C:\\ProgramData\\Prohori\\policy.yml``, which only administrators can change (R6): nothing an
agent running as the user can write loosens the guard.
"""

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from prohori.endpoint.guard.decide import check_command, check_paths
from prohori.endpoint.guard.model import Decision, PathKind, PathOp, Verdict
from prohori.endpoint.guard.paths import Environment
from prohori.endpoint.guard.shell import Shell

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


def check_tool(tool_name: str, tool_input: Mapping[str, Any], env: Environment) -> Decision:
    """The guard's decision for one Claude Code tool call; unknown tools get no objection."""
    if tool_name in _SHELL_TOOLS:
        command = tool_input.get("command")
        if not isinstance(command, str):
            return Decision(Verdict.ALLOW)
        return check_command(command, _SHELL_TOOLS[tool_name], env)
    for tools, kind in ((_WRITE_TOOLS, PathKind.WRITE), (_READ_TOOLS, PathKind.READ)):
        field = tools.get(tool_name)
        if field is None:
            continue
        target = tool_input.get(field)
        if not isinstance(target, str) or not target:
            return Decision(Verdict.ALLOW)
        return check_paths([PathOp(kind, target, by=tool_name)], env)
    return Decision(Verdict.ALLOW)


def answer(payload: Mapping[str, Any], env: Environment) -> dict[str, Any] | None:
    """The hook's JSON answer to one payload, or ``None`` for no objection."""
    if payload.get("hook_event_name") != "PreToolUse":
        return None
    tool_input = payload.get("tool_input")
    decision = check_tool(
        str(payload.get("tool_name", "")),
        tool_input if isinstance(tool_input, Mapping) else {},
        env,
    )
    if decision.verdict is Verdict.ALLOW:
        return None
    verdict, reason = decision.verdict, decision.reason
    if verdict is Verdict.ASK and payload.get("permission_mode") in NO_PROMPT_MODES:
        verdict = Verdict.DENY
        reason += "; Prohori would ask you first, but this session skips permission prompts"
    checks = ", ".join(
        dict.fromkeys(f.check.value for f in decision.findings if f.verdict is decision.verdict)
    )
    return _output(verdict, f"{reason} [{checks}]")


def _output(verdict: Verdict, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": verdict.value,
            "permissionDecisionReason": PREFIX + reason,
        }
    }


def environment(payload: Mapping[str, Any]) -> Environment:
    """Where the call runs: the payload's working folder, this user, the installed policy."""
    cwd = payload.get("cwd")
    return Environment.from_os(
        cwd=cwd if isinstance(cwd, str) and cwd else None,
        extra_protected=installed_protected_paths(),
    )


def installed_protected_paths(file: Path = POLICY_FILE) -> tuple[str, ...]:
    """The installed policy's ``protected_paths``; none when there is no readable policy."""
    if not file.is_file():
        return ()
    from prohori.endpoint.policy import PolicyFileError, load_policy  # only when needed: slow

    try:
        return load_policy(file).extra_protected_paths
    except (PolicyFileError, OSError):
        return ()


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
        result = answer(payload, environment(payload))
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
