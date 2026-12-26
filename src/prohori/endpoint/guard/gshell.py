# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The guarded shell: ``prohori-shell`` (step 52b).

Many agents and tools that have no hooks still let you choose the shell they run commands
with, or start it the standard way: ``%COMSPEC% /d /s /c "..."`` on Windows (Node.js with
``shell: true``, Python with ``shell=True``), ``$SHELL -c "..."`` elsewhere, or a configured
program with ``-Command``. Pointed at ``prohori-shell``, each command passes the guard's checks
first and then runs in the real shell, unchanged:

- **The style comes from the arguments.** ``/c`` (after any ``/d``, ``/s``, ``/q``) is cmd,
  ``-Command`` (or ``-EncodedCommand``, ``-File``) is PowerShell, ``-c`` / ``-lc`` is bash.
  ``PROHORI_SHELL_AS`` (``bash``, ``powershell``, ``cmd``) fixes the style when ``-c`` means
  PowerShell (``pwsh -c``).
- **The real shell is never looked up through ``COMSPEC`` or ``SHELL``**, which may name this
  program: cmd and Windows PowerShell come from the Windows folder; bash is
  ``PROHORI_SHELL_BASH``, else ``bash`` on ``PATH`` (``/bin/sh`` elsewhere); PowerShell 7 is
  used when ``PROHORI_SHELL_POWERSHELL`` names it.
- **The same check as the hook.** The command goes through the hook's check (secrets, the
  velocity breaker, snapshots, the agent's own files, an audit record), as the session
  ``PROHORI_SHELL_SESSION`` (default ``shell``).
- **Refused: exit code 4**, nothing runs, the reason on standard error. **Asked:** at a
  terminal you answer (a delete is moved to the staging folder instead); with no terminal, as
  when an agent runs it, it is refused, since no one can answer.
- **No command, no shell.** Started without a command (an interactive session), it refuses:
  lines typed into an interactive shell are not checked.
"""

import os
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TextIO

from prohori.endpoint.guard import staging
from prohori.endpoint.guard.model import Verdict
from prohori.endpoint.guard.shell import Shell
from prohori.endpoint.onpath import on_path

#: Exit codes: refused or not approved (as ``prohori guard exec``), invalid use.
REFUSED = 4
USAGE = 2
PREFIX = "Prohori guard: "

_CMD_SWITCHES = frozenset({"/d", "/s", "/q", "/a", "/u", "/e:on", "/e:off", "/v:on", "/v:off"})
_PS_COMMAND = frozenset({"-command", "-c", "/command", "/c"})
_PS_OTHER = frozenset({"-encodedcommand", "-ec", "-e", "-file", "-f"})


@dataclass(frozen=True)
class Invocation:
    """What was asked: the command line to check, in which shell, and how to run it."""

    shell: Shell
    #: The command the guard reads.
    line: str
    #: The real shell's arguments after its program (a string: passed to Windows unchanged).
    args: list[str] | str


def _cmd(raw: str) -> Invocation | None:
    """``/d /s /c "..."`` taken from the raw Windows command line, so cmd's quoting is kept;
    ``raw`` is everything after the program name."""
    rest = raw.lstrip()
    switches: list[str] = []
    while rest:
        word, _, tail = rest.partition(" ")
        lower = word.lower()
        if lower == "/c" or lower == "/k":
            if lower == "/k":
                return None  # keeps an interactive shell open: not checked
            line = tail.strip()
            body = line
            if len(body) >= 2 and body[0] == '"' and body[-1] == '"':
                body = body[1:-1]  # /s, and cmd's own rule for a quoted command
            return Invocation(Shell.CMD, body, " ".join([*switches, "/c", line]))
        if lower not in _CMD_SWITCHES:
            return None
        switches.append(word)
        rest = tail.lstrip()
    return None


def parse(argv: Sequence[str], raw: str = "", style: str = "") -> Invocation | None:
    """How the shell was asked to run something; ``None``: no command (interactive) or a form
    it does not read. ``raw`` is the Windows command line after the program name (for cmd)."""
    words = list(argv)
    lowered = [w.lower() for w in words]
    if style == "cmd" or (not style and any(w in ("/c", "/k") for w in lowered)):
        return _cmd(raw or " ".join(words))
    if style == "powershell" or (
        not style and any(w in _PS_COMMAND | _PS_OTHER for w in lowered if w != "-c")
    ):
        for index, word in enumerate(lowered):
            if word in _PS_COMMAND:
                line = " ".join(words[index + 1 :])
                return Invocation(Shell.POWERSHELL, line, words) if line else None
            if word in _PS_OTHER:
                # The guard reads the whole invocation, decoding -EncodedCommand itself.
                return Invocation(Shell.POWERSHELL, "powershell " + " ".join(words), words)
        return None
    for index, word in enumerate(words):
        if word in ("-c", "-lc", "-ic") and index + 1 < len(words):
            return Invocation(Shell.BASH, words[index + 1], words)
    return None


# ---------------------------------------------------------------- the real shells


def real_shell(shell: Shell, env: Mapping[str, str]) -> str | None:
    """The program that runs the command (never this one through COMSPEC or SHELL)."""
    windows_dir = env.get("SystemRoot") or env.get("SYSTEMROOT") or "C:\\Windows"
    if shell is Shell.CMD:
        return os.path.join(windows_dir, "System32", "cmd.exe")  # noqa: PTH118
    if shell is Shell.POWERSHELL:
        chosen = env.get("PROHORI_SHELL_POWERSHELL")
        if chosen:
            return chosen
        if os.name == "nt":
            return os.path.join(  # noqa: PTH118
                windows_dir, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
            )
        return on_path("pwsh")
    chosen = env.get("PROHORI_SHELL_BASH")
    if chosen:
        return chosen
    return on_path("bash") or ("/bin/sh" if os.name != "nt" else None)


def raw_arguments() -> str:
    """This process's command line after the program name, as Windows passed it (cmd needs
    its quotes as they were)."""
    import ctypes

    windll = getattr(ctypes, "windll", None)  # Windows only
    if windll is None:
        return ""
    line = windll.kernel32.GetCommandLineW
    line.restype = ctypes.c_wchar_p
    return after_program(line() or "")


def from_first(raw: str, first: str) -> str:
    """``raw`` from the first argument on: a launcher (the ``prohori-shell.exe`` wrapper) may
    put its own words before it."""
    index = raw.lower().find(" " + first.lower())
    return raw[index:] if first and index >= 0 else raw


def after_program(text: str) -> str:
    """A Windows command line without its first word (the program, quoted or not)."""
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[end + 1 :] if end >= 0 else ""
    return text.partition(" ")[2]


# ---------------------------------------------------------------- running


Runner = Callable[[str, list[str] | str], int]
Ask = Callable[[str], bool]


def _run(program: str, args: list[str] | str) -> int:
    if isinstance(args, str):  # cmd: one string, so Windows passes cmd's quoting unchanged
        command: Any = f'"{program}" {args}'
    else:
        command = [program, *args]
    return subprocess.run(command, check=False).returncode  # noqa: S603 - the user's command


def at_terminal() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


def _ask(question: str) -> bool:
    sys.stderr.write(f"{question} [y/N] ")
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def run(
    argv: Sequence[str],
    stderr: TextIO,
    *,
    raw: str = "",
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    terminal: bool = False,
    ask: Ask = _ask,
    runner: Runner = _run,
    judge: Callable[..., Any] | None = None,
    make_context: Callable[[Mapping[str, Any]], Any] | None = None,
) -> int:
    """Check one invocation and run it in the real shell; the exit code."""
    from prohori.endpoint.guard import hook  # the hook's check, with its light imports

    environ = os.environ if env is None else env
    style = environ.get("PROHORI_SHELL_AS", "").lower()
    call = parse(argv, raw, style if style in ("bash", "powershell", "cmd") else "")
    if call is None:
        stderr.write(
            f"{PREFIX}prohori-shell runs one command (-c, -Command or /c); an interactive "
            "shell is not checked, so none is started\n"
        )
        return USAGE
    folder = cwd or os.getcwd()  # noqa: PTH109
    session = environ.get("PROHORI_SHELL_SESSION") or "shell"
    tool = {Shell.BASH: "Bash", Shell.POWERSHELL: "PowerShell", Shell.CMD: "Cmd"}[call.shell]
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": {"command": call.line},
        "session_id": session,
        "cwd": folder,
    }
    check = judge or hook.judge
    ctx = (make_context or hook.context)(payload)
    try:
        judged = check(payload, ctx, can_ask=terminal, why="no one is at a terminal to answer")
    except Exception as exc:
        stderr.write(f"{PREFIX}the check failed ({type(exc).__name__}), so nothing runs\n")
        return REFUSED
    if judged is not None and judged.verdict is Verdict.DENY:
        stderr.write(f"{PREFIX}refused: {judged.reason}\n")
        return REFUSED
    if judged is not None:  # ASK, at a terminal
        stderr.write(f"{PREFIX}asks: {judged.reason}\n")
        plan = staging.plan(call.line, call.shell, ctx.env)
        if plan is not None:
            if not ask(f"Move the {len(plan.paths)} item(s) to the staging folder instead?"):
                stderr.write("not run\n")
                return REFUSED
            staged = staging.Store().stage(
                list(plan.paths), recursive=plan.recursive, session=session, missing_ok=True
            )
            stderr.write(f"staged as {staged.id}; prohori guard restore {staged.id}\n")
            return 0 if staged.state == "staged" else 1
        if not ask("Run it?"):
            stderr.write("not run\n")
            return REFUSED
    program = real_shell(call.shell, environ)
    if program is None:
        stderr.write(f"{PREFIX}no {call.shell.value} found to run the command\n")
        return USAGE
    return runner(program, call.args)


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")
    first = sys.argv[1] if len(sys.argv) > 1 else ""
    raw = from_first(raw_arguments(), first)
    raise SystemExit(run(sys.argv[1:], sys.stderr, raw=raw, terminal=at_terminal()))


if __name__ == "__main__":
    main()
