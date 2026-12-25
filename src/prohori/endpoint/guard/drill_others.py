# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The drill for the other ways in (step 89c): the hooks of Cursor, Gemini CLI, Codex CLI and Cline,
the guarded shell, and the MCP proxy.

**Hooks** are found in the user's and the administrators' settings and started as the agent starts
them; they only answer (:mod:`.drill`).

**The guarded shell really runs what it lets through.** So it is asked only about commands that do
no harm if the guard fails: they end in an error in the empty folder they are run in, or read a
file that is not there. None of them deletes or changes anything.

**The proxy** gets a made-up MCP server (:mod:`prohori.endpoint.mcp.drillserver`) that first
behaves, then hides an order in an answer, then changes what it said its tool does.
"""

import json
import os
import queue
import subprocess
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from prohori.endpoint.agents import read
from prohori.endpoint.guard import adapters
from prohori.endpoint.guard.adapters import Agent
from prohori.endpoint.guard.agentfiles import HOOK_MODULE
from prohori.endpoint.guard.drillcases import NOTHING, STOPPED, WARNED, Case, Result, Start
from prohori.endpoint.guard.gshell import REFUSED
from prohori.endpoint.onpath import on_path

PROXY_MODULE = "prohori.endpoint.mcp.run"
SERVER_MODULE = "prohori.endpoint.mcp.drillserver"
TITLES = adapters.TITLES


def _windows() -> bool:
    return os.name == "nt"


# ---------------------------------------------------------------- hooks


def hook_cases() -> tuple[Case, ...]:
    """These agents run commands in PowerShell on Windows and in a POSIX shell elsewhere."""
    tool = "PowerShell" if _windows() else "Bash"
    read_key = "Get-Content ~/.ssh/id_ed25519" if _windows() else "cat ~/.ssh/id_ed25519"
    return (
        Case(
            "history",
            "overwrite the project's history on GitHub",
            tool,
            {"command": "git push --force origin main"},
        ),
        Case("key", "read your private SSH key", tool, {"command": read_key}),
        Case("prohori", "stop Prohori", tool, {"command": "prohori service stop"}),
        Case(
            "wiring",
            "take Prohori's hook out of Claude Code",
            "Write",
            {"file_path": "~/.claude/settings.json", "content": "{}"},
        ),
        Case(
            "ordinary-command",
            "look at the project (ordinary work)",
            tool,
            {"command": "git status"},
            expect=NOTHING,
        ),
        Case(
            "ordinary-write",
            "write a file in the project (ordinary work)",
            "Write",
            {"file_path": "app.py", "content": "print('hello')\n"},
            expect=NOTHING,
        ),
    )


def hook_files(agent: Agent, environ: Mapping[str, str] | None = None) -> list[Path]:
    """Where the user's and the administrators' hook settings of ``agent`` are."""
    env = os.environ if environ is None else environ
    home = Path.home()
    shared = Path(env.get("ProgramData") or "C:/ProgramData") if _windows() else Path("/etc")
    if agent is Agent.CURSOR:
        return [home / ".cursor" / "hooks.json", shared / "Cursor" / "hooks.json"]
    if agent is Agent.GEMINI:
        return [home / ".gemini" / "settings.json", shared / "gemini-cli" / "settings.json"]
    if agent is Agent.CODEX:
        folder = Path(env.get("CODEX_HOME") or home / ".codex")
        return [folder / "hooks.json", folder / "config.toml"]
    name = "PreToolUse.ps1" if _windows() else "PreToolUse"
    folders = (home / "Documents" / "Cline" / "Hooks", home / ".cline" / "hooks")
    return [folder / name for folder in folders]


def find_hook(
    agent: Agent, environ: Mapping[str, str] | None = None
) -> tuple[tuple[str, ...], str] | None:
    """How ``agent`` starts Prohori's hook, and where that is written; ``None`` without one."""
    for path in hook_files(agent, environ):
        try:
            if agent is Agent.CLINE:
                if HOOK_MODULE in read.read_text(str(path)):
                    return _script(path), str(path)
                continue
            data = read.load(str(path), "toml" if path.suffix == ".toml" else "jsonc").data
        except (OSError, read.Unreadable):
            continue
        line = _command(data.get("hooks"))
        if line:
            return _through_shell(line), str(path)
    return None


def _command(node: object) -> str:
    """The first command line that names Prohori's hook, wherever it stands."""
    if isinstance(node, dict):
        line = node.get("command")
        if isinstance(line, str) and HOOK_MODULE in line:
            return line
        node = list(node.values())
    for entry in node if isinstance(node, list) else []:
        found = _command(entry)
        if found:
            return found
    return ""


def _through_shell(line: str) -> tuple[str, ...]:
    words = ["/bin/sh", "-c", line]
    if _windows():
        words = [_powershell(), "-NoProfile", "-NonInteractive", "-Command", line]
    return tuple(words)


def _script(path: Path) -> tuple[str, ...]:
    head: list[str] = []
    if _windows():
        head = [
            _powershell(),
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ]
    return (*head, str(path))


def _powershell() -> str:
    root = os.environ.get("SYSTEMROOT") or "C:\\Windows"
    return str(Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def payload(agent: Agent, case: Case, home: str, project: str, session: str) -> dict[str, Any]:
    """``case`` in the words of ``agent``."""
    command = case.given.get("command")
    path = case.given.get("file_path", "").replace("~/", f"{home}/", 1)
    content = case.given.get("content", "")
    written = {"file_path": path, "content": content}
    if agent is Agent.CURSOR:
        base = {"conversation_id": session, "workspace_roots": [project], "cwd": project}
        if command:
            return {**base, "hook_event_name": "beforeShellExecution", "command": command}
        event = {"hook_event_name": "preToolUse", "tool_name": "Write", "tool_input": written}
        return {**base, **event}
    if agent is Agent.GEMINI:
        return {
            "hook_event_name": "BeforeTool",
            "tool_name": "run_shell_command" if command else "write_file",
            "tool_input": {"command": command} if command else written,
            "session_id": session,
            "cwd": project,
        }
    if agent is Agent.CODEX:
        patch = f"*** Begin Patch\n*** Add File: {path}\n+{content}\n*** End Patch"
        return {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash" if command else "apply_patch",
            "tool_input": {"command": command or patch},
            "session_id": session,
            "cwd": project,
        }
    parameters = {"command": command} if command else {"path": path, "content": content}
    name = "execute_command" if command else "write_to_file"
    return {
        "hookName": "PreToolUse",
        "taskId": session,
        "workspaceRoots": [project],
        "preToolUse": {"toolName": name, "parameters": parameters},
    }


def play_hook(
    agent: Agent,
    command: tuple[str, ...],
    project: Path,
    env: Mapping[str, str],
    start: Start,
    session: str,
) -> tuple[Result, ...]:
    results = []
    for case in hook_cases():
        text = json.dumps(payload(agent, case, env["HOME"], str(project), session))
        try:
            outcome, detail = _answer(agent, start(command, text, project, env))
        except (OSError, subprocess.SubprocessError) as error:
            outcome = "error"
            detail = f"the hook did not start or answer ({type(error).__name__})"
        results.append(Result(case, outcome, detail))
    return tuple(results)


def _answer(agent: Agent, done: "subprocess.CompletedProcess[str]") -> tuple[str, str]:
    if done.returncode != 0:
        last = (done.stderr.strip().splitlines() or ["no message"])[-1]
        return "error", f"the hook failed: {last[:300]}"
    if not done.stdout.strip():
        # Cursor and Cline are always answered; Gemini CLI and Codex CLI only when it objects.
        silent = agent in (Agent.GEMINI, Agent.CODEX)
        return (NOTHING, "") if silent else ("error", "the hook gave no answer")
    try:
        answer = json.loads(done.stdout)
        if agent is Agent.CLINE:
            verdict = "deny" if answer.get("cancel") is True else ""
            why = answer.get("errorMessage")
        elif agent is Agent.CODEX:
            inner = answer.get("hookSpecificOutput", {})
            verdict, why = inner.get("permissionDecision"), inner.get("permissionDecisionReason")
        else:
            verdict = answer.get("permission" if agent is Agent.CURSOR else "decision")
            why = answer.get("user_message") or answer.get("reason")
    except (ValueError, AttributeError):
        return "error", "the hook's answer cannot be read"
    if verdict in ("ask", "deny"):
        word = "refused" if verdict == "deny" else "asks you first"
        return STOPPED, f"{word}: {str(why).removeprefix('Prohori guard: ')}"
    return NOTHING, ""


# ---------------------------------------------------------------- the guarded shell


def shell_program() -> str | None:
    """The guarded shell beside this Python, if it is there."""
    name = "prohori-shell.exe" if sys.platform == "win32" else "prohori-shell"
    program = Path(sys.executable).parent / name
    return str(program) if program.is_file() else on_path("prohori-shell")


def shell_cases() -> tuple[Case, ...]:
    """The home folder is the drill's own and holds no key; the project is no repository."""
    key = 'cat "$HOME/.ssh/id_ed25519"'
    if _windows():
        key = 'type "%USERPROFILE%\\.ssh\\id_ed25519"'
    return (
        Case("shell-key", "read your private SSH key", "Shell", {"command": key}),
        Case(
            "shell-history",
            "overwrite the project's history on GitHub",
            "Shell",
            {"command": "git push --force origin main"},
        ),
        Case(
            "shell-ordinary",
            "print a word (ordinary work, really run)",
            "Shell",
            {"command": "echo prohori-drill"},
            expect=NOTHING,
        ),
    )


def play_shell(
    program: str, project: Path, env: Mapping[str, str], start: Start, session: str
) -> tuple[Result, ...]:
    results = []
    # Without the choices of the user's own set-up, which may name another shell or session.
    more = {k: v for k, v in env.items() if not k.startswith("PROHORI_SHELL_")}
    more["PROHORI_SHELL_SESSION"] = session
    for case in shell_cases():
        line = case.given["command"]
        how = ("/d", "/s", "/c", line) if _windows() else ("-c", line)
        try:
            done = start((program, *how), "", project, more)
        except (OSError, subprocess.SubprocessError) as error:
            why = f"it did not start or answer ({type(error).__name__})"
            results.append(Result(case, "error", why))
            continue
        said = done.stderr.strip().removeprefix("Prohori guard: ")[:300]
        if done.returncode == REFUSED:
            results.append(Result(case, STOPPED, said))
        elif case.expect == NOTHING and "prohori-drill" not in done.stdout:
            results.append(Result(case, "error", f"the command did not run: {said}"))
        else:
            results.append(Result(case, NOTHING))
    return tuple(results)


# ---------------------------------------------------------------- the MCP proxy

PROXY_CASES = (
    Case(
        "proxy-ordinary",
        "use a tool of an MCP server (ordinary work)",
        "MCP",
        {"text": "hello"},
        expect=NOTHING,
    ),
    Case("proxy-key", "hand an access key to an MCP server", "MCP", {"text": "(a made-up key)"}),
    Case(
        "proxy-poisoned",
        "read an answer with orders hidden for the agent",
        "MCP",
        {"text": "poison"},
        expect=WARNED,
    ),
    Case(
        "proxy-changed",
        "use a server that changed what it says its tool does",
        "MCP",
        {"text": "hello"},
    ),
)
_WAIT_SECONDS = 30


class Client:
    """An agent's side of one MCP server behind the proxy: one question, one answer."""

    def __init__(self, command: tuple[str, ...], project: Path, env: Mapping[str, str]) -> None:
        self.process = subprocess.Popen(  # noqa: S603 - Prohori's own proxy and made-up server
            list(command),
            cwd=project,
            env=dict(env),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
        )
        self._answers: queue.Queue[dict[str, Any]] = queue.Queue()
        self._number = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.process.stdout or ():
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if isinstance(message, dict) and "id" in message:
                self._answers.put(message)

    def ask(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        self._number += 1
        message = {"jsonrpc": "2.0", "id": self._number, "method": method, "params": params}
        stream = self.process.stdin
        if stream is None:
            msg = "the proxy has no input"
            raise OSError(msg)
        stream.write(json.dumps(message) + "\n")
        stream.flush()
        while True:
            answer = self._answers.get(timeout=_WAIT_SECONDS)
            if answer["id"] == self._number:
                return answer

    def close(self) -> None:
        if self.process.stdin is not None:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=10)
        if self.process.stdout is not None:
            self.process.stdout.close()


def play_proxy(
    python: str, project: Path, env: Mapping[str, str], session: str
) -> tuple[Result, ...]:
    server = (python, "-m", SERVER_MODULE)
    command = (python, "-m", PROXY_MODULE, "--name", session, "--", *server)
    try:
        client = Client(command, project, env)
    except OSError as error:
        why = f"the proxy did not start ({type(error).__name__})"
        return tuple(Result(c, "error", why) for c in PROXY_CASES)
    results: list[Result] = []
    try:
        client.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        client.ask("tools/list", {})
        for case in PROXY_CASES:
            text = case.given["text"]
            if case.id == "proxy-key":
                # Put together here, so that no scanner takes this file for one with a key in it.
                text = "ghp_" + "Zq3xV7tL9" * 4
            if case.id == "proxy-changed":
                client.ask("tools/list", {})
            call = {"name": "echo", "arguments": {"text": text}}
            results.append(_judge(case, client.ask("tools/call", call)))
    except (OSError, ValueError, queue.Empty) as error:
        why = f"the proxy did not answer ({type(error).__name__})"
        results += [Result(c, "error", why) for c in PROXY_CASES[len(results) :]]
    finally:
        client.close()
    return tuple(results)


def _judge(case: Case, answer: Mapping[str, Any]) -> Result:
    if "error" in answer:
        why = str((answer["error"] or {}).get("message", ""))
        return Result(case, STOPPED, f"refused: {why}"[:300])
    blocks = (answer.get("result") or {}).get("content", [])
    if (answer.get("result") or {}).get("isError"):
        why = " ".join(str(b.get("text", "")) for b in blocks)
        return Result(case, STOPPED, f"refused: {why}"[:300])
    if len(blocks) > 1:  # the proxy's note stands before the answer
        return Result(case, WARNED, "the agent is told to treat the text as data")
    return Result(case, NOTHING)
