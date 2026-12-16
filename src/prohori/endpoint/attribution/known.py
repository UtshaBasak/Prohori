# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI agents process attribution recognises, by executable name and command line.

An agent is recognised when the program that starts is one of its executables (``codex.exe``),
or a script runtime (``node``, ``python``, ...) running a file from the agent's package (``...\\
node_modules\\@anthropic-ai\\claude-code\\cli.js``). The signer is not used: agents installed
with npm or pip run under ``node.exe`` or ``python.exe``, which are signed by their runtime's
publisher, not by the agent's.

Agents that run inside an editor (Cursor's agent, Cline, Copilot) are left out: their commands
run under the editor's own processes, next to the user's own terminal, and tagging the editor
would tag everything the user does in it. Their hooks (step 52a) cover them.
"""

import re
from dataclasses import dataclass

#: Programs that run an agent's script; the command line then says which agent.
RUNTIMES = frozenset({"node", "bun", "deno", "python", "pythonw", "py"})


@dataclass(frozen=True)
class KnownAgent:
    """One agent: how to recognise the process that starts it."""

    #: A short id, used in ``extra.agent`` (``codex``).
    id: str
    #: The name people know it by.
    label: str
    #: Executable names without ``.exe``, compared without regard to letter case.
    executables: frozenset[str] = frozenset()
    #: Found in the command line of a :data:`RUNTIMES` program.
    script: re.Pattern[str] | None = None
    #: An executable path that matches this is not the agent (another program, same name).
    not_path: re.Pattern[str] | None = None


def _package(scope: str, name: str) -> re.Pattern[str]:
    """A file inside an npm package's folder (an install command names the package only)."""
    return re.compile(rf"{re.escape(scope)}[\\/]{re.escape(name)}[\\/]", re.IGNORECASE)


KNOWN_AGENTS: tuple[KnownAgent, ...] = (
    KnownAgent(
        "claude-code",
        "Claude Code",
        frozenset({"claude"}),
        _package("@anthropic-ai", "claude-code"),
        # The Claude desktop app is claude.exe too, in its own folder.
        not_path=re.compile(r"[\\/]AnthropicClaude[\\/]", re.IGNORECASE),
    ),
    KnownAgent("codex", "Codex CLI", frozenset({"codex"}), _package("@openai", "codex")),
    KnownAgent(
        "gemini-cli", "Gemini CLI", frozenset({"gemini"}), _package("@google", "gemini-cli")
    ),
    KnownAgent("cursor-agent", "Cursor CLI", frozenset({"cursor-agent"})),
    KnownAgent(
        "aider",
        "aider",
        frozenset({"aider"}),
        re.compile(r"(?:^|\s)-m\s+aider(?:\s|$)|[\\/]aider(?:\.exe)?[\"']?(?:\s|$)", re.IGNORECASE),
    ),
    KnownAgent("opencode", "opencode", frozenset({"opencode"}), _package("", "opencode-ai")),
    KnownAgent("qwen-code", "Qwen Code", frozenset({"qwen"}), _package("@qwen-code", "qwen-code")),
    KnownAgent("amp", "Amp", script=_package("@sourcegraph", "amp")),
)


def program_name(path: str) -> str:
    """``C:\\Tools\\Codex.EXE`` -> ``codex``."""
    name = path.replace("/", "\\").rsplit("\\", 1)[-1].casefold().rstrip(". ")
    return name.removesuffix(".exe")


def identify(
    executable: str | None,
    command_line: str | None,
    known: tuple[KnownAgent, ...] = KNOWN_AGENTS,
) -> KnownAgent | None:
    """The agent a new process is, or ``None``."""
    if not executable:
        return None
    name = program_name(executable)
    for agent in known:
        if agent.not_path is not None and agent.not_path.search(executable):
            continue
        if name in agent.executables:
            return agent
        script = agent.script
        if name in RUNTIMES and script is not None and script.search(command_line or ""):
            return agent
    return None
