# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The guard's settings: built-in defaults, or the installed policy's ``guard`` section.

Plain data with no imports, so the hook can use the defaults without loading the policy model.
"""

from dataclasses import dataclass

#: A recursive delete of more files than this is asked about (and staged). Folders that tools
#: rebuild (``node_modules``, ``.venv``, caches) are not counted.
DEFAULT_BULK_DELETE_FILES = 100
#: More changing calls than this in one window pause the session. Real coding-agent sessions
#: (8 sessions, 8,345 changing calls, measured 2026-12-12) peaked at 16 in a minute, so the
#: default leaves 2.5 times that.
DEFAULT_VELOCITY_ACTIONS = 40
DEFAULT_VELOCITY_WINDOW_SECONDS = 60.0
#: Snapshots: a file larger than this, or an action whose copies would take more, is not kept
#: (and the guard asks first); the store keeps snapshots for this many days and within this
#: total size, removing the oldest first.
DEFAULT_SNAPSHOT_FILE_BYTES = 32 * 1024 * 1024
DEFAULT_SNAPSHOT_ACTION_BYTES = 64 * 1024 * 1024
DEFAULT_SNAPSHOT_TOTAL_BYTES = 1024 * 1024 * 1024
DEFAULT_SNAPSHOT_KEEP_DAYS = 14


@dataclass(frozen=True)
class McpRule:
    """``guard.mcp[]``: what one MCP tool (``*``: every tool of the server) may reach. A tool
    no rule names is not limited; ``deny`` refuses it outright."""

    server: str
    tool: str = "*"
    #: Folders the tool's path arguments must be inside (``None``: not limited).
    paths: tuple[str, ...] | None = None
    #: Hosts its URL arguments may name; ``*.example.com`` takes subdomains (``None``: not
    #: limited).
    hosts: tuple[str, ...] | None = None
    deny: bool = False


#: Network modes (step 53a): ``open`` checks nothing more; ``ask`` asks before a command reaches
#: a host that is not on the allow-list; ``allowlist`` refuses it.
NETWORK_MODES = ("open", "ask", "allowlist")
DEFAULT_NETWORK_MODE = "ask"
#: Names an agent goes by in the policy: the hook's names, and process attribution's (step 52c);
#: the attribution names that differ are mapped to the hook's.
AGENT_ALIASES = {"gemini-cli": "gemini", "cursor-agent": "cursor"}
NETWORK_AGENT_NAMES = frozenset(
    {
        "claude-code",
        "cursor",
        "gemini",
        "codex",
        "cline",
        "aider",
        "opencode",
        "qwen-code",
        "amp",
        *AGENT_ALIASES,
    }
)


#: The project-folder boundary (step 53b): ``off``; ``ask`` before a write or delete outside the
#: agent's project folder; ``deny`` refuses it.
BOUNDARY_MODES = ("off", "ask", "deny")
DEFAULT_BOUNDARY_MODE = "ask"


@dataclass(frozen=True)
class NetworkRule:
    """``guard.network.agents[]``: one agent's own mode and extra hosts."""

    agent: str
    mode: str | None = None
    allow: tuple[str, ...] = ()


@dataclass(frozen=True)
class GuardSettings:
    #: The policy's ``protected_paths``, as written there.
    extra_protected: tuple[str, ...] = ()
    bulk_delete_files: int = DEFAULT_BULK_DELETE_FILES
    velocity_actions: int = DEFAULT_VELOCITY_ACTIONS
    velocity_window_seconds: float = DEFAULT_VELOCITY_WINDOW_SECONDS
    snapshot_file_bytes: int = DEFAULT_SNAPSHOT_FILE_BYTES
    snapshot_action_bytes: int = DEFAULT_SNAPSHOT_ACTION_BYTES
    snapshot_total_bytes: int = DEFAULT_SNAPSHOT_TOTAL_BYTES
    snapshot_keep_days: int = DEFAULT_SNAPSHOT_KEEP_DAYS
    #: Paths (patterns) where secrets are expected, such as test fixtures: not checked.
    secret_allow_paths: tuple[str, ...] = ()
    #: Allow-lists for MCP tools run through the proxy (step 50b).
    mcp_rules: tuple[McpRule, ...] = ()
    #: Where agents' commands may connect (step 53a).
    network_mode: str = DEFAULT_NETWORK_MODE
    network_builtin: bool = True
    network_allow: tuple[str, ...] = ()
    network_agents: tuple[NetworkRule, ...] = ()
    #: Writes outside the agent's project folder (step 53b).
    boundary_mode: str = DEFAULT_BOUNDARY_MODE
    boundary_allow: tuple[str, ...] = ()
    #: Names of packages agents install (step 57a): ``off`` or ``ask``, names that are fine
    #: (``*`` allowed), and how the user's private packages start.
    packages_mode: str = "ask"
    packages_allow: tuple[str, ...] = ()
    packages_internal: tuple[str, ...] = ()
    #: Ask the public registry about names that are not popular (step 57c); off by default.
    packages_online: bool = False
    #: Sites that imitate a known one (step 59b): ``off`` or ``ask``, and sites that are fine.
    links_mode: str = "ask"
    links_allow: tuple[str, ...] = ()
    #: What one session may use before it is paused (step 81b); ``None``: no limit.
    budget_changes: int | None = None
    budget_tokens: int | None = None


DEFAULT_SETTINGS = GuardSettings()
