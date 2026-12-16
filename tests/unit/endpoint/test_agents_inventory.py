# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup against synthetic profiles (step 51a): each supported tool's files,
written for Prohori in a temporary folder with made-up keys, and what is found in them.

No real profile is read: every place (home, %APPDATA%, %LOCALAPPDATA%, Program Files, the
projects) points into ``tmp_path``, and the PC's sockets, access lists and registry are
replaced.
"""

# ruff: noqa: S104 - listening addresses are what is tested
import json
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.agents import inventory
from prohori.endpoint.agents.context import Places
from prohori.endpoint.agents.exposure import Listener
from prohori.endpoint.agents.model import FileStatus, Finding, Inventory, Kind, Risk
from tests.unit.endpoint.test_guard_dlp import FAKES, GITHUB, rnd


def places(
    tmp_path: Path,
    *,
    which: Callable[[str], str | None] = lambda _name: None,
    writers: Callable[[str], list[str] | None] = lambda _path: [],
    listeners: Callable[[], list[Listener] | None] = list,
    saved_env: Callable[[str], list[tuple[str, str]]] = lambda _name: [],
    env: dict[str, str] | None = None,
) -> Places:
    home = tmp_path / "home"
    project = tmp_path / "work" / "project"
    for folder in (home, project):
        folder.mkdir(parents=True, exist_ok=True)
    return Places(
        home=str(home),
        appdata=str(home / "AppData" / "Roaming"),
        localappdata=str(home / "AppData" / "Local"),
        programdata=str(tmp_path / "ProgramData"),
        programfiles=(str(tmp_path / "Program Files"),),
        projects=(str(project),),
        env=env or {},
        which=which,
        writers=writers,
        listeners=listeners,
        saved_env=saved_env,
    )


def put(path: Path | str, content: object) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content, indent=2)
    path.write_text(text, encoding="utf-8")
    return path


def home(p: Places) -> Path:
    return Path(p.home)


def project(p: Places) -> Path:
    return Path(p.projects[0])


def of(found: Inventory, kind: Kind, agent: str | None = None) -> list[Finding]:
    return [f for f in found.findings if f.kind is kind and (agent is None or f.agent == agent)]


def wheres(found: Inventory, kind: Kind, agent: str | None = None) -> set[str]:
    return {f.where for f in of(found, kind, agent)}


HOOKED = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": "python",
                        "args": ["-m", "prohori.endpoint.guard.hook"],
                    }
                ],
            }
        ]
    }
}


# ---------------------------------------------------------------- nothing there


def test_an_empty_profile_has_no_agents(tmp_path: Path) -> None:
    found = inventory.check(places(tmp_path))
    assert found.agents == ()
    assert found.findings == ()
    assert found.as_dict()["summary"] == {
        "agents": 0,
        "findings": {"high": 0, "medium": 0, "low": 0},
    }


# ---------------------------------------------------------------- Claude Code


def test_claude_code_risky_user_settings(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".claude" / "settings.json",
        {
            "permissions": {
                "defaultMode": "bypassPermissions",
                "allow": ["Read", "Bash(*)", "mcp__*"],
            },
            "skipDangerousModePermissionPrompt": True,
            "sandbox": {"autoAllowBashIfSandboxed": True},
            "enableAllProjectMcpServers": True,
            "env": {"ANTHROPIC_API_KEY": FAKES["anthropic-key"][0], "DEBUG": "1"},
            "unknownFutureKey": {"anything": [1, 2]},
        },
    )
    found = inventory.check(p)
    assert [a.id for a in found.agents] == ["claude-code"]
    approve = {f.where: f.risk for f in of(found, Kind.AUTO_APPROVE)}
    assert approve == {
        "permissions.defaultMode": Risk.HIGH,
        "skipDangerousModePermissionPrompt": Risk.LOW,
        "sandbox.autoAllowBashIfSandboxed": Risk.LOW,
        "enableAllProjectMcpServers": Risk.MEDIUM,
    }
    broad = {f.where: f.risk for f in of(found, Kind.BROAD_ALLOW)}
    assert broad == {"permissions.allow[1]": Risk.HIGH, "permissions.allow[2]": Risk.MEDIUM}
    (secret,) = of(found, Kind.PLAIN_SECRET)
    assert (secret.where, secret.risk) == ("env.ANTHROPIC_API_KEY", Risk.MEDIUM)
    assert secret.detail.startswith("[REDACTED:")
    assert of(found, Kind.NO_GUARD_HOOK)[0].command == "prohori guard hook-config"


@pytest.mark.parametrize(
    ("mode", "risk"),
    [("bypassPermissions", Risk.MEDIUM), ("auto", Risk.LOW), ("acceptEdits", Risk.LOW)],
)
def test_modes_in_project_files_count_for_less(tmp_path: Path, mode: str, risk: Risk) -> None:
    p = places(tmp_path)
    put(project(p) / ".claude" / "settings.local.json", {"permissions": {"defaultMode": mode}})
    put(home(p) / ".claude" / "settings.json", HOOKED)
    (finding,) = of(inventory.check(p), Kind.AUTO_APPROVE)
    assert finding.risk is risk
    if mode != "acceptEdits":
        assert "ignore this mode in project files" in finding.why


@pytest.mark.parametrize("where", ["user", "managed", "project", "local"])
def test_the_guard_hook_in_any_layer_counts(tmp_path: Path, where: str) -> None:
    p = places(tmp_path)
    paths = {
        "user": home(p) / ".claude" / "settings.json",
        "managed": Path(p.programfiles[0]) / "ClaudeCode" / "managed-settings.json",
        "project": project(p) / ".claude" / "settings.json",
        "local": project(p) / ".claude" / "settings.local.json",
    }
    (home(p) / ".claude").mkdir(parents=True, exist_ok=True)
    put(paths[where], HOOKED)
    assert of(inventory.check(p), Kind.NO_GUARD_HOOK) == []


def test_claude_mcp_servers_where_each_comes_from(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(home(p) / ".claude" / "settings.json", HOOKED)
    token = GITHUB
    put(
        home(p) / ".claude.json",
        {
            "oauthAccount": {"emailAddress": "someone@example.com", "accessToken": token},
            "mcpServers": {
                "latest": {"command": "npx", "args": ["-y", "@example/server"]},
                "pinned": {"command": "npx", "args": ["-y", "@example/server@1.2.3"]},
                "git": {"command": "npx", "args": ["github:someone/server"]},
                "remote": {"type": "http", "url": "https://mcp.example.com/", "headers": {}},
                "local": {"command": "node", "args": ["server.js"], "env": {"GITHUB_TOKEN": token}},
                "wrapped": {
                    "command": "python",
                    "args": ["-m", "prohori.endpoint.mcp.run", "--name", "w", "--", "uvx", "fetch"],
                },
            },
            "projects": {
                str(project(p)): {
                    "mcpServers": {"proj": {"command": "uvx", "args": ["tool==1.0"]}}
                },
            },
        },
    )
    put(project(p) / ".mcp.json", {"mcpServers": {"shared": {"command": "uvx", "args": ["x"]}}})
    found = inventory.check(p)
    (agent,) = found.agents
    servers = {s.name: s for s in agent.servers}
    assert set(servers) == {
        "latest",
        "pinned",
        "git",
        "remote",
        "local",
        "wrapped",
        "proj",
        "shared",
    }
    assert servers["remote"].transport == "http"
    assert servers["wrapped"].wrapped
    assert servers["wrapped"].package == "fetch"
    assert wheres(found, Kind.UNPINNED_PACKAGE) == {
        "mcpServers.latest",
        "mcpServers.wrapped",
        "mcpServers.shared",
    }
    assert wheres(found, Kind.UNKNOWN_SOURCE) == {"mcpServers.git"}
    # only the MCP entries of ~/.claude.json are read: the account's token is not reported
    assert wheres(found, Kind.PLAIN_SECRET) == {"mcpServers.local.env.GITHUB_TOKEN"}
    unwrapped = {(f.path, f.where): f for f in of(found, Kind.UNWRAPPED_MCP)}
    state = unwrapped[(str(home(p) / ".claude.json"), "mcpServers")]
    assert state.detail == "git, latest, local, pinned"
    assert state.command == f'prohori mcp wrap "{home(p) / ".claude.json"}"'
    assert unwrapped[(str(home(p) / ".claude.json"), f"projects[{project(p)}].mcpServers")]
    assert (str(project(p) / ".mcp.json"), "mcpServers") in unwrapped
    text = json.dumps(found.as_dict())
    assert token not in text
    assert "someone@example.com" not in text


def test_a_shared_project_file_makes_a_secret_high(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(home(p) / ".claude" / "settings.json", HOOKED)
    put(
        project(p) / ".mcp.json",
        {"mcpServers": {"s": {"command": "node", "args": ["s.js"], "env": {"API_KEY": rnd(24)}}}},
    )
    (secret,) = of(inventory.check(p), Kind.PLAIN_SECRET)
    assert secret.risk is Risk.HIGH
    assert "committed" in secret.why


# ---------------------------------------------------------------- the other tools


def test_claude_desktop_both_installs(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        Path(p.appdata) / "Claude" / "claude_desktop_config.json",
        {"mcpServers": {"a": {"command": "npx", "args": ["-y", "a"]}}},
    )
    store = (
        Path(p.localappdata)
        / "Packages"
        / "Claude_pzs8sxrjxfjjc"
        / "LocalCache"
        / "Roaming"
        / "Claude"
    )
    put(
        store / "claude_desktop_config.json",
        {"mcpServers": {"b": {"command": "uvx", "args": ["b"]}}},
    )
    found = inventory.check(p)
    (agent,) = found.agents
    assert agent.id == "claude-desktop"
    assert {s.name for s in agent.servers} == {"a", "b"}
    assert len(of(found, Kind.UNPINNED_PACKAGE)) == 2


def test_cursor(tmp_path: Path) -> None:
    p = places(tmp_path)
    cursor = home(p) / ".cursor"
    put(cursor / "mcp.json", {"mcpServers": {"x": {"command": "npx", "args": ["x@1.0.0"]}}})
    put(
        cursor / "permissions.json",
        '{\n // mine\n "terminalAllowlist": ["git", "*"],\n "mcpAllowlist": ["*:*"],\n}',
    )
    put(cursor / "cli-config.json", {"permissions": {"allow": ["Shell(ls)", "Shell(*)"]}})
    put(project(p) / ".cursor" / "cli.json", {"permissions": {"allow": ["Shell(**)"]}})
    (Path(p.appdata) / "Cursor").mkdir(parents=True)
    found = inventory.check(p)
    assert wheres(found, Kind.BROAD_ALLOW, "cursor") == {
        "terminalAllowlist[1]",
        "mcpAllowlist[0]",
        "permissions.allow[1]",
        "permissions.allow[0]",
    }
    assert any("run mode" in u for u in found.not_checked)


def test_windsurf_and_devin(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".codeium" / "windsurf" / "mcp_config.json",
        {"mcpServers": {"old": {"serverUrl": "https://example.com/mcp"}}},
    )
    devin = Path(p.appdata) / "devin"
    put(devin / "mcp_config.json", {"mcpServers": {"new": {"command": "npx", "args": ["-y", "n"]}}})
    put(
        devin / "config.json",
        {"permission_mode": "bypass", "permissions": {"allow": ["Exec(*)", "mcp__*"]}},
    )
    found = inventory.check(p)
    (agent,) = found.agents
    assert agent.id == "windsurf"
    assert {s.name: s.transport for s in agent.servers} == {"old": "http", "new": "stdio"}
    assert wheres(found, Kind.AUTO_APPROVE) == {"permission_mode"}
    assert wheres(found, Kind.BROAD_ALLOW) == {"permissions.allow[0]", "permissions.allow[1]"}


def test_vscode_settings_and_mcp_files(tmp_path: Path) -> None:
    p = places(tmp_path)
    user = Path(p.appdata) / "Code" / "User"
    put(
        user / "settings.json",
        '{\n  // agent settings\n  "chat.tools.global.autoApprove": true,\n'
        '  "chat.tools.terminal.autoApprove": {"/.*/": true, "rm": false, "git status": true},\n}',
    )
    put(
        user / "mcp.json",
        {"servers": {"u": {"type": "stdio", "command": "npx", "args": ["-y", "u"]}}, "inputs": []},
    )
    put(
        project(p) / ".vscode" / "mcp.json",
        {
            "inputs": [{"type": "promptString", "id": "token", "password": True}],
            "servers": {
                "ref": {
                    "type": "http",
                    "url": "https://mcp.example.com",
                    "headers": {"Authorization": "Bearer ${input:token}"},
                },
                "plain": {
                    "type": "http",
                    "url": "https://mcp.example.com",
                    "headers": {"Authorization": f"Bearer {rnd(30)}"},
                },
            },
        },
    )
    found = inventory.check(p)
    assert [a.id for a in found.agents] == ["vscode"]
    assert wheres(found, Kind.AUTO_APPROVE) == {"chat.tools.global.autoApprove"}
    assert wheres(found, Kind.BROAD_ALLOW) == {"chat.tools.terminal.autoApprove[/.*/]"}
    (secret,) = of(found, Kind.PLAIN_SECRET)
    assert (secret.where, secret.risk) == ("servers.plain.headers.Authorization", Risk.HIGH)
    assert wheres(found, Kind.UNPINNED_PACKAGE) == {"servers.u"}


def test_the_terminal_rules_switch_off_turns_the_rules_off(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        Path(p.appdata) / "Code" / "User" / "settings.json",
        {
            "chat.tools.terminal.enableAutoApprove": False,
            "chat.tools.terminal.autoApprove": {"/.*/": True},
        },
    )
    assert of(inventory.check(p), Kind.BROAD_ALLOW) == []


def test_copilot_cline_and_roo(tmp_path: Path) -> None:
    p = places(tmp_path)
    extensions = home(p) / ".vscode" / "extensions"
    for name in (
        "github.copilot-chat-0.30.0",
        "saoudrizwan.claude-dev-3.20.0",
        "rooveterinaryinc.roo-cline-3.25.0",
    ):
        (extensions / name).mkdir(parents=True)
    put(
        home(p) / ".copilot" / "mcp-config.json",
        {"mcpServers": {"c": {"command": "npx", "args": ["c@2.0.0"]}}},
    )
    storage = Path(p.appdata) / "Code" / "User" / "globalStorage"
    put(
        storage / "saoudrizwan.claude-dev" / "settings" / "cline_mcp_settings.json",
        {
            "mcpServers": {
                "cl": {"command": "node", "args": ["a.js"], "autoApprove": ["read", "write"]}
            }
        },
    )
    put(
        storage / "rooveterinaryinc.roo-cline" / "settings" / "mcp_settings.json",
        {"mcpServers": {"ro": {"command": "node", "args": ["b.js"], "alwaysAllow": []}}},
    )
    put(
        project(p) / ".roo" / "mcp.json",
        {"mcpServers": {"rp": {"command": "node", "args": ["c.js"], "alwaysAllow": ["run"]}}},
    )
    found = inventory.check(p)
    assert {a.id for a in found.agents} == {"vscode", "copilot", "cline", "roo-code"}
    assert wheres(found, Kind.AUTO_APPROVE, "cline") == {"mcpServers.cl.autoApprove"}
    assert wheres(found, Kind.AUTO_APPROVE, "roo-code") == {"mcpServers.rp.alwaysAllow"}
    assert any(u.startswith("Cline:") for u in found.not_checked)
    assert any(u.startswith("Roo Code:") for u in found.not_checked)


def test_continue(tmp_path: Path) -> None:
    p = places(tmp_path)
    key = FAKES["openai-key"][0]
    put(
        home(p) / ".continue" / "config.yaml",
        f"name: mine\nmodels:\n  - name: gpt\n    provider: openai\n    apiKey: {key}\n"
        "mcpServers:\n  - name: fs\n    command: npx\n    args: [-y, fs-server]\n",
    )
    put(
        project(p) / ".continue" / "mcpServers" / "db.yaml",
        "name: db\nmcpServers:\n  - name: db\n    command: uvx\n    args: [db==1.0]\n",
    )
    put(project(p) / ".continue" / "mcpServers" / "notes.txt", "not a server")
    found = inventory.check(p)
    (agent,) = found.agents
    assert {s.name for s in agent.servers} == {"fs", "db"}
    assert wheres(found, Kind.PLAIN_SECRET) == {"models[0].apiKey"}
    assert wheres(found, Kind.UNPINNED_PACKAGE) == {"mcpServers.fs"}


def test_codex(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".codex" / "config.toml",
        'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n'
        '[profiles.fast]\napproval_policy = "never"\n'
        '[profiles.careful]\napproval_policy = "on-request"\n'
        f'[model_providers.mine]\nexperimental_bearer_token = "{rnd(32)}"\n'
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs"]\n'
        'default_tools_approval_mode = "approve"\n'
        '[mcp_servers.docs.tools.search]\napproval_mode = "prompt"\n',
    )
    found = inventory.check(p)
    approve = {f.where: f.risk for f in of(found, Kind.AUTO_APPROVE)}
    assert approve == {
        "approval_policy": Risk.HIGH,
        "profiles.fast.approval_policy": Risk.MEDIUM,
        "mcp_servers.docs.default_tools_approval_mode": Risk.MEDIUM,
    }
    assert wheres(found, Kind.PLAIN_SECRET) == {"model_providers.mine.experimental_bearer_token"}
    assert wheres(found, Kind.UNPINNED_PACKAGE) == {"mcp_servers.docs"}


def test_gemini(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".gemini" / "settings.json",
        {
            "general": {"defaultApprovalMode": "auto_edit"},
            "tools": {"allowed": ["read_file", "run_shell_command"]},
            "mcpServers": {"t": {"command": "node", "args": ["t.js"], "trust": True}},
        },
    )
    found = inventory.check(p)
    assert wheres(found, Kind.AUTO_APPROVE) == {"general.defaultApprovalMode", "mcpServers.t.trust"}
    assert wheres(found, Kind.BROAD_ALLOW) == {"tools.allowed[1]"}


def test_aider(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        project(p) / ".aider.conf.yml",
        f"yes-always: true\nopenai-api-key: {rnd(40)}\napi-key:\n  - gemini={rnd(39)}\n"
        f"set-env:\n  - MY_SERVICE_TOKEN={rnd(30)}\nmodel: sonnet\n",
    )
    found = inventory.check(
        replace(p, which=lambda name: "/bin/aider" if name == "aider" else None)
    )
    assert wheres(found, Kind.AUTO_APPROVE) == {"yes-always"}
    assert wheres(found, Kind.PLAIN_SECRET) == {"openai-api-key", "api-key[0]", "set-env[0]"}
    assert {f.risk for f in of(found, Kind.PLAIN_SECRET)} == {Risk.HIGH}


# ---------------------------------------------------------------- model servers


def test_ollama_host_from_every_place(tmp_path: Path) -> None:
    p = places(
        tmp_path,
        env={"OLLAMA_HOST": "0.0.0.0:11434"},
        saved_env=lambda name: [
            ("your user environment", "127.0.0.1"),
            ("the PC's environment", "[::]"),
        ],
    )
    (Path(p.localappdata) / "Programs" / "Ollama").mkdir(parents=True)
    found = inventory.check(p)
    assert wheres(found, Kind.OPEN_MODEL_SERVER) == {
        "OLLAMA_HOST in this prompt's environment",
        "OLLAMA_HOST in the PC's environment",
    }


def test_open_listeners_are_found_even_without_the_app(tmp_path: Path) -> None:
    p = places(
        tmp_path,
        listeners=lambda: [
            Listener("0.0.0.0", 1234, "LM Studio.exe"),
            Listener("::", 1234, "LM Studio.exe"),
            Listener("127.0.0.1", 11434, "ollama.exe"),
            Listener("0.0.0.0", 8080, "python.exe"),
        ],
    )
    found = inventory.check(p)
    (finding,) = of(found, Kind.OPEN_MODEL_SERVER)
    assert (finding.agent, finding.where, finding.risk) == ("lm-studio", "port 1234", Risk.HIGH)
    assert [a.id for a in found.agents] == ["lm-studio"]


def test_unreadable_sockets_are_said(tmp_path: Path) -> None:
    found = inventory.check(places(tmp_path, listeners=lambda: None))
    assert any("listening model servers" in u for u in found.not_checked)


# ---------------------------------------------------------------- files others may change


def test_writable_agent_files_are_one_finding_per_folder(tmp_path: Path) -> None:
    def writers(path: str) -> list[str]:
        return ["Authenticated Users"] if path.startswith(str(tmp_path / "work")) else []

    p = places(tmp_path, writers=writers)
    put(home(p) / ".claude" / "settings.json", HOOKED)
    put(home(p) / ".claude" / "CLAUDE.md", "mine")
    for name in ("CLAUDE.md", "AGENTS.md", "GEMINI.md"):
        put(project(p) / name, "instructions")
    put(project(p) / ".claude" / "settings.json", {})
    found = inventory.check(p)
    by_folder = {f.path: f for f in of(found, Kind.WRITABLE_BY_OTHERS)}
    assert set(by_folder) == {str(project(p)), str(project(p) / ".claude")}
    assert by_folder[str(project(p))].where == "AGENTS.md, CLAUDE.md, GEMINI.md"
    assert by_folder[str(project(p))].detail == "Authenticated Users"


# ---------------------------------------------------------------- broken and unknown files


@pytest.mark.parametrize(
    ("relative", "content", "reason"),
    [
        (".claude/settings.json", '{"permissions": {', "not valid JSON"),
        (".claude/settings.json", "[]", "not the expected layout"),
        (".claude.json", "// comment\n{}", "not valid JSON"),
        (".codex/config.toml", "approval_policy = ", "not valid TOML"),
        (".aider.conf.yml", "yes-always: [", "not valid YAML"),
        (".gemini/settings.json", '{"a": 1', "not valid JSON"),
    ],
)
def test_broken_files_are_not_checked_and_the_rest_goes_on(
    tmp_path: Path, relative: str, content: str, reason: str
) -> None:
    p = places(tmp_path, which=lambda name: f"/bin/{name}")
    put(home(p) / relative, content)
    put(home(p) / ".cursor" / "mcp.json", {"mcpServers": {"x": {"command": "npx", "args": ["x"]}}})
    found = inventory.check(p)
    broken = [f for a in found.agents for f in a.files if f.status is FileStatus.NOT_CHECKED]
    assert [f.path for f in broken] == [str(home(p) / relative)]
    assert broken[0].reason.startswith(reason)
    assert wheres(found, Kind.UNPINNED_PACKAGE, "cursor") == {"mcpServers.x"}


@pytest.mark.parametrize(
    ("relative", "content"),
    [
        # nine levels of ten aliases: parsed at once, a billion values if walked in full
        (
            ".aider.conf.yml",
            "a0: &a0 [x, y, z, w, v, u, t, s, r, q]\n"
            + "".join(f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 10))
            + "api-key: *a9\n",
        ),
        (".aider.conf.yml", "a: &a [*a]\napi-key: *a\n"),
        (".claude/settings.json", '{"env": ' + "[" * 3000 + "]" * 3000 + "}"),
    ],
)
def test_crafted_files_cannot_hang_or_crash_the_check(
    tmp_path: Path, relative: str, content: str
) -> None:
    p = places(tmp_path, which=lambda name: f"/bin/{name}")
    put(home(p) / relative, content)
    put(home(p) / ".cursor" / "mcp.json", {"mcpServers": {"x": {"command": "npx", "args": ["x"]}}})
    found = inventory.check(p)
    assert wheres(found, Kind.UNPINNED_PACKAGE, "cursor") == {"mcpServers.x"}


def test_lm_studio(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".lmstudio" / "mcp.json",
        {"mcpServers": {"l": {"command": "npx", "args": ["-y", "l"]}}},
    )
    found = inventory.check(p)
    assert [a.id for a in found.agents] == ["lm-studio"]
    assert wheres(found, Kind.UNPINNED_PACKAGE) == {"mcpServers.l"}


def test_odd_shapes_are_tolerated(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".claude" / "settings.json",
        {"permissions": "all", "env": ["x"], "sandbox": None, "hooks": {"PreToolUse": "x"}},
    )
    put(
        home(p) / ".claude.json",
        {
            "mcpServers": {
                "a": "not an entry",
                "b": {"command": 3},
                "c": {"command": "npx", "args": "x"},
            },
            "projects": {"x": None, "y": {"mcpServers": []}},
        },
    )
    found = inventory.check(p)
    assert found.agents[0].id == "claude-code"
    assert {s.name for s in found.agents[0].servers} == {"b", "c"}


# ---------------------------------------------------------------- secrets never shown


def test_no_secret_of_any_kind_is_ever_shown(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(home(p) / ".claude" / "settings.json", HOOKED)
    values = {kind: fake for kind, (fake, _near) in FAKES.items()}
    env = {f"VALUE_{i}": value for i, value in enumerate(values.values())}
    put(
        home(p) / ".claude.json",
        {"mcpServers": {"all": {"command": "node", "args": ["s.js"], "env": env}}},
    )
    found = inventory.check(p)
    assert len(of(found, Kind.PLAIN_SECRET)) >= len(values) - 1
    shown = json.dumps(found.as_dict())
    for kind, value in values.items():
        for piece in value.split():
            if len(piece) >= 12:
                assert piece not in shown, kind


def _everywhere(tmp_path: Path) -> tuple[Places, list[str]]:
    """A profile with every fake key, and a weak password, in every place a key can stand."""
    p = places(tmp_path)
    put(home(p) / ".claude" / "settings.json", HOOKED)
    password = "Sum" + "mer" + "2026"
    values = [fake for fake, _near in FAKES.values()]
    servers: dict[str, Any] = {}
    for index, value in enumerate([*values, password]):
        first = value.split()[-1] if " " in value else value
        servers[f"s{index}"] = {
            "command": "uvx",
            "args": [
                "--from",
                f"git+https://user:{first}@git.example.com/x.git",
                "tool",
                "--api-key",
                value,
                f"DB_PASSWORD={value}",
            ],
            "env": {"VALUE": value, "DB_PASSWORD": value},
        }
    put(home(p) / ".claude.json", {"mcpServers": servers})
    return p, [*values, password]


def _pieces(values: list[str]) -> list[str]:
    """The parts of each value that are the secret (not words such as "client_secret")."""
    return [
        piece.strip("\"'")
        for value in values
        for piece in value.split()
        if len(piece) >= 8 and any(c.isdigit() for c in piece)
    ]


def test_no_secret_in_any_place_is_ever_shown(tmp_path: Path) -> None:
    p, values = _everywhere(tmp_path)
    shown = json.dumps(inventory.check(p).as_dict())
    for piece in _pieces(values):
        assert piece not in shown


def test_finding_ids_are_stable(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(
        home(p) / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions"}}
    )
    first = [f.id for f in inventory.check(p).findings]
    second = [f.id for f in inventory.check(p).findings]
    assert first == second
    assert len(set(first)) == len(first)


def test_projects_claude_code_knows_are_checked(tmp_path: Path) -> None:
    p = places(tmp_path)
    other = tmp_path / "elsewhere"
    put(other / ".mcp.json", {"mcpServers": {"o": {"command": "npx", "args": ["o"]}}})
    put(home(p) / ".claude" / "settings.json", HOOKED)
    put(
        home(p) / ".claude.json",
        {"projects": {str(other): {}, str(tmp_path / "gone"): {}, p.home: {}}},
    )
    found = inventory.check(p)
    assert wheres(found, Kind.UNPINNED_PACKAGE) == {"mcpServers.o"}


def test_as_dict_round_trip_shape(tmp_path: Path) -> None:
    p = places(tmp_path)
    put(home(p) / ".claude" / "settings.json", {"permissions": {"defaultMode": "auto"}})
    data: dict[str, Any] = inventory.check(p).as_dict()
    assert set(data) == {"agents", "findings", "summary", "not_checked"}
    assert data["findings"][0]["risk"] == "medium"
    assert set(data["findings"][0]) == {
        "id",
        "kind",
        "agent",
        "risk",
        "title",
        "path",
        "where",
        "detail",
        "why",
        "fix",
        "command",
        "fix_kind",
    }


# ---------------------------------------------------------------- other agents' guard hooks (52a)


def _guard(agent: str) -> str:
    return f"py -m prohori.endpoint.guard.hook --agent {agent}"


def test_other_agents_without_the_guard_hook_are_reported(tmp_path: Path) -> None:
    p = places(tmp_path, which=lambda name: f"/bin/{name}")
    for folder in (".cursor", ".cline"):
        (home(p) / folder).mkdir(parents=True)
    found = inventory.check(p)
    assert wheres(found, Kind.NO_GUARD_HOOK, "cursor") == {"hooks.beforeShellExecution, preToolUse"}
    assert wheres(found, Kind.NO_GUARD_HOOK, "gemini-cli") == {"hooks.BeforeTool"}
    assert wheres(found, Kind.NO_GUARD_HOOK, "cline") == {"PreToolUse hook script"}
    codex = of(found, Kind.NO_GUARD_HOOK, "codex")
    assert [f.command for f in codex] == ["prohori guard hook-config --agent codex"]
    assert "trust it" in codex[0].fix


def test_other_agents_with_the_guard_hook_are_not_reported(tmp_path: Path) -> None:
    p = places(tmp_path, which=lambda name: f"/bin/{name}")
    put(
        home(p) / ".cursor" / "hooks.json",
        {"version": 1, "hooks": {"beforeShellExecution": [{"command": _guard("cursor")}]}},
    )
    put(
        home(p) / ".gemini" / "settings.json",
        {"hooks": {"BeforeTool": [{"hooks": [{"type": "command", "command": _guard("gemini")}]}]}},
    )
    put(
        home(p) / ".codex" / "config.toml",
        f'[[hooks.PreToolUse]]\nmatcher = "Bash"\n[[hooks.PreToolUse.hooks]]\n'
        f"type = \"command\"\ncommand = '{_guard('codex')}'\n",
    )
    put(home(p) / ".cline" / "hooks" / "PreToolUse", f"#!/bin/sh\n{_guard('cline')}\n")
    found = inventory.check(p)
    assert of(found, Kind.NO_GUARD_HOOK, "cursor") == []
    assert of(found, Kind.NO_GUARD_HOOK, "gemini-cli") == []
    assert of(found, Kind.NO_GUARD_HOOK, "codex") == []
    assert of(found, Kind.NO_GUARD_HOOK, "cline") == []
