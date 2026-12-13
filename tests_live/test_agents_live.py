# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup on a real Windows runner (step 51a).

Runs only on a disposable GitHub Windows runner (see ``conftest.py``). It builds fake agent
configurations in a temporary profile, gives one file a real "Everyone may write" access entry,
listens on a local port, and runs ``prohori agents check`` with the profile's folders pointed at
the temporary one. Nothing outside the temporary folder is changed.
"""

import sys

assert sys.platform == "win32"

import json
import os
import socket
import subprocess
from pathlib import Path

from tests.unit.endpoint.test_guard_dlp import GITHUB

from prohori.endpoint.agents import exposure
from prohori.endpoint.agents.context import _saved_env


def _put(path: Path, content: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = content if isinstance(content, str) else json.dumps(content)
    path.write_text(text, encoding="utf-8")


def test_a_real_access_list_with_everyone_writing(tmp_path: Path) -> None:
    path = tmp_path / "CLAUDE.md"
    path.write_text("instructions", encoding="utf-8")
    assert exposure.writers(str(path)) == []
    subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:(W)"], check=True, capture_output=True)
    assert exposure.writers(str(path)) == ["Everyone"]


def test_the_sockets_and_the_registry_are_read() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        found = exposure.listeners()
    assert found is not None
    mine = [item for item in found if item.port == port]
    assert mine
    assert mine[0].program.casefold().startswith("python")
    assert not exposure.is_open(mine[0].address)
    path = _saved_env("Path")
    assert any(label == "the PC's environment" for label, _value in path)


def test_the_command_on_a_fake_profile(tmp_path: Path) -> None:
    home = tmp_path / "home"
    project = tmp_path / "project"
    appdata = home / "AppData" / "Roaming"
    local = home / "AppData" / "Local"
    _put(home / ".claude" / "settings.json", {"permissions": {"defaultMode": "bypassPermissions"}})
    _put(
        home / ".claude.json",
        {
            "mcpServers": {
                "gh": {
                    "command": "npx",
                    "args": ["-y", "gh-server"],
                    "env": {"GITHUB_TOKEN": GITHUB},
                }
            },
            "projects": {str(project): {}},
        },
    )
    _put(
        appdata / "Code" / "User" / "settings.json",
        '{\n // mine\n "chat.tools.global.autoApprove": true,\n}',
    )
    _put(
        home / ".codex" / "config.toml",
        'approval_policy = "never"\nsandbox_mode = "danger-full-access"\n',
    )
    _put(project / "CLAUDE.md", "instructions")
    subprocess.run(
        ["icacls", str(project / "CLAUDE.md"), "/grant", "*S-1-1-0:(W)"],
        check=True,
        capture_output=True,
    )
    env = {
        **os.environ,
        "USERPROFILE": str(home),
        "HOME": str(home),
        "APPDATA": str(appdata),
        "LOCALAPPDATA": str(local),
        "OLLAMA_HOST": "0.0.0.0",  # noqa: S104 - what is tested
    }
    (local / "Programs" / "Ollama").mkdir(parents=True)
    result = subprocess.run(
        [sys.executable, "-m", "prohori", "agents", "check", "-f", "json"],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 3, result.stderr
    assert GITHUB not in result.stdout
    data = json.loads(result.stdout)
    agents = {a["id"] for a in data["agents"]}
    assert {"claude-code", "vscode", "codex", "ollama"} <= agents
    kinds = {(f["agent"], f["kind"]) for f in data["findings"]}
    assert ("claude-code", "auto-approve") in kinds
    assert ("claude-code", "plain-secret") in kinds
    assert ("claude-code", "unpinned-package") in kinds
    assert ("claude-code", "no-guard-hook") in kinds
    assert ("vscode", "auto-approve") in kinds
    assert ("codex", "auto-approve") in kinds
    assert ("ollama", "open-model-server") in kinds
    writable = [f for f in data["findings"] if f["kind"] == "writable-by-others"]
    assert [(f["path"], f["detail"]) for f in writable] == [(str(project), "Everyone")]
    print(json.dumps(data["summary"]))


def test_a_user_environment_fix_round_trips(tmp_path: Path) -> None:
    """Step 51b: the loopback fix on a real HKCU environment value with a random name, through
    the real registry, then undone; the value is removed afterwards."""
    import secrets

    from tests.unit.endpoint.test_agents_inventory import places

    from prohori.cli.guard import hook_settings
    from prohori.endpoint.agents.fixes import Fixer
    from prohori.endpoint.agents.model import Finding, Kind, Risk
    from prohori.endpoint.guard.registry import ENVIRONMENT_KEYS, REG_EXPAND_SZ, Value, WinRegistry
    from prohori.endpoint.os.windows import WindowsOS

    registry = WinRegistry()
    key = ENVIRONMENT_KEYS["user"]
    name = f"PROHORI_LIVE_{secrets.token_hex(4).upper()}"
    registry.set_value(key, name, Value(REG_EXPAND_SZ, "0.0.0.0:11434"))
    try:
        fixer = Fixer(
            WindowsOS(),
            root=tmp_path / "agents",
            python=sys.executable,
            hook_settings=hook_settings(sys.executable),
            registry=registry,
        )
        finding = Finding(
            Kind.OPEN_MODEL_SERVER,
            "ollama",
            Risk.HIGH,
            "t",
            "",
            "w",
            "",
            "why",
            "fix",
            fix_kind="loopback",
            target=(name,),
        )
        action = fixer.apply(fixer.plan(finding, places(tmp_path)))
        value = (registry.values(key) or {})[name]
        assert (value.kind, value.data) == (REG_EXPAND_SZ, "127.0.0.1:11434")
        fixer.undo(action)
        value = (registry.values(key) or {})[name]
        assert (value.kind, value.data) == (REG_EXPAND_SZ, "0.0.0.0:11434")
    finally:
        registry.delete_value(key, name)
    assert name not in (registry.values(key) or {})


def test_a_key_moves_into_credential_manager_and_back(tmp_path: Path) -> None:
    """Step 51c: a key in a fake ``.claude.json`` moved into the real Windows Credential Manager
    (an entry with a random name), read back the way the proxy reads it, then undone; nothing of
    Prohori's is left in the store."""
    from tests.unit.endpoint.test_agents_inventory import places

    from prohori.cli.guard import hook_settings
    from prohori.endpoint.agents import credentials
    from prohori.endpoint.agents.fixes import Fixer
    from prohori.endpoint.agents.model import Finding, Kind, Risk
    from prohori.endpoint.os.windows import WindowsOS

    store = credentials.KeyringCredentials()
    state = tmp_path / ".claude.json"
    server = f"live-{os.urandom(4).hex()}"
    original = (
        json.dumps(
            {
                "mcpServers": {
                    server: {"command": "node", "args": ["s.js"], "env": {"TOKEN": GITHUB}}
                }
            },
            indent=2,
        )
        + "\n"
    )
    state.write_text(original, encoding="utf-8")
    fixer = Fixer(
        WindowsOS(),
        root=tmp_path / "agents",
        python=sys.executable,
        hook_settings=hook_settings(sys.executable),
        credential_store=store,
    )
    finding = Finding(
        Kind.PLAIN_SECRET,
        "claude-code",
        Risk.MEDIUM,
        "t",
        str(state),
        "w",
        "",
        "why",
        "fix",
        fix_kind="credential",
        target=("mcpServers", server, "env", "TOKEN"),
    )
    action = fixer.apply(fixer.plan(finding, places(tmp_path)))
    account = ""
    try:
        env = json.loads(state.read_text(encoding="utf-8"))["mcpServers"][server]["env"]
        account = credentials.referenced(env["TOKEN"]) or ""
        assert account
        assert GITHUB not in state.read_text(encoding="utf-8")
        assert credentials.resolve({"TOKEN": env["TOKEN"]}) == {"TOKEN": GITHUB}
        fixer.undo(action)
        assert state.read_text(encoding="utf-8") == original
        assert store.get(account) is None
    finally:
        if account:
            store.delete(account)
