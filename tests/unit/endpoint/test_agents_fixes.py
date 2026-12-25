# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Fixes for the AI setup checkup's findings (step 51b): each one made on ``FakeOS`` (files)
and ``FakeRegistry`` (the user's environment), recorded in the journal first, and undone.

A fix's undo puts the file back byte for byte when nothing else changed; when something else
did (Claude Code rewrites ``~/.claude.json`` often), only Prohori's own change is taken back,
and an undo that would overwrite a later edit of the same setting is refused.
"""

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from prohori.cli.guard import hook_settings
from prohori.endpoint.agents import fixes, inventory, launch
from prohori.endpoint.agents.fixes import Fixer, FixError
from prohori.endpoint.agents.model import Finding, Kind, Risk
from prohori.endpoint.audit import read_records
from prohori.endpoint.guard.registry import REG_EXPAND_SZ, FakeRegistry, Value
from prohori.endpoint.os.fake import FakeOS
from prohori.endpoint.os.local import Completed
from prohori.endpoint.os.windows import WindowsOS
from prohori.endpoint.response.journal import State
from tests.unit.endpoint.test_agents_inventory import places, put
from tests.unit.endpoint.test_guard_dlp import GITHUB

PYTHON = r"C:\Python\python.exe"
SETTINGS = r"C:\Users\me\.claude\settings.json"
STATE = r"C:\Users\me\.claude.json"
ENVIRONMENT = "HKEY_CURRENT_USER\\Environment"


def fixer(tmp_path: Path, os_backend: Any = None, registry: FakeRegistry | None = None) -> Fixer:
    return Fixer(
        os_backend if os_backend is not None else FakeOS(),
        root=tmp_path / "agents",
        python=PYTHON,
        hook_settings=hook_settings(PYTHON),
        registry=registry,
    )


def finding(kind: str, path: str, target: tuple[str | int, ...], detail: str = "") -> Finding:
    return Finding(
        Kind.NO_GUARD_HOOK,
        "claude-code",
        Risk.MEDIUM,
        "t",
        path,
        "w",
        detail,
        "why",
        "fix",
        fix_kind=kind,
        target=target,
    )


def journal_text(tmp_path: Path) -> str:
    return json.dumps(read_records(tmp_path / "agents" / "journal"))


# ---------------------------------------------------------------- the hook


def test_the_hook_is_added_and_undone_byte_for_byte(tmp_path: Path) -> None:
    fake = FakeOS()
    original = '{\r\n    "permissions": {\r\n        "defaultMode": "default"\r\n    }\r\n}\r\n'
    fake.write_text(SETTINGS, original)
    f = fixer(tmp_path, fake)
    plan = f.plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path))
    assert [line.split(":")[0] for line in plan.lines] == [
        "add to hooks.PreToolUse",
        "add to hooks.PostToolUse",
        "add to hooks.PostToolUseFailure",
    ]
    action = f.apply(plan)
    written = json.loads(fake.read_text(SETTINGS))
    assert written["permissions"] == {"defaultMode": "default"}
    assert set(written["hooks"]) == {"PreToolUse", "PostToolUse", "PostToolUseFailure"}
    assert "\r\n" in fake.read_text(SETTINGS)  # laid out like the file it replaced
    assert f.journal().actions[action].state is State.ACTIVE
    with pytest.raises(FixError, match="already in this file"):
        f.plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path))
    assert "taken back" not in f.undo(action)
    assert fake.read_text(SETTINGS) == original
    assert f.journal().actions[action].state is State.UNDONE
    backup = f.journal().actions[action].undo["backup"]  # type: ignore[index]
    assert backup
    assert not fake.file_exists(backup)


def test_a_missing_settings_file_is_created_and_removed_again(tmp_path: Path) -> None:
    fake = FakeOS()
    f = fixer(tmp_path, fake)
    action = f.apply(f.plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path)))
    assert "PreToolUse" in json.loads(fake.read_text(SETTINGS))["hooks"]
    assert "removed" in f.undo(action)
    assert not fake.file_exists(SETTINGS)


def test_later_edits_are_kept_and_a_removed_hook_refuses_undo(tmp_path: Path) -> None:
    fake = FakeOS()
    fake.write_text(SETTINGS, json.dumps({"hooks": {"Stop": []}}))
    f = fixer(tmp_path, fake)
    first = f.apply(f.plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path)))
    doc = json.loads(fake.read_text(SETTINGS))
    doc["model"] = "sonnet"  # the user changed something else afterwards
    fake.write_text(SETTINGS, json.dumps(doc))
    assert "later changes were kept" in f.undo(first)
    after = json.loads(fake.read_text(SETTINGS))
    assert after == {"hooks": {"Stop": []}, "model": "sonnet"}
    second = f.apply(f.plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path)))
    doc = json.loads(fake.read_text(SETTINGS))
    doc["hooks"]["PreToolUse"] = []  # the hook was taken out by hand
    fake.write_text(SETTINGS, json.dumps(doc))
    with pytest.raises(FixError, match="no longer there"):
        f.undo(second)
    assert json.loads(fake.read_text(SETTINGS)) == doc
    record = f.journal().actions[second]
    assert record.state is State.ACTIVE
    assert record.error is not None


def test_a_file_with_comments_is_not_changed(tmp_path: Path) -> None:
    fake = FakeOS()
    fake.write_text(SETTINGS, '{\n  // mine\n  "a": 1\n}\n')
    with pytest.raises(FixError, match="not plain JSON"):
        fixer(tmp_path, fake).plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path))


# ---------------------------------------------------------------- the proxy


def _state() -> dict[str, Any]:
    return {
        "numStartups": 4,
        "projects": {
            "C:/work": {
                "mcpServers": {
                    "gh": {"command": "npx", "args": ["-y", "gh"], "env": {"GITHUB_TOKEN": GITHUB}},
                    "remote": {"type": "http", "url": "https://mcp.example.com"},
                    "off": {"command": "node", "args": ["x.js"], "disabled": True},
                }
            }
        },
    }


def test_servers_are_wrapped_and_unwrapped_keeping_claude_codes_own_changes(tmp_path: Path) -> None:
    fake = FakeOS()
    fake.write_text(STATE, json.dumps(_state(), indent=2) + "\n")
    f = fixer(tmp_path, fake)
    target = ("projects", "C:/work", "mcpServers")
    plan = f.plan(finding("wrap", STATE, target), places(tmp_path))
    assert len(plan.lines) == 1
    assert "'gh'" in plan.lines[0]
    action = f.apply(plan)
    gh = json.loads(fake.read_text(STATE))["projects"]["C:/work"]["mcpServers"]["gh"]
    assert gh["command"] == PYTHON
    assert gh["args"][-3:] == ["npx", "-y", "gh"]
    assert gh["env"] == {"GITHUB_TOKEN": GITHUB}
    doc = json.loads(fake.read_text(STATE))
    doc["numStartups"] = 5  # Claude Code writes its own state meanwhile
    fake.write_text(STATE, json.dumps(doc, indent=2) + "\n")
    f.undo(action)
    back = json.loads(fake.read_text(STATE))
    expected = _state()
    expected["numStartups"] = 5
    assert back == expected
    assert GITHUB not in journal_text(tmp_path)


# ---------------------------------------------------------------- pins


def _npx_cache(p: Any, name: str, *versions: str) -> None:
    for index, version in enumerate(versions):
        folder = Path(p.localappdata) / "npm-cache" / "_npx" / f"h{index}" / "node_modules" / name
        put(folder / "package.json", {"name": name, "version": version})


def test_a_package_is_pinned_at_the_version_on_this_pc(tmp_path: Path) -> None:
    fake = FakeOS()
    path = r"C:\work\.mcp.json"
    fake.write_text(
        path,
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "@scope/s@latest"]}}}),
    )
    p = places(tmp_path)
    found = finding("pin", path, ("mcpServers", "s", "args", 1), "npm package @scope/s@latest")
    f = fixer(tmp_path, fake)
    with pytest.raises(FixError, match="--version"):
        f.plan(found, p)
    _npx_cache(p, "@scope/s", "1.4.2")
    plan = f.plan(found, p)
    assert plan.lines == ("mcpServers.s.args.[1]: @scope/s@latest -> @scope/s@1.4.2",)
    action = f.apply(plan)
    assert json.loads(fake.read_text(path))["mcpServers"]["s"]["args"] == ["-y", "@scope/s@1.4.2"]
    f.undo(action)
    assert json.loads(fake.read_text(path))["mcpServers"]["s"]["args"] == ["-y", "@scope/s@latest"]


def test_pin_versions_are_checked_and_a_later_pin_is_not_undone(tmp_path: Path) -> None:
    fake = FakeOS()
    path = r"C:\work\.mcp.json"
    fake.write_text(
        path, json.dumps({"mcpServers": {"s": {"command": "uvx", "args": ["fetch>=1"]}}})
    )
    p = places(tmp_path)
    found = finding("pin", path, ("mcpServers", "s", "args", 0), "python package fetch>=1")
    f = fixer(tmp_path, fake)
    with pytest.raises(FixError, match="not an exact version"):
        f.plan(found, p, "1.0; rm -rf /")
    action = f.apply(f.plan(found, p, "2025.4.7"))
    assert json.loads(fake.read_text(path))["mcpServers"]["s"]["args"] == ["fetch==2025.4.7"]
    doc = json.loads(fake.read_text(path))
    doc["mcpServers"]["s"]["args"] = ["fetch==2026.1.1"]
    fake.write_text(path, json.dumps(doc))
    with pytest.raises(FixError, match="changed after the fix"):
        f.undo(action)
    assert json.loads(fake.read_text(path))["mcpServers"]["s"]["args"] == ["fetch==2026.1.1"]


def test_versions_in_the_uv_cache(tmp_path: Path) -> None:
    p = places(tmp_path)
    cache = Path(p.localappdata) / "uv" / "cache" / "archive-v0"
    (cache / "a1" / "mcp_server_fetch-2025.4.7.dist-info").mkdir(parents=True)
    (cache / "b2" / "Lib" / "site-packages" / "mcp_server_fetch-2025.10.1.dist-info").mkdir(
        parents=True
    )
    (cache / "c3" / "other-1.0.dist-info").mkdir(parents=True)
    assert fixes.cached_versions(p, "python", "mcp-server-fetch") == ["2025.4.7", "2025.10.1"]


# ---------------------------------------------------------------- Ollama


def test_ollama_is_bound_to_this_pc_and_put_back(tmp_path: Path) -> None:
    registry = FakeRegistry()
    registry.set_value(ENVIRONMENT, "OLLAMA_HOST", Value(REG_EXPAND_SZ, "0.0.0.0:11434"))
    told: list[bool] = []
    f = Fixer(
        FakeOS(),
        root=tmp_path / "agents",
        python=PYTHON,
        hook_settings={},
        registry=registry,
        env_changed=lambda: told.append(True),
    )
    found = finding("loopback", "", ("OLLAMA_HOST",))
    plan = f.plan(found, places(tmp_path))
    assert plan.lines == ("OLLAMA_HOST: 0.0.0.0:11434 -> 127.0.0.1:11434",)
    assert "Restart Ollama" in plan.after
    action = f.apply(plan)
    value = (registry.values(ENVIRONMENT) or {})["OLLAMA_HOST"]
    assert (value.kind, value.data) == (REG_EXPAND_SZ, "127.0.0.1:11434")
    f.undo(action)
    value = (registry.values(ENVIRONMENT) or {})["OLLAMA_HOST"]
    assert (value.kind, value.data) == (REG_EXPAND_SZ, "0.0.0.0:11434")
    assert told == [True, True]


def test_ollama_without_a_registry_or_value(tmp_path: Path) -> None:
    found = finding("loopback", "", ("OLLAMA_HOST",))
    with pytest.raises(FixError, match="Windows only"):
        fixer(tmp_path).plan(found, places(tmp_path))
    with pytest.raises(FixError, match="no longer set"):
        fixer(tmp_path, registry=FakeRegistry()).plan(found, places(tmp_path))


# ---------------------------------------------------------------- the journal


def test_findings_without_a_fix_and_unknown_undos(tmp_path: Path) -> None:
    f = fixer(tmp_path)
    with pytest.raises(FixError, match="no fix"):
        f.plan(finding("", SETTINGS, ()), places(tmp_path))
    with pytest.raises(FixError, match="no Prohori fix"):
        f.undo("nope")


def test_a_fix_is_undone_only_once_and_listed(tmp_path: Path) -> None:
    fake = FakeOS()
    f = fixer(tmp_path, fake)
    action = f.apply(f.plan(finding("hook", SETTINGS, ("hooks",)), places(tmp_path)))
    f.undo(action)
    with pytest.raises(FixError, match="undone"):
        f.undo(action)
    (listed,) = f.fixes()
    assert (listed.id, listed.action, listed.state) == (action, "agents.hook", State.UNDONE)
    kinds = [
        (r["kind"], r["data"].get("phase"))
        for r in read_records(tmp_path / "agents" / "journal")
        if r["kind"] in {"action", "undo"}
    ]
    assert ("action", "intent") in kinds
    assert kinds.index(("action", "intent")) < kinds.index(("action", "done"))
    assert kinds[-1] == ("undo", "done")


# ---------------------------------------------------------------- from check to fix and back


class DiskOS(WindowsOS):
    """The real file methods on ``tmp_path``; nothing else of the machine is reached."""

    def __init__(self) -> None:
        def runner(args: list[str], *, env: Any = None) -> Completed:
            raise AssertionError(args)

        super().__init__(runner=runner, processes=object(), registry=object(), lock=lambda: None)  # type: ignore[arg-type]


def test_check_fix_check_undo_check_on_real_files(tmp_path: Path) -> None:
    p = places(tmp_path)
    home = Path(p.home)
    put(home / ".claude" / "settings.json", {"permissions": {}})
    mcp = Path(p.projects[0]) / ".mcp.json"
    original = (
        json.dumps({"mcpServers": {"s": {"command": "npx", "args": ["-y", "s"]}}}, indent=2) + "\n"
    )
    put(mcp, original)
    f = Fixer(
        DiskOS(), root=tmp_path / "agents", python=PYTHON, hook_settings=hook_settings(PYTHON)
    )
    before = inventory.check(p)
    fixable = {x.kind: x for x in before.findings if x.fix_kind}
    assert set(fixable) == {Kind.NO_GUARD_HOOK, Kind.UNWRAPPED_MCP, Kind.UNPINNED_PACKAGE}
    ids = [
        f.apply(f.plan(fixable[Kind.UNPINNED_PACKAGE], p, "1.0.0")),
        f.apply(f.plan(fixable[Kind.UNWRAPPED_MCP], p)),
        f.apply(f.plan(fixable[Kind.NO_GUARD_HOOK], p)),
    ]
    after = inventory.check(p)
    assert not [x for x in after.findings if x.fix_kind]
    for action in reversed(ids):
        f.undo(action)
    assert mcp.read_text(encoding="utf-8") == original
    again = inventory.check(p)
    assert {x.id for x in again.findings if x.fix_kind} == {x.id for x in fixable.values()}


# ---------------------------------------------------------------- settings in the text (step 89b)

VSCODE = """{
  // my editor
  "chat.tools.global.autoApprove": true,
  "chat.tools.terminal.autoApprove": { "/.*/": { "approve": true }, "git status": true },
}
"""
CODEX = """# mine
approval_policy = "never"
sandbox_mode = "danger-full-access"
[mcp_servers.s]
command = "npx"
args = ["-y", "srv"]
default_tools_approval_mode = "approve"
"""


def disk(tmp_path: Path, **more: Any) -> Fixer:
    return Fixer(
        DiskOS(),
        root=tmp_path / "agents",
        python=PYTHON,
        hook_settings=hook_settings(PYTHON),
        **more,
    )


def test_every_agent_asks_again_and_back(tmp_path: Path) -> None:
    p = places(tmp_path)
    home = Path(p.home)
    texts = {
        home / ".claude" / "settings.json": json.dumps(
            {
                "permissions": {"defaultMode": "bypassPermissions", "allow": ["Bash", "Read"]},
                "sandbox": {"autoAllowBashIfSandboxed": True},
                "enableAllProjectMcpServers": True,
                "skipDangerousModePermissionPrompt": True,
            }
        ),
        Path(p.appdata) / "Code" / "User" / "settings.json": VSCODE,
        home / ".codex" / "config.toml": CODEX,
        home / ".gemini" / "settings.json": '{"general": {"defaultApprovalMode": "auto_edit"},\n'
        ' "tools": {"allowed": ["run_shell_command"]},\n'
        ' "mcpServers": {"s": {"command": "x", "trust": true}}} // end\n',
        home / ".aider.conf.yml": "# mine\nyes-always: true\n",
        home / ".cursor" / "permissions.json": '{"terminalAllowlist": ["*", "git"]}',
        home / ".cline" / "data" / "settings" / "cline_mcp_settings.json": (
            '{"mcpServers": {"s": {"command": "x", "autoApprove": ["write", "send"]}}}'
        ),
    }
    for path, text in texts.items():
        put(path, text)
    f = disk(tmp_path)
    before = [x for x in inventory.check(p).findings if x.fix_kind in {"ask", "narrow"}]
    assert {x.agent for x in before} == {
        "claude-code", "vscode", "codex", "gemini-cli", "aider", "cursor", "cline",
    }  # fmt: skip
    risky = {
        x.id for x in inventory.check(p).findings if x.kind in {Kind.AUTO_APPROVE, Kind.BROAD_ALLOW}
    }
    assert risky == {x.id for x in before}  # each of them has a fix
    ids = [f.apply(f.plan(x, p)) for x in before]
    left = [x for x in inventory.check(p).findings if x.fix_kind in {"ask", "narrow"}]
    assert left == []
    assert "// my editor" in (Path(p.appdata) / "Code" / "User" / "settings.json").read_text()
    assert "# mine" in (home / ".codex" / "config.toml").read_text()
    for action in reversed(ids):
        f.undo(action)
    for path, text in texts.items():
        assert path.read_text(encoding="utf-8") == text, path
    assert not list((tmp_path / "agents" / "backups").iterdir())


def test_an_undo_keeps_what_was_changed_since(tmp_path: Path) -> None:
    p = places(tmp_path)
    path = put(Path(p.home) / ".codex" / "config.toml", CODEX)
    f = disk(tmp_path)
    found = [x for x in inventory.check(p).findings if x.fix_kind == "ask"]
    both = next(x for x in found if len(x.changes) == 2)
    action = f.apply(f.plan(both, p))
    path.write_text(path.read_text().replace("# mine", "# mine, again"))
    assert "later changes were kept" in f.undo(action)
    assert path.read_text() == CODEX.replace("# mine", "# mine, again")
    again = f.apply(f.plan(both, p))
    path.write_text(path.read_text().replace("on-request", "untrusted"))
    with pytest.raises(FixError, match="changed after the fix"):
        f.undo(again)
    assert "untrusted" in path.read_text()


def test_packages_are_pinned_in_toml_and_by_commit(tmp_path: Path) -> None:
    p = places(tmp_path)
    path = put(Path(p.home) / ".codex" / "config.toml", CODEX)
    f = disk(tmp_path)

    def pin() -> Finding:
        return next(x for x in inventory.check(p).findings if x.fix_kind == "pin")

    f.apply(f.plan(pin(), p, "1.2.3"))
    assert 'args = ["-y", "srv@1.2.3"]' in path.read_text()
    assert not [x for x in inventory.check(p).findings if x.fix_kind == "pin"]
    commit = "0123456789abcdef0123456789abcdef01234567"
    for old, new in (
        ("github:me/tool", f"github:me/tool#{commit}"),
        (
            "git+https://git.example/me/tool.git#main",
            f"git+https://git.example/me/tool.git#{commit}",
        ),
    ):
        path.write_text(CODEX.replace('"srv"', f'"{old}"'))
        with pytest.raises(FixError, match="which commit"):
            f.plan(pin(), p, "1.2.3")
        f.apply(f.plan(pin(), p, commit))
        assert f'"{new}"' in path.read_text()
        assert not [x for x in inventory.check(p).findings if x.kind is Kind.UNKNOWN_SOURCE]
    path.write_text(CODEX.replace('"srv"', '"https://files.example/x.tgz"'))
    (web,) = [x for x in inventory.check(p).findings if x.kind is Kind.UNKNOWN_SOURCE]
    assert not web.fix_kind


def test_a_commit_for_python_and_no_address_with_a_key() -> None:
    commit = "a" * 40
    spec = launch.at_commit(
        "python", "git+ssh://git@host.example/me/tool@main#subdirectory=x", commit
    )
    assert spec == f"git+ssh://git@host.example/me/tool@{commit}#subdirectory=x"


def test_npm_and_pip_install_with_care(tmp_path: Path) -> None:
    program = put(tmp_path / "nodejs" / "npm", "")
    package = tmp_path / "nodejs" / "node_modules" / "npm" / "package.json"
    p = places(tmp_path, which=lambda n: str(program) if n in {"npm", "pip"} else None)
    put(package, {"name": "npm", "version": "11.6.3"})

    def found() -> dict[str, Finding]:
        return {x.where: x for x in inventory.check(p).findings if x.agent == "packages"}

    assert set(found()) == {"ignore-scripts", "min-release-age", "only-binary"}
    assert not found()["min-release-age"].fix_kind  # npm is too old for it
    put(package, {"name": "npm", "version": "11.12.0"})
    npmrc = put(Path(p.home) / ".npmrc", "//registry.example/:_authToken=" + GITHUB)
    f = disk(tmp_path)
    ids = [f.apply(f.plan(x, p)) for x in found().values()]
    assert found() == {}
    assert npmrc.read_text().splitlines()[1:] == ["ignore-scripts=true", "min-release-age=7"]
    assert GITHUB not in journal_text(tmp_path)
    assert not (tmp_path / "agents" / "backups").exists()  # the sign-in is not copied
    for action in reversed(ids):
        f.undo(action)
    assert npmrc.read_text() == "//registry.example/:_authToken=" + GITHUB
    assert len(found()) == 3
    put(package, {"name": "npm", "version": "12.2.3"})
    put(npmrc, "min-release-age=3\n")
    assert set(found()) == {"only-binary"}


class Rights:
    """Access lists in memory; the last file cannot be changed."""

    def __init__(self, stuck: str = "") -> None:
        self.now: dict[str, str] = {}
        self.stuck = stuck

    def read(self, path: str) -> str:
        return self.now.setdefault(path, "all")

    def restrict(self, path: str) -> None:
        if path == self.stuck:
            raise PermissionError(5, "Access is denied")
        self.now[path] = "me"

    def put_back(self, path: str, saved: str) -> None:
        self.now[path] = saved


def test_other_users_lose_the_right_to_change_agent_files(tmp_path: Path) -> None:
    rights = Rights()
    p = places(tmp_path, writers=lambda path: ["Users"] if rights.read(path) == "all" else [])
    files = [str(put(Path(p.projects[0]) / n, "x")) for n in ("AGENTS.md", "CLAUDE.md")]

    def found() -> list[Finding]:
        return [x for x in inventory.check(p).findings if x.fix_kind == "private"]

    (one,) = found()
    assert one.target == tuple(files)
    f = disk(tmp_path, access=rights)
    action = f.apply(f.plan(one, p))
    assert found() == []
    assert "earlier access list" in f.undo(action)
    assert set(rights.now.values()) == {"all"}
    rights.stuck = files[1]
    with pytest.raises(FixError, match="denied"):
        f.apply(f.plan(one, p))
    assert set(rights.now.values()) == {"all"}  # all of them or none
    with pytest.raises(FixError, match="cannot be changed here"):
        disk(tmp_path).plan(one, p)


def test_the_real_access_list_of_a_file(tmp_path: Path) -> None:
    """On a file of its own in the test's folder; nothing else is touched."""
    from prohori.cli.agents import _access
    from prohori.endpoint.agents.exposure import writers

    access = _access()
    assert access is not None
    path = put(tmp_path / "CLAUDE.md", "x")
    if sys.platform == "win32":
        import win32security

        from prohori.endpoint.agents.windows import aces

        # Everyone may change it, as on many second drives.
        opened = win32security.ACL()
        for sid, rights in (("S-1-1-0", 0x1301BF), ("S-1-5-32-544", 0x1F01FF)):
            who = win32security.ConvertStringSidToSid(sid)
            opened.AddAccessAllowedAceEx(2, 0, rights, who)
        me = win32security.LookupAccountName("", os.environ["USERNAME"])[0]
        opened.AddAccessAllowedAceEx(2, 0, 0x1F01FF, me)
        dacl = win32security.DACL_SECURITY_INFORMATION
        kind = win32security.SE_FILE_OBJECT
        win32security.SetNamedSecurityInfo(str(path), kind, dacl, None, None, opened, None)
    else:
        path.chmod(0o666)
    before = access.read(str(path))
    assert writers(str(path))
    access.restrict(str(path))
    assert writers(str(path)) == []
    assert path.read_text() == "x"
    path.write_text("mine")
    if sys.platform == "win32":
        everyone = [a for a in aces(str(path)) or [] if a.sid == "S-1-1-0"]
        assert [a.mask & 0x1 for a in everyone] == [1]  # reading stays
    access.put_back(str(path), before)
    assert access.read(str(path)) == before
    inherited = put(tmp_path / "other.md", "x")
    first = access.read(str(inherited))
    access.restrict(str(inherited))
    access.put_back(str(inherited), first)
    # Windows adds its mark that the entries came from the folder ("AI"); they are the same.
    assert access.read(str(inherited)).replace("D:AI", "D:") == first.replace("D:AI", "D:")


@pytest.mark.skipif(os.name == "nt", reason="mode bits are not used on Windows")
def test_a_private_file_stays_private_when_it_is_written(tmp_path: Path) -> None:
    path = put(tmp_path / ".npmrc", "x")
    path.chmod(0o600)
    DiskOS().write_text(str(path), "y")
    assert path.stat().st_mode & 0o777 == 0o600
