# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Fixes for the AI setup checkup's findings (step 51b): each one made on ``FakeOS`` (files)
and ``FakeRegistry`` (the user's environment), recorded in the journal first, and undone.

A fix's undo puts the file back byte for byte when nothing else changed; when something else
did (Claude Code rewrites ``~/.claude.json`` often), only Prohori's own change is taken back,
and an undo that would overwrite a later edit of the same setting is refused.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from prohori.cli.guard import hook_settings
from prohori.endpoint.agents import fixes, inventory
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
