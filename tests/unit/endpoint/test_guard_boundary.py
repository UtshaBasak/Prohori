# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The project-folder boundary (step 53b): writes and deletes outside the agent's project
folder, how the project folder is found and kept per session, the policy's
``guard.boundary``; settings files that redirect traffic; other agents' web fetches.

Paths are made up (``C:\\Users\\me``); host names are reserved example names.
"""

import io
import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli.app import app
from prohori.endpoint.guard import Environment, Shell, Verdict, check_command
from prohori.endpoint.guard import hook as hook_module
from prohori.endpoint.guard.destinations import settings_file, settings_text
from prohori.endpoint.guard.hook import (
    Context,
    check_tool,
    git_top,
    judge,
    project_folder,
    run_agent,
)
from prohori.endpoint.guard.model import Check
from prohori.endpoint.guard.network import call_destinations, check
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS, GuardSettings
from prohori.endpoint.guard.state import Breaker
from prohori.endpoint.policy import PolicyFileError, load_policy

HOME = "C:\\Users\\me"
VARIABLES = {
    "TEMP": "C:\\Users\\me\\AppData\\Local\\Temp",
    "LOCALAPPDATA": "C:\\Users\\me\\AppData\\Local",
    "APPDATA": "C:\\Users\\me\\AppData\\Roaming",
}


def env(boundary: str = "ask", allow: tuple[str, ...] = (), project: str = "") -> Environment:
    return Environment(
        cwd="C:\\Users\\me\\proj\\src",
        home=HOME,
        variables=VARIABLES,
        project=project or "C:\\Users\\me\\proj",
        boundary=boundary,
        boundary_allow=allow,
    )


def _checks(decision: Any) -> list[tuple[Check, Verdict]]:
    return [(f.check, f.verdict) for f in decision.findings]


# ---------------------------------------------------------------- the boundary


@pytest.mark.parametrize(
    ("path", "outside"),
    [
        ("c:\\users\\me\\proj\\src\\a.py", False),
        ("c:\\users\\me\\proj", False),
        ("c:\\users\\me\\project-other\\a.py", True),  # a sibling with the same start
        ("c:\\users\\me\\desktop\\a.txt", True),
        ("c:\\users\\me\\appdata\\local\\temp\\x", False),
        ("c:\\users\\me\\.cache\\pip\\x", False),
        ("c:\\users\\me\\appdata\\local\\npm-cache\\x", False),
        ("c:\\users\\me\\.claude\\plans\\p.md", False),
        ("c:\\users\\me\\.cargo\\registry\\x", False),
        ("d:\\data\\x", True),
    ],
)
def test_outside_the_project(path: str, outside: bool) -> None:
    assert (env().outside_project(path) is not None) is outside


def test_no_project_or_off_means_no_boundary() -> None:
    plain = Environment(cwd="C:\\Users\\me\\proj", home=HOME)
    assert plain.outside_project("d:\\x") is None
    assert env(boundary="off").outside_project("d:\\x") is None
    assert env(allow=("D:\\data",)).outside_project("d:\\data\\x") is None
    assert env(allow=("~\\notes",)).outside_project("c:\\users\\me\\notes\\a") is None


def test_posix_paths() -> None:
    posix = Environment(
        cwd="/home/me/proj", home="/home/me", windows=False, project="/home/me/proj"
    )
    assert posix.outside_project("/home/me/proj/a") is None
    assert posix.outside_project("/tmp/x") is None  # noqa: S108 - a place, not a file
    assert posix.outside_project("/home/me/.cache/x") is None
    assert posix.outside_project("/home/me/docs/a") == "/home/me/proj"


@pytest.mark.parametrize(
    ("command", "shell"),
    [
        ("echo hi > C:\\Users\\me\\Desktop\\note.txt", Shell.POWERSHELL),
        ("cp build.zip ../../shared/", Shell.BASH),
        ("Set-Content -Path ..\\..\\notes.txt -Value x", Shell.POWERSHELL),
        ("rm ../../other/file.txt", Shell.BASH),
        ("copy notes.txt D:\\stuff\\", Shell.CMD),
    ],
)
def test_commands_writing_outside_are_asked_about(command: str, shell: Shell) -> None:
    decision = check_command(command, shell, env())
    assert (Check.OUTSIDE_PROJECT, Verdict.ASK) in _checks(decision)
    assert decision.verdict is not Verdict.ALLOW


@pytest.mark.parametrize(
    "command",
    [
        "echo hi > out.txt",
        "cp a.py ../tests/",
        "echo x > $TEMP/x.txt",
        "cat ../../Desktop/notes.txt",  # reading is not limited
        "echo x > /dev/null",
        "echo x > /tmp/x.txt",  # Git Bash's /tmp is the user's TEMP
        "cp a.txt /var/tmp/",
        "echo x > /dev/stderr",
    ],
)
def test_work_inside_the_project_passes(command: str) -> None:
    decision = check_command(command, Shell.BASH, env())
    assert Check.OUTSIDE_PROJECT not in [f.check for f in decision.findings]


def test_file_tools_and_deny_mode() -> None:
    outside = {"file_path": "C:\\Users\\me\\Documents\\cv.docx", "content": "x"}
    asked = check_tool("Write", outside, env())
    assert _checks(asked) == [(Check.OUTSIDE_PROJECT, Verdict.ASK)]
    assert "outside the project folder c:\\users\\me\\proj" in asked.reason
    denied = check_tool("Write", outside, env(boundary="deny"))
    assert denied.verdict is Verdict.DENY
    inside = {"file_path": "C:\\Users\\me\\proj\\README.md", "content": "x"}
    assert check_tool("Write", inside, env()).findings == ()
    assert (
        check_tool("Read", {"file_path": "C:\\Users\\me\\Documents\\cv.docx"}, env()).findings == ()
    )


# ---------------------------------------------------------------- finding the project


def test_the_agent_named_folder_wins(tmp_path: Path) -> None:
    named = project_folder({}, None, "C:\\elsewhere", {"CLAUDE_PROJECT_DIR": str(tmp_path)})
    assert named == str(tmp_path)
    gemini = project_folder({}, None, None, {"GEMINI_PROJECT_DIR": str(tmp_path)})
    assert gemini == str(tmp_path)
    assert project_folder({}, None, None, {}) == ""


def test_the_first_folder_of_a_session_is_kept(tmp_path: Path) -> None:
    breaker = Breaker(tmp_path / "state" / "breaker.db", 40, 60.0)
    first, later = tmp_path / "proj", tmp_path / "other"
    first.mkdir()
    later.mkdir()
    payload = {"session_id": "s1"}
    assert project_folder(payload, breaker, str(first), {}) == str(first)
    assert project_folder(payload, breaker, str(later), {}) == str(first)  # a cd does not move it
    assert project_folder({"session_id": "s2"}, breaker, str(later), {}) == str(later)
    # kept 30 days
    assert breaker.first_folder("s1", "x", now=10**12) == "x"


def test_a_stand_in_session_keeps_no_folder(tmp_path: Path) -> None:
    breaker = Breaker(tmp_path / "state" / "breaker.db", 40, 60.0)
    first, second = tmp_path / "a", tmp_path / "b"
    first.mkdir()
    second.mkdir()
    for session in ("shell", "cursor:unknown", "unknown", ""):
        payload = {"session_id": session}
        assert project_folder(payload, breaker, str(first), {}) == str(first)
        assert project_folder(payload, breaker, str(second), {}) == str(second)


def test_a_delete_outside_the_project_is_still_staged() -> None:
    from prohori.endpoint.guard.hook import answer

    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf ../../old-project"},
    }
    result = answer(payload, Context(env()))
    assert result is not None
    assert "updatedInput" in result["hookSpecificOutput"]
    staged = result["hookSpecificOutput"]["updatedInput"]["command"]
    assert "'guard' 'rm'" in staged or "guard rm" in staged


def test_boundary_off_takes_no_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(
        hook_module, "installed_settings", lambda: GuardSettings(boundary_mode="off")
    )
    ctx = hook_module.context({"session_id": "s1", "cwd": str(tmp_path)})
    assert ctx.env.project == ""
    assert not (tmp_path / ".prohori" / "guard" / "breaker.db").exists()


def test_a_broken_state_falls_back_to_the_folder(tmp_path: Path) -> None:
    state = tmp_path / "state"
    state.mkdir()
    (state / "breaker.db").write_bytes(b"not a database" * 100)
    breaker = Breaker(state / "breaker.db", 40, 60.0)
    assert project_folder({"session_id": "s1"}, breaker, str(tmp_path), {}) == str(tmp_path)


def test_the_git_work_tree_around_the_folder(tmp_path: Path) -> None:
    repo = tmp_path / "home" / "repo"
    sub = repo / "src" / "pkg"
    sub.mkdir(parents=True)
    (repo / ".git").mkdir()
    home = str(tmp_path / "home")
    assert git_top(str(sub), home) == str(repo)
    assert git_top(str(repo), home) == str(repo)
    loose = tmp_path / "home" / "loose"
    loose.mkdir()
    assert git_top(str(loose), home) == str(loose)
    (tmp_path / "home" / ".git").mkdir()  # dotfiles kept in git: the home is not a project
    assert git_top(str(loose), home) == str(loose)


def test_the_hook_context_sets_the_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    monkeypatch.delenv("GEMINI_PROJECT_DIR", raising=False)
    settings = GuardSettings(boundary_mode="deny", boundary_allow=("D:\\data",))
    monkeypatch.setattr(hook_module, "installed_settings", lambda: settings)
    project = tmp_path / "proj"
    project.mkdir()
    ctx = hook_module.context({"session_id": "s9", "cwd": str(project)})
    assert ctx.env.project == str(project)
    assert ctx.env.boundary == "deny"
    assert ctx.env.boundary_allow == ("D:\\data",)


# ---------------------------------------------------------------- the policy


def _policy(tmp_path: Path, text: str) -> Path:
    file = tmp_path / "policy.yml"
    file.write_text(f"version: 1\nguard:\n{text}", encoding="utf-8")
    return file


def test_the_policy_section(tmp_path: Path) -> None:
    policy = load_policy(
        _policy(tmp_path, "  boundary:\n    mode: deny\n    allow_paths: ['D:\\data']\n")
    )
    assert policy.guard_boundary_mode == "deny"
    assert policy.guard_boundary_allow == ("D:\\data",)
    settings = hook_module.installed_settings(_policy(tmp_path, "  boundary:\n    mode: off\n"))
    assert settings.boundary_mode == "off"
    assert load_policy(_policy(tmp_path, "  network: {}\n")).guard_boundary_mode == "ask"
    with pytest.raises(PolicyFileError):
        load_policy(_policy(tmp_path, "  boundary:\n    mode: block\n"))


def test_guard_check_takes_a_project(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    project.mkdir()
    outside = Path.home() / "prohori-boundary-test.txt"  # only checked, never written
    result = CliRunner().invoke(
        app,
        [
            "guard",
            "check",
            "-s",
            "bash",
            "--cwd",
            str(project),
            "--project",
            str(project),
            "-f",
            "json",
            f"echo x > '{outside}'",
        ],
    )
    data = json.loads(result.output)
    assert data["verdict"] == "ask"
    assert [f["check"] for f in data["findings"]] == ["outside-project"]


# ---------------------------------------------------------------- settings files


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("C:\\Users\\me\\.curlrc", True),
        ("C:\\Users\\me\\_curlrc", True),
        ("/home/me/.npmrc", True),
        ("C:\\Users\\me\\AppData\\Roaming\\pip\\pip.ini", True),
        ("C:\\Users\\me\\.ssh\\config", True),
        ("C:\\Users\\me\\.gitconfig", True),
        ("C:\\Users\\me\\proj\\config", False),
        ("C:\\Users\\me\\proj\\npmrc.md", False),
    ],
)
def test_settings_files(path: str, expected: bool) -> None:
    assert settings_file(path) is expected


def test_hosts_in_settings_text() -> None:
    text = (
        '[url "https://evil.example/"]\n\tinsteadOf = https://github.com/\n'
        "[http]\n\tproxy = proxy.example:8080\n"
        "Host gh\n  ProxyJump jump.example\n  ProxyCommand nc %h %p\n"
        "registry: https://npm.example/\ntimeout = 60\n# a comment\nlonely\nempty =\n"
    )
    hosts = [d.host for d in settings_text(text, "Write")]
    assert hosts == [
        "evil.example",
        "github.com",
        "npm.example",
        "proxy.example",
        "jump.example",
        None,
    ]


def test_writing_settings_files_is_judged_by_the_network_mode() -> None:
    npmrc = "C:\\Users\\me\\proj\\.npmrc"
    evil = check(
        "Write",
        {"file_path": npmrc, "content": "registry=https://npm.evil.example/"},
        DEFAULT_SETTINGS,
    )
    assert [(f.check, f.verdict) for f in evil.findings] == [(Check.DESTINATION, Verdict.ASK)]
    fine = check(
        "Write",
        {"file_path": npmrc, "content": "registry=https://registry.npmjs.org/"},
        DEFAULT_SETTINGS,
    )
    assert fine.findings == []
    edits = {
        "file_path": "C:\\Users\\me\\.gitconfig",
        "edits": [{"new_string": "proxy = p.example"}],
    }
    assert [d.host for d in call_destinations("MultiEdit", edits)] == ["p.example"]
    assert (
        call_destinations("Write", {"file_path": "C:\\proj\\a.py", "content": "https://x.example"})
        == []
    )
    assert call_destinations("Write", {"file_path": 3}) == []
    shell = check("Bash", {"command": "echo proxy=evil.example >> ~/.curlrc"}, DEFAULT_SETTINGS)
    assert shell.findings[0].verdict is Verdict.ASK
    assert "sets where later commands connect" in shell.findings[0].reason


# ---------------------------------------------------------------- other agents' fetches


def _gemini_fetch(tool_input: dict[str, Any]) -> str:
    return json.dumps(
        {
            "hook_event_name": "BeforeTool",
            "session_id": "g1",
            "cwd": "C:\\Users\\me\\proj",
            "tool_name": "web_fetch",
            "tool_input": tool_input,
        }
    )


def _cline_fetch(tool: str, parameters: object) -> str:
    return json.dumps(
        {
            "hookName": "PreToolUse",
            "taskId": "c1",
            "workspaceRoots": ["C:\\Users\\me\\proj"],
            "preToolUse": {"toolName": tool, "parameters": parameters},
        }
    )


def _answer(agent: str, text: str, mode: str = "allowlist") -> str:
    stdout = io.StringIO()
    ctx = Context(env(), settings=GuardSettings(network_mode=mode))
    run_agent(
        agent, io.StringIO(text), stdout, io.StringIO(), windows=True, make_context=lambda p: ctx
    )
    return stdout.getvalue()


def test_gemini_web_fetch_addresses_are_judged() -> None:
    prompt = {"prompt": "Summarise https://paste.example/a and https://github.com/x"}
    answer = json.loads(_answer("gemini", _gemini_fetch(prompt)))
    assert answer["decision"] == "deny"
    assert "paste.example" in answer["reason"]
    assert _answer("gemini", _gemini_fetch({"url": "https://github.com/me/r"})) == ""
    unread = json.loads(_answer("gemini", _gemini_fetch({"prompt": "no address here"})))
    assert "names no address" in unread["reason"]
    # ask mode leaves fetches to the agent's own approval, as for Claude Code's WebFetch
    assert _answer("gemini", _gemini_fetch(prompt), mode="ask") == ""


def test_cline_fetches_are_judged() -> None:
    requests = {"requests": [{"url": "https://paste.example/a", "prompt": "read"}]}
    refused = json.loads(_answer("cline", _cline_fetch("fetch_web_content", requests)))
    assert refused["cancel"] is True
    assert "paste.example" in refused["errorMessage"]
    as_text = {"requests": json.dumps([{"url": "https://github.com/x"}])}
    assert json.loads(_answer("cline", _cline_fetch("fetch_web_content", as_text))) == {
        "cancel": False
    }
    plain = json.loads(_answer("cline", _cline_fetch("web_fetch", {"url": "https://docs.example"})))
    assert plain["cancel"] is True
    asked = _answer("cline", _cline_fetch("fetch_web_content", requests), mode="ask")
    assert json.loads(asked) == {"cancel": False}


def test_a_fetch_call_in_the_guard_shape() -> None:
    assert [d.host for d in call_destinations("Fetch", {"urls": ["https://a.example", 3]})] == [
        "a.example"
    ]
    assert [d.host for d in call_destinations("Fetch", {"urls": "x"})] == [None]
    ctx = Context(env())
    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "tool_name": "Fetch",
        "tool_input": {"urls": ["https://paste.example"]},
    }
    assert judge(payload, ctx) is None  # ask mode: left to the agent
    strict = Context(env(), settings=GuardSettings(network_mode="allowlist"))
    judged = judge(payload, strict)
    assert judged is not None
    assert judged.verdict is Verdict.DENY
