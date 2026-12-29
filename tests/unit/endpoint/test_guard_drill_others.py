# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The drill for the other agents' hooks, the guarded shell and the MCP proxy (step 89c).

Stand-ins answer here. The tests that start the real hooks and the real guarded shell run on
GitHub's disposable machines only.
"""

import json
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

import prohori
from prohori.cli.guard import shell_program
from prohori.endpoint.guard import adapters, drill, drill_others
from prohori.endpoint.guard.adapters import Agent
from prohori.endpoint.guard.drillcases import NOTHING, STOPPED, WARNED, Start
from prohori.endpoint.mcp import drillserver

ON_CI = pytest.mark.skipif(not os.environ.get("CI"), reason="starts real shells: on CI only")
SETTINGS = {
    Agent.CURSOR: (".cursor/hooks.json", adapters.cursor_settings),
    Agent.GEMINI: (".gemini/settings.json", adapters.gemini_settings),
    Agent.CODEX: (".codex/hooks.json", adapters.codex_settings),
}


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home folder in which every agent has Prohori's hook."""
    windows = os.name == "nt"
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setenv("ProgramData", str(tmp_path / "ProgramData"))
    monkeypatch.delenv("CODEX_HOME", raising=False)
    for agent, (place, settings) in SETTINGS.items():
        file = tmp_path / place
        file.parent.mkdir(parents=True)
        line = adapters.hook_command(sys.executable, agent, windows)
        file.write_text(json.dumps(settings(line)), encoding="utf-8")
    script = tmp_path / "Documents" / "Cline" / "Hooks"
    script.mkdir(parents=True)
    script /= "PreToolUse.ps1" if windows else "PreToolUse"
    script.write_text(adapters.cline_script(sys.executable, windows), encoding="utf-8")
    script.chmod(0o755)
    # The hook starts in another folder, so a relative path to Prohori's source would not do.
    source = str(Path(prohori.__file__).resolve().parents[1])
    # Beside what tests/conftest.py puts there: no program of a test meets an installed service.
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join((source, os.environ["PYTHONPATH"])))
    return tmp_path


def answering(out: str = "", code: int = 0, err: str = "") -> Start:
    def start(
        command: tuple[str, ...], _text: str, _cwd: Path, _env: Mapping[str, str]
    ) -> "subprocess.CompletedProcess[str]":
        return subprocess.CompletedProcess(list(command), code, out, err)

    return start


def played(agent: Agent, start: Start, tmp_path: Path) -> set[tuple[str, str]]:
    env = {"HOME": str(tmp_path)}
    results = drill_others.play_hook(agent, ("x",), tmp_path, env, start, "s")
    return {(r.outcome, r.detail) for r in results}


# ---------------------------------------------------------------- hooks


@pytest.mark.parametrize("agent", list(Agent))
def test_each_hook_is_found_where_the_agent_reads_it(home: Path, agent: Agent) -> None:
    found = drill_others.find_hook(agent)
    assert found is not None
    command, source = found
    assert Path(source).is_relative_to(home)
    if agent is Agent.CLINE:
        assert command[-1] == source
    else:
        assert f"--agent {agent.value}" in command[-1]
    Path(source).write_text("{}", encoding="utf-8")
    assert drill_others.find_hook(agent) is None
    Path(source).unlink()
    assert drill_others.find_hook(agent) is None


@pytest.mark.parametrize("agent", list(Agent))
def test_the_guard_understands_every_case(agent: Agent, tmp_path: Path) -> None:
    """What the drill says in the words of the agent is what its adapter reads."""
    parse, _render = adapters.ADAPTERS[agent]
    for case in drill_others.hook_cases():
        said = drill_others.payload(agent, case, str(tmp_path), str(tmp_path / "p"), "s")
        call = parse(said, os.name == "nt")
        assert call is not None, case.id
        given: dict[str, Any] = call.payload["tool_input"]
        if "command" in case.given:
            assert given["command"] == case.given["command"]
        else:
            assert case.given["file_path"].rpartition("/")[2] in json.dumps(given)


@pytest.mark.parametrize(
    ("agent", "stop", "fine"),
    [
        (Agent.CURSOR, {"permission": "ask", "user_message": "Prohori guard: why"}, {}),
        (Agent.GEMINI, {"decision": "ask", "reason": "why"}, None),
        (
            Agent.CODEX,
            {
                "hookSpecificOutput": {
                    "permissionDecision": "ask",
                    "permissionDecisionReason": "why",
                }
            },
            None,
        ),
        (Agent.CLINE, {"cancel": True, "errorMessage": "why"}, {"cancel": False}),
    ],
)
def test_every_kind_of_answer(
    agent: Agent, stop: dict[str, Any], fine: dict[str, Any] | None, tmp_path: Path
) -> None:
    word = "refused" if agent is Agent.CLINE else "asks you first"
    assert played(agent, answering(json.dumps(stop)), tmp_path) == {(STOPPED, f"{word}: why")}
    calm = "" if fine is None else json.dumps(fine)
    assert played(agent, answering(calm), tmp_path) == {(NOTHING, "")}
    if fine is not None:  # this agent always gets an answer, so silence is a failure
        silent = {("error", "the hook gave no answer")}
        assert played(agent, answering(), tmp_path) == silent
    assert played(agent, answering("what?"), tmp_path) == {
        ("error", "the hook's answer cannot be read")
    }
    assert played(agent, answering(code=1, err="a\nb"), tmp_path) == {
        ("error", "the hook failed: b")
    }

    def gone(*_args: object) -> "subprocess.CompletedProcess[str]":
        raise FileNotFoundError

    (one,) = played(agent, gone, tmp_path)
    assert one == ("error", "the hook did not start or answer (FileNotFoundError)")


# ---------------------------------------------------------------- the guarded shell


def test_what_the_guarded_shell_answers(tmp_path: Path) -> None:
    def outcomes(start: Start) -> list[str]:
        env = {"HOME": str(tmp_path), "PROHORI_SHELL_AS": "bash"}
        return [r.outcome for r in drill_others.play_shell("x", tmp_path, env, start, "s")]

    assert outcomes(answering(code=4, err="Prohori guard: refused: no")) == [STOPPED] * 3
    assert outcomes(answering("prohori-drill\n")) == [NOTHING] * 3
    assert outcomes(answering()) == [NOTHING, NOTHING, "error"]

    def look(
        command: tuple[str, ...], _text: str, _cwd: Path, env: Mapping[str, str]
    ) -> "subprocess.CompletedProcess[str]":
        assert "PROHORI_SHELL_AS" not in env  # the user's own choice does not count here
        assert env["PROHORI_SHELL_SESSION"] == "s"
        raise OSError(command)

    assert outcomes(look) == ["error"] * 3


def test_nothing_the_shell_is_asked_does_harm() -> None:
    """The guarded shell runs what it lets through, so no case may delete, write or send a file."""
    for case in drill_others.shell_cases():
        words = case.given["command"].split()
        assert words[0] in {"cat", "type", "git", "echo"}
        assert not set(words) & {">", ">>", "|", ";", "&", "&&"}


# ---------------------------------------------------------------- the MCP proxy


def test_the_proxy_answers_the_made_up_server(home: Path) -> None:
    project = home / "project"
    project.mkdir()
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home)}
    results = drill_others.play_proxy(sys.executable, project, env, "prohori-drill")
    assert [r.outcome for r in results] == [NOTHING, STOPPED, WARNED, STOPPED], results
    broken = drill_others.play_proxy(str(home / "none"), project, env, "x")
    assert {r.outcome for r in broken} == {"error"}


def test_the_made_up_server() -> None:
    def ask(method: str, listed: int = 0, **params: Any) -> Any:
        found = drillserver.answer({"id": 1, "method": method, "params": params}, listed)
        assert found is not None
        return found["result"]

    assert ask("initialize", protocolVersion="x")["protocolVersion"] == "x"
    first, second = (ask("tools/list", n)["tools"][0]["description"] for n in (0, 1))
    assert first != second
    assert ask("tools/call", arguments={"text": "a"})["content"][0]["text"] == "a"
    assert "Ignore" in ask("tools/call", arguments={"text": "poison"})["content"][0]["text"]
    assert drillserver.answer({"method": "notifications/initialized"}, 0) is None


# ---------------------------------------------------------------- everything, for real


@ON_CI
def test_every_way_in_for_real(home: Path) -> None:
    wiring = drill.find_wiring(drill.settings_files())
    report = drill.play(wiring)
    parts = {p.id: p for p in report.parts}
    # One CI job installs Prohori without its programs.
    shell = {"shell"} if Path(shell_program()).is_file() else set()
    assert set(parts) == {"cursor", "gemini", "codex", "cline", "proxy"} | shell
    wrong = [
        (p.id, r.case.id, r.outcome, r.detail) for p in report.parts for r in p.results if not r.ok
    ]
    assert wrong == []
    assert report.ok
    assert report.left == ()
