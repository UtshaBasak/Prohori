# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The guarded shell (step 52b): how it reads a shell invocation, and that it runs a command
only when the guard has no objection, or the person at the terminal said yes."""

import io
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import guard as guard_cli
from prohori.cli.app import app
from prohori.endpoint.guard import Environment, gshell, staging
from prohori.endpoint.guard.decide import FileCounter
from prohori.endpoint.guard.hook import Context
from prohori.endpoint.guard.shell import Shell

ENV = Environment(cwd="C:\\Users\\me\\proj", home="C:\\Users\\me")

# ---------------------------------------------------------------- reading the invocation


def test_cmd_style_keeps_the_raw_command_line() -> None:
    raw = ' /d /s /c "echo "a b" & exit 7"'
    call = gshell.parse(["/d", "/s", "/c", 'echo "a b" & exit 7'], raw)
    assert call == gshell.Invocation(
        Shell.CMD, 'echo "a b" & exit 7', '/d /s /c "echo "a b" & exit 7"'
    )


def test_cmd_style_without_raw_text_and_its_limits() -> None:
    call = gshell.parse(["/c", "dir"])
    assert call is not None
    assert (call.shell, call.line) == (Shell.CMD, "dir")
    assert gshell.parse(["/k", "dir"]) is None  # an interactive cmd stays open: not run
    assert gshell.parse(["/x", "/c", "dir"]) is None  # a switch it does not know
    assert gshell.parse(["/d"]) is None


def test_powershell_style() -> None:
    call = gshell.parse(["-NoProfile", "-NonInteractive", "-Command", "Get-ChildItem", "x"])
    assert call is not None
    assert (call.shell, call.line) == (Shell.POWERSHELL, "Get-ChildItem x")
    assert call.args == ["-NoProfile", "-NonInteractive", "-Command", "Get-ChildItem", "x"]
    encoded = gshell.parse(["-NoProfile", "-EncodedCommand", "ZABpAHIA"])
    assert encoded is not None
    assert encoded.line == "powershell -NoProfile -EncodedCommand ZABpAHIA"
    assert gshell.parse(["-Command"]) is None
    assert gshell.parse(["-NoProfile"], style="powershell") is None


def test_bash_style_and_the_style_override() -> None:
    call = gshell.parse(["-lc", "rm -rf build"])
    assert call is not None
    assert (call.shell, call.line, call.args) == (
        Shell.BASH,
        "rm -rf build",
        ["-lc", "rm -rf build"],
    )
    pwsh = gshell.parse(["-c", "Get-Date"], style="powershell")
    assert pwsh is not None
    assert pwsh.shell is Shell.POWERSHELL
    forced = gshell.parse(["/d", "/c", "ver"], " /d /c ver", style="cmd")
    assert forced is not None
    assert forced.shell is Shell.CMD
    assert gshell.parse([]) is None
    assert gshell.parse(["-c"]) is None


def test_the_raw_command_line_is_cut_where_the_arguments_start() -> None:
    assert gshell.after_program('"C:\\p y\\python.exe" -m x /c "dir"') == ' -m x /c "dir"'
    assert gshell.after_program("python.exe /c dir") == "/c dir"
    assert gshell.after_program('"unclosed') == ""
    launcher = ' "C:\\venv\\Scripts\\prohori-shell" /D /s /c "dir"'
    assert gshell.from_first(launcher, "/D") == ' /D /s /c "dir"'
    assert gshell.from_first(" /c x", "") == " /c x"
    assert gshell.raw_arguments() is not None


def test_the_real_shells_never_come_from_comspec_or_shell() -> None:
    env = {"SystemRoot": "C:\\Windows", "COMSPEC": "C:\\x\\prohori-shell.exe", "SHELL": "/x"}
    assert gshell.real_shell(Shell.CMD, env) == os.path.join("C:\\Windows", "System32", "cmd.exe")  # noqa: PTH118
    chosen = {**env, "PROHORI_SHELL_POWERSHELL": "C:\\pwsh\\pwsh.exe", "PROHORI_SHELL_BASH": "/b"}
    assert gshell.real_shell(Shell.POWERSHELL, chosen) == "C:\\pwsh\\pwsh.exe"
    assert gshell.real_shell(Shell.BASH, chosen) == "/b"
    assert gshell.real_shell(Shell.POWERSHELL, env) is None or "prohori" not in str(
        gshell.real_shell(Shell.POWERSHELL, env)
    )


# ---------------------------------------------------------------- running


class Ran:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def __call__(self, program: str, args: list[str] | str) -> int:
        self.calls.append((program, args))
        return 7


def _run(
    argv: list[str],
    *,
    terminal: bool = False,
    answer: bool = True,
    env: dict[str, str] | None = None,
    ctx: Context | None = None,
    cwd: str = "C:\\Users\\me\\proj",
) -> tuple[int, str, Ran]:
    ran, err = Ran(), io.StringIO()
    environ = {
        "SystemRoot": "C:\\Windows",
        "PROHORI_SHELL_BASH": "bash",
        "PROHORI_SHELL_POWERSHELL": "pwsh",
        **(env or {}),
    }
    code = gshell.run(
        argv,
        err,
        env=environ,
        cwd=cwd,
        terminal=terminal,
        ask=lambda question: answer,
        runner=ran,
        make_context=lambda payload: ctx or Context(ENV),
    )
    return code, err.getvalue(), ran


def test_a_command_without_objection_runs_and_its_exit_code_comes_back() -> None:
    code, err, ran = _run(["-c", "git status"])
    assert (code, err) == (7, "")
    assert ran.calls == [("bash", ["-c", "git status"])]


def test_a_refused_command_does_not_run() -> None:
    code, err, ran = _run(["/d", "/s", "/c", "rd /s /q C:\\Windows\\System32"])
    assert code == gshell.REFUSED
    assert "refused" in err
    assert "delete-protected" in err
    assert ran.calls == []


def test_an_ask_with_no_one_at_a_terminal_is_refused() -> None:
    code, err, ran = _run(["-NoProfile", "-Command", "git push origin main"])
    assert code == gshell.REFUSED
    assert "no one is at a terminal to answer" in err
    assert ran.calls == []


@pytest.mark.parametrize(("answer", "expected"), [(True, 7), (False, gshell.REFUSED)])
def test_an_ask_at_a_terminal_runs_only_after_yes(answer: bool, expected: int) -> None:
    code, err, ran = _run(["-c", "git push origin main"], terminal=True, answer=answer)
    assert code == expected
    assert "asks" in err
    assert len(ran.calls) == (1 if answer else 0)


def test_a_mass_delete_asked_at_a_terminal_is_staged_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "proj"
    data = work / "data"
    data.mkdir(parents=True)
    for index in range(150):
        (data / f"f{index}.txt").write_text("x", encoding="utf-8")
    env = Environment(cwd=str(work), home=str(tmp_path), windows=os.name == "nt")
    ctx = Context(env, counter=FileCounter(100, lambda p: staging.count_files(p, 100)))
    store = staging.Store(tmp_path / "state")
    monkeypatch.setattr(staging, "Store", lambda: store)
    declined, _, _ = _run(
        ["-c", "rm -rf data"], terminal=True, answer=False, ctx=ctx, cwd=str(work)
    )
    assert declined == gshell.REFUSED
    assert data.exists()
    code, err, ran = _run(["-c", "rm -rf data"], terminal=True, ctx=ctx, cwd=str(work))
    assert code == 0
    assert "staged as" in err
    assert ran.calls == []
    assert not data.exists()


def test_no_command_starts_no_shell() -> None:
    code, err, ran = _run([])
    assert code == gshell.USAGE
    assert "interactive shell is not checked" in err
    assert ran.calls == []


def test_a_missing_real_shell_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gshell, "real_shell", lambda shell, env: None)
    code, err, _ = _run(["-c", "ls"])
    assert code == gshell.USAGE
    assert "no bash found" in err


def test_a_failing_check_runs_nothing() -> None:
    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom")

    ran, err = Ran(), io.StringIO()
    code = gshell.run(
        ["-c", "ls"],
        err,
        env={"PROHORI_SHELL_BASH": "bash"},
        cwd="C:\\p",
        runner=ran,
        judge=broken,
        make_context=lambda payload: Context(ENV),
    )
    assert code == gshell.REFUSED
    assert "the check failed (RuntimeError)" in err.getvalue()
    assert ran.calls == []


def test_the_session_name_comes_from_the_environment() -> None:
    seen: list[dict[str, Any]] = []

    def judge(payload: dict[str, Any], ctx: object, **kwargs: object) -> None:
        seen.append(payload)

    gshell.run(
        ["/c", "ver"],
        io.StringIO(),
        env={"SystemRoot": "C:\\Windows", "PROHORI_SHELL_SESSION": "aider-1"},
        cwd="C:\\p",
        runner=Ran(),
        judge=judge,
        make_context=lambda payload: Context(ENV),
    )
    assert seen[0]["session_id"] == "aider-1"
    assert seen[0]["tool_name"] == "Cmd"


def test_the_real_runner_passes_cmd_text_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[Any] = []

    class Done:
        returncode = 3

    def fake_run(command: Any, check: bool) -> Done:
        started.append(command)
        return Done()

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert gshell._run("C:\\Windows\\System32\\cmd.exe", '/d /s /c "echo hi"') == 3
    assert gshell._run("/bin/bash", ["-c", "ls"]) == 3
    assert started == [
        '"C:\\Windows\\System32\\cmd.exe" /d /s /c "echo hi"',
        ["/bin/bash", "-c", "ls"],
    ]


# ---------------------------------------------------------------- the command


def test_guard_shell_without_arguments_prints_how_to_set_it_up() -> None:
    result = CliRunner().invoke(app, ["guard", "shell"])
    assert result.exit_code == 0
    assert "prohori-shell" in result.stdout
    assert "PROHORI_SHELL_SESSION" in result.stdout


def test_setup_text_for_each_platform() -> None:
    assert "$env:COMSPEC" in guard_cli.shell_setup("C:\\x\\prohori-shell.exe", True)
    assert "SHELL='/x/prohori-shell'" in guard_cli.shell_setup("/x/prohori-shell", False)


def test_guard_shell_with_a_command_checks_it(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake(argv: list[str], stderr: object, **kwargs: object) -> int:
        seen.append(argv)
        return 4

    monkeypatch.setattr(gshell, "run", fake)
    result = CliRunner().invoke(app, ["guard", "shell", "--", "-c", "git push --force"])
    assert result.exit_code == 4
    assert seen == [["-c", "git push --force"]]


@pytest.mark.skipif(os.name != "nt", reason="cmd and COMSPEC are Windows")
def test_programs_that_use_comspec_go_through_the_guard(tmp_path: Path) -> None:
    """Python's ``shell=True`` starts ``%COMSPEC% /c "..."``: with COMSPEC pointing at the
    guarded shell, a harmless command runs and a force push (in a folder that is not a
    repository, so nothing could happen anyway) is refused."""
    launcher = Path(sys.executable).parent / "prohori-shell.exe"
    if not launcher.is_file():
        pytest.skip("prohori-shell.exe is not installed next to this Python")
    env = {
        **os.environ,
        "COMSPEC": str(launcher),
        "USERPROFILE": str(tmp_path),
        "HOME": str(tmp_path),
    }
    child = (
        "import subprocess;"
        "print(subprocess.run('echo guarded-ok', shell=True).returncode);"
        "print(subprocess.run('git push --force origin main', shell=True).returncode)"
    )
    done = subprocess.run(  # noqa: S603 - this Python, fixed arguments
        [sys.executable, "-c", child],
        capture_output=True,
        env=env,
        cwd=tmp_path,
        stdin=subprocess.DEVNULL,
        timeout=120,
        check=False,
    )
    out = done.stdout.decode(errors="replace").split()
    assert out == ["guarded-ok", "0", "4"], done.stderr.decode(errors="replace")
    assert "history-rewrite" in done.stderr.decode(errors="replace")
