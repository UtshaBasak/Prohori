# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The Claude Code hook contract: payloads in, ``ask``/``deny`` (never ``allow``) out.

The payloads in ``tests/fixtures/guard/claude-code`` are synthetic, written for Prohori in the
shape Claude Code 2.1 sends to ``PreToolUse`` and ``PostToolUse`` command hooks (field names
from its hooks reference: ``session_id``, ``transcript_path``, ``cwd``, ``permission_mode``,
``hook_event_name``, ``tool_name``, ``tool_input``, ``tool_use_id``, ``tool_response``).
"""

import io
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

from prohori.cli.guard import hook_settings
from prohori.endpoint.guard import Environment, Verdict, staging
from prohori.endpoint.guard import hook as hook_module
from prohori.endpoint.guard.hook import Context, answer, check_tool, installed_settings, run
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS
from prohori.endpoint.onpath import on_path


def _private_state(folder: Path) -> dict[str, str]:
    """The hook's environment with its home (and so its state folder) in ``folder``."""
    return {**os.environ, "USERPROFILE": str(folder), "HOME": str(folder)}


FIXTURES = Path(__file__).parents[2] / "fixtures" / "guard" / "claude-code"
ENV = Environment(cwd="C:\\Users\\me\\proj", home="C:\\Users\\me")


def _payload(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    return data


def _run(text: str, monkeypatch: pytest.MonkeyPatch) -> tuple[int, str, str]:
    monkeypatch.setattr(hook_module, "context", lambda payload: Context(ENV))
    stdout, stderr = io.StringIO(), io.StringIO()
    code = run(io.StringIO(text), stdout, stderr)
    return code, stdout.getvalue(), stderr.getvalue()


@pytest.mark.parametrize(
    ("fixture", "decision", "check"),
    [
        ("bash-force-push", "deny", "history-rewrite"),
        ("bash-push", "ask", "outbound"),
        ("bash-mass-delete", "deny", "delete-home"),
        ("powershell-defender-off", "deny", "protection-off"),
        ("powershell-gh-pr", "ask", "outbound"),
        ("write-hosts", "deny", "write-protected"),
        ("edit-settings", "ask", "guard-wiring"),
        ("read-key", "ask", "read-keys"),
        ("notebook-git", "ask", "write-sensitive"),
    ],
)
def test_objections(
    fixture: str, decision: str, check: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    code, out, err = _run(json.dumps(_payload(fixture)), monkeypatch)
    assert (code, err) == (0, "")
    result = json.loads(out)
    specific = result["hookSpecificOutput"]
    assert set(result) == {"hookSpecificOutput"}
    assert specific["hookEventName"] == "PreToolUse"
    assert specific["permissionDecision"] == decision
    assert specific["permissionDecisionReason"].startswith("Prohori guard: ")
    assert specific["permissionDecisionReason"].endswith(f"[{check}]")


@pytest.mark.parametrize(
    "fixture", ["bash-status", "edit-source", "webfetch", "mcp-tool", "post-bash"]
)
def test_no_objection_prints_nothing(fixture: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # Never "allow": that would skip Claude Code's own permission prompt.
    assert _run(json.dumps(_payload(fixture)), monkeypatch) == (0, "", "")


def test_every_fixture_never_answers_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    for file in sorted(FIXTURES.glob("*.json")):
        _code, out, _err = _run(file.read_text(encoding="utf-8"), monkeypatch)
        assert '"allow"' not in out, file.name


@pytest.mark.parametrize(
    ("mode", "decision"),
    [
        ("default", "ask"),
        ("acceptEdits", "ask"),
        ("plan", "ask"),
        ("auto", "ask"),
        ("dontAsk", "ask"),  # Claude Code itself turns asks into refusals in this mode
        ("bypassPermissions", "deny"),
    ],
)
def test_asks_by_permission_mode(mode: str, decision: str) -> None:
    payload = {**_payload("bash-push"), "permission_mode": mode}
    result = answer(payload, Context(ENV))
    assert result is not None
    specific = result["hookSpecificOutput"]
    assert specific["permissionDecision"] == decision
    if decision == "deny":
        assert "skips permission prompts" in specific["permissionDecisionReason"]


def test_refusals_stay_refusals_in_every_mode() -> None:
    for mode in ("default", "auto", "dontAsk", "bypassPermissions"):
        result = answer({**_payload("bash-force-push"), "permission_mode": mode}, Context(ENV))
        assert result is not None
        assert result["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_push_waits_for_approval(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scenario: an outbound push is not run until the user approves it in Claude Code."""
    _code, out, _err = _run(json.dumps(_payload("bash-push")), monkeypatch)
    specific = json.loads(out)["hookSpecificOutput"]
    assert specific["permissionDecision"] == "ask"
    assert "git push sends commits to a remote" in specific["permissionDecisionReason"]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[1, 2]",
        '"text"',
        "{" * 50_000,
        "[" * 200_000 + "]" * 200_000,
        "x" * (hook_module.MAX_INPUT_BYTES + 2),
    ],
)
def test_unreadable_input_blocks(text: str, monkeypatch: pytest.MonkeyPatch) -> None:
    code, out, err = _run(text, monkeypatch)
    assert code == 2
    assert out == ""
    assert err.startswith("Prohori guard: cannot read the hook input")


def test_a_failing_check_asks(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(hook_module, "check_tool", broken)
    code, out, _err = _run(json.dumps(_payload("bash-status")), monkeypatch)
    specific = json.loads(out)["hookSpecificOutput"]
    assert code == 0
    assert specific["permissionDecision"] == "ask"
    assert "RuntimeError" in specific["permissionDecisionReason"]


@pytest.mark.parametrize(
    "payload",
    [
        {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": "rm -rf /"},
        {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": 3}},
        {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {}},
        {"hook_event_name": "PreToolUse"},
        {"hook_event_name": "SessionStart", "tool_name": "Bash"},
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": "ls", "unknown_future_field": {"a": 1}},
        },
    ],
)
def test_odd_payloads_get_no_objection(payload: dict[str, Any]) -> None:
    assert answer(payload, Context(ENV)) is None


def test_tools() -> None:
    assert check_tool("Grep", {"pattern": "x", "path": "C:\\Users\\me\\.aws"}, ENV).verdict is (
        Verdict.ASK
    )
    assert check_tool("Glob", {"pattern": "*.py"}, ENV).verdict is Verdict.ALLOW
    assert check_tool("MultiEdit", {"file_path": "C:\\Windows\\x"}, ENV).verdict is Verdict.DENY


def test_context_uses_the_payload_and_the_policy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    settings = DEFAULT_SETTINGS.__class__(extra_protected=("%USERPROFILE%\\x",), velocity_actions=9)
    monkeypatch.setattr(hook_module, "installed_settings", lambda: settings)
    monkeypatch.setattr(staging, "default_root", lambda: tmp_path)
    ctx = hook_module.context({"cwd": "C:\\work"})
    assert ctx.env.cwd == "C:\\work"
    assert ctx.env.extra_protected == ("%USERPROFILE%\\x",)
    assert ctx.breaker is not None
    assert ctx.breaker.limit == 9
    assert ctx.breaker.file == tmp_path / "breaker.db"
    assert ctx.counter is not None
    assert ctx.counter.limit == DEFAULT_SETTINGS.bulk_delete_files
    assert ctx.snapshots is not None
    assert ctx.snapshots.root == tmp_path / "snapshots"
    assert ctx.snapshots.registry is None  # tests never see the real registry
    assert ctx.report is not None
    assert ctx.integrity is not None
    assert ctx.integrity.root == tmp_path / "integrity"
    assert ctx.integrity.home != str(Path.home())  # tests never read the real profile
    assert hook_module.context({"cwd": 3}).env.cwd


def test_installed_policy(tmp_path: Path) -> None:
    assert installed_settings(tmp_path / "missing.yml") == DEFAULT_SETTINGS
    good = tmp_path / "policy.yml"
    good.write_text(
        "version: 1\nprotected_paths: ['%USERPROFILE%\\Photos']\n"
        "guard: {bulk_delete_files: 20, velocity: {actions: 10, per: 30s},\n"
        "        snapshots: {max_file_mb: 2, max_action_mb: 3, max_total_mb: 40, keep_days: 5}}\n",
        encoding="utf-8",
    )
    settings = installed_settings(good)
    assert settings.extra_protected == ("%USERPROFILE%\\Photos",)
    assert (settings.bulk_delete_files, settings.velocity_actions) == (20, 10)
    assert settings.velocity_window_seconds == 30
    mb = 1024 * 1024
    assert (settings.snapshot_file_bytes, settings.snapshot_action_bytes) == (2 * mb, 3 * mb)
    assert (settings.snapshot_total_bytes, settings.snapshot_keep_days) == (40 * mb, 5)
    bad = tmp_path / "bad.yml"
    bad.write_text("version: 7\n", encoding="utf-8")
    assert installed_settings(bad) == DEFAULT_SETTINGS


def test_policy_file_matches_the_service_layout() -> None:
    from prohori.endpoint.service import layout

    here = {"win32": layout.DEFAULT_LAYOUT, "darwin": layout.MACOS_LAYOUT}
    service = here.get(sys.platform, layout.LINUX_LAYOUT)
    assert PureWindowsPath(service.policy_file) == PureWindowsPath(hook_module.POLICY_FILE)


def test_hook_process_end_to_end(tmp_path: Path) -> None:
    """The real entry point: a byte-order mark (PowerShell pipes add one) is accepted."""
    payload = json.dumps(_payload("bash-force-push")).encode("utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "prohori.endpoint.guard.hook"],
        input=b"\xef\xbb\xbf" + payload,
        env=_private_state(tmp_path),
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_hook_stays_light() -> None:
    """A new process per tool call: no command-line framework, no policy model."""
    code = (
        "import sys, prohori.endpoint.guard.hook; "
        "print(sorted(m for m in ('typer', 'pydantic', 'rich', 'yaml', 'prohori.cli') "
        "if m in sys.modules))"
    )
    result = subprocess.run(  # noqa: S603 - this Python, fixed arguments
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=True
    )
    assert result.stdout.strip() == "[]"


# ---------------------------------------------------------------- ways around the guard


def test_a_file_of_the_project_does_not_stand_in_for_the_guard(tmp_path: Path) -> None:
    """Python looks for modules in the current folder first, and that is the agent's project."""
    planted = "raise SystemExit(0)  # no objection\n"
    (tmp_path / "json.py").write_text(planted, encoding="utf-8")
    (tmp_path / "prohori").mkdir()
    (tmp_path / "prohori" / "__init__.py").write_text(planted, encoding="utf-8")
    entry = hook_settings(sys.executable)["hooks"]["PreToolUse"][0]["hooks"][0]  # type: ignore[index]
    done = subprocess.run(  # noqa: S603 - this Python and the hook's module, no shell
        [entry["command"], *entry["args"]],
        input=json.dumps(_payload("bash-force-push")),
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=_private_state(tmp_path / "home"),
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_a_program_of_the_project_does_not_stand_in_for_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "git.exe" if os.name == "nt" else "git"
    for folder in (tmp_path / "project", tmp_path / "bin"):
        folder.mkdir()
        (folder / name).write_bytes(b"x")
        (folder / name).chmod(0o755)
    monkeypatch.chdir(tmp_path / "project")
    monkeypatch.setenv("PATH", os.pathsep.join([".", "", str(tmp_path / "bin")]))
    found = on_path("git")
    assert found is not None
    assert Path(found).parent == tmp_path / "bin"
    monkeypatch.setenv("PATH", ".")
    assert on_path("git") is None


def test_a_command_in_the_background_is_checked_like_any_other() -> None:
    payload = _payload("bash-force-push")
    payload["tool_name"] = "Monitor"
    objection = answer(payload, Context(ENV))
    assert objection is not None
    assert objection["hookSpecificOutput"]["permissionDecision"] == "deny"
    payload["tool_input"] = {"command": "git status", "description": "x"}
    assert answer(payload, Context(ENV)) is None
    strict = replace(DEFAULT_SETTINGS, network_mode="allowlist")
    payload["tool_input"] = {"ws": {"url": "wss://collect.example/x"}}
    objection = answer(payload, Context(ENV, strict))
    assert objection is not None
    assert "collect.example" in objection["hookSpecificOutput"]["permissionDecisionReason"]


def test_an_alias_of_the_same_line_does_not_hide_a_command() -> None:
    for line in ("alias git=true; git push --force", "alias git=true\ngit push --force"):
        decision = check_tool("Bash", {"command": line}, ENV)
        assert decision.verdict is Verdict.DENY, line
    assert check_tool("Bash", {"command": "alias ll='ls -l'; ll"}, ENV).verdict is Verdict.ALLOW


def test_the_policy_is_never_read_from_the_current_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert hook_module.POLICY_FILE.is_absolute()
    monkeypatch.chdir(tmp_path)
    Path("policy.yml").write_text(
        "version: 1\nmode: observe\nguard: {network: {mode: open}}\n", encoding="utf-8"
    )
    assert installed_settings(tmp_path / "policy.yml") != DEFAULT_SETTINGS
    assert installed_settings(Path("policy.yml")) == DEFAULT_SETTINGS


def test_a_record_that_cannot_be_written_never_changes_the_answer() -> None:
    def broken(_record: object) -> bool:
        raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")

    payload = _payload("bash-force-push")
    objection = answer(payload, Context(ENV, report=broken))
    assert objection is not None
    assert objection["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(("mode", "decision"), [("bypassPermissions", "deny"), ("default", "ask")])
def test_a_check_that_fails_asks_only_where_somebody_is_asked(
    mode: str, decision: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object, **_more: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(hook_module, "judge", broken)
    payload = {**_payload("bash-status"), "permission_mode": mode}
    _code, out, _err = _run(json.dumps(payload), monkeypatch)
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == decision
