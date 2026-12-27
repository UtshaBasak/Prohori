# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori service status`` and ``prohori respond undo/release`` through a running service.
The service is a ServiceCore on FakeOS behind a loopback client; no pipe, no real service."""

import json
import re
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors.sysmon import Feature, SysmonState
from prohori.endpoint.service import (
    Caller,
    LoopbackClient,
    Response,
    ServiceCore,
    UntrustedServerError,
)
from prohori.endpoint.service.admin import AdminExit
from prohori.endpoint.service.layout import EXE_NAME, ServiceState

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
USER = Caller(user="S-1-5-21-1-1001", elevated=False)
ADMIN = Caller(user="S-1-5-21-1-1001", elevated=True)
POLICY = """version: 1
mode: enforce
playbooks:
  - id: office-shell
    when: {rule: PRH-PROC-002}
    do: [isolate_host]
    mode: enforce
"""


@pytest.fixture(autouse=True)
def windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """The commands as on Windows, wherever the tests run; the Linux tests say otherwise."""
    monkeypatch.setattr(service_cli, "on_linux", lambda: False)


@pytest.fixture
def core(tmp_path: Path) -> Iterator[ServiceCore]:
    machine = FakeOS()
    (tmp_path / "policy.yml").write_text(POLICY, encoding="utf-8")
    log = AuditLog(tmp_path / "audit", clock=machine.now, keys=MemoryKeyStore(), fsync=False)
    running = ServiceCore(
        machine,
        log,
        builtin(),
        policy_file=tmp_path / "policy.yml",
        heartbeat_interval=timedelta(minutes=1),
    )
    running.start()
    word = machine.start_process(
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        signer="Microsoft Corporation",
    )
    machine.advance(4)
    machine.start_process("C:\\Windows\\System32\\cmd.exe", parent=word.pid)
    running.feed(machine.take_events())
    yield running
    log.close()


def _connect(monkeypatch: pytest.MonkeyPatch, core: ServiceCore, caller: Caller) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: LoopbackClient(core.handle, caller))


def test_status_when_no_service_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    monkeypatch.setattr(service_cli, "query_service", lambda: ServiceState(installed=False))
    result = runner.invoke(app, ["service", "status"])
    assert result.exit_code == ExitCode.SERVICE_DOWN
    assert "not running" in result.stdout
    assert "not installed" in result.stdout
    as_json = runner.invoke(app, ["service", "status", "-f", "json"])
    assert json.loads(as_json.stdout) == {"running": False, "installed": False}


def test_status_of_a_running_service(monkeypatch: pytest.MonkeyPatch, core: ServiceCore) -> None:
    _connect(monkeypatch, core, USER)
    result = runner.invoke(app, ["service", "status"])
    assert result.exit_code == 0, result.output
    assert "The Prohori service is running." in result.stdout
    assert "enforce" in result.stdout
    data = json.loads(runner.invoke(app, ["service", "status", "-f", "json"]).stdout)
    assert data["running"] is True
    assert data["in_effect"] == 1


def test_status_shows_gaps_and_problems(monkeypatch: pytest.MonkeyPatch, core: ServiceCore) -> None:
    def status() -> dict[str, object]:
        return {
            "mode": "observe",
            "breaker_tripped": True,
            "last_gap": {
                "since": "2026-12-01T01:00:00+00:00",
                "until": "2026-12-01T03:00:00+00:00",
            },
            "policy_problems": ["policy.yml:2: mode: not allowed"],
            "journal_problems": ["seq 9 does not follow seq 8"],
        }

    monkeypatch.setattr(core, "status", status)
    _connect(monkeypatch, core, USER)
    text = runner.invoke(app, ["service", "status"]).stdout
    assert "limited itself" in text
    assert "stopped without notice" in text
    assert "policy problem" in text
    assert "audit log problem" in text


@pytest.mark.parametrize(
    ("checkup", "shown"),
    [
        (
            {
                "running": None,
                "last_run": "2026-12-07T09:00:00+00:00",
                "attention": 3,
                "audit_ok": True,
            },
            "last run 2026-12-07T09:00:00+00:00, 3 need attention",
        ),
        (
            {"running": "start", "last_run": None, "attention": None, "audit_ok": None},
            "not run yet",
        ),
        (
            {"running": None, "last_run": "2026-12-07", "attention": None, "audit_ok": False},
            "no longer verifies",
        ),
    ],
)
def test_status_shows_the_daily_checkup(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore, checkup: dict[str, object], shown: str
) -> None:
    monkeypatch.setattr(core, "status", lambda: {"mode": "observe", "checkup": checkup})
    _connect(monkeypatch, core, USER)
    text = runner.invoke(app, ["service", "status"]).stdout
    assert shown in text


@pytest.mark.parametrize(
    ("watch", "shown"),
    [
        ({"last_look": None}, "Agent files: not looked at yet"),
        ({"error": "no installing user's profile"}, "could not look (no installing user's"),
        (
            {"last_look": "2026-12-12T10:00:00+00:00", "files": 7, "with_problems": 1},
            "Agent files: 7 looked at 2026-12-12T10:00:00+00:00, 1 with problems",
        ),
        ({"last_look": "2026-12-12T10:00:00+00:00", "files": 7, "with_problems": 0}, "7 looked"),
    ],
)
def test_status_shows_the_look_at_the_agent_files(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore, watch: dict[str, object], shown: str
) -> None:
    monkeypatch.setattr(core, "status", lambda: {"mode": "observe", "agent_files": watch})
    _connect(monkeypatch, core, USER)
    text = runner.invoke(app, ["service", "status"]).stdout
    assert shown in text


def test_status_lists_the_agents_followed(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    agents = {
        "trees": [
            {
                "agent": "aider",
                "root": "1000@2026-12-17T09:00:00+00:00",
                "processes": 3,
                "deleted": 12,
                "copy": "40 files copied",
            }
        ],
        "copies_folders": True,
        "not_tracked": 0,
    }
    monkeypatch.setattr(core, "status", lambda: {"mode": "enforce", "agents": agents})
    _connect(monkeypatch, core, USER)
    text = runner.invoke(app, ["service", "status"]).stdout
    assert "AI agents followed: 1; copies of their folders on" in text
    assert "aider (1000@2026-12-17T09:00:00+00:00): 3 running, 12 files deleted" in text


def test_status_lists_the_event_channels_and_what_is_missing(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    def status() -> dict[str, object]:
        return {
            "mode": "observe",
            "events": 120,
            "events_lost": 2,
            "sensors": {
                "channels": [
                    {"name": "Security", "state": "reading", "mapped": 118},
                    {"name": "Microsoft-Windows-Sysmon/Operational", "state": "missing"},
                ],
                "gaps": ["Sysmon is not installed: no network connections"],
            },
        }

    monkeypatch.setattr(core, "status", status)
    _connect(monkeypatch, core, USER)
    text = runner.invoke(app, ["service", "status"]).stdout
    assert "events evaluated" in text
    assert "2 events not seen by every rule" in text
    assert "Security: reading, 118 events" in text
    assert "Sysmon/Operational: missing" in text
    assert "What Prohori cannot see:" in text
    assert "- Sysmon is not installed" in text


def test_a_fake_service_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    class Impostor:
        def send(self, cmd: str, **args: object) -> Response:
            msg = "the Prohori pipe is served by C:\\Users\\me\\evil.exe, not by the service"
            raise UntrustedServerError(msg)

    monkeypatch.setattr(service_cli, "connect_service", Impostor)
    result = runner.invoke(app, ["service", "status"])
    assert result.exit_code == ExitCode.SERVICE_DOWN
    assert "pretending to be Prohori" in result.stderr


def test_undo_goes_through_the_service(monkeypatch: pytest.MonkeyPatch, core: ServiceCore) -> None:
    _connect(monkeypatch, core, ADMIN)
    action = core.engine.in_effect()[0].id
    result = runner.invoke(app, ["respond", "undo", action])
    assert result.exit_code == 0, result.output
    assert f"OK   {action} isolate_host" in result.stdout
    assert core.machine.firewall_rules() == []
    unknown = runner.invoke(app, ["respond", "undo", "act-999"])
    assert unknown.exit_code == ExitCode.USAGE


def test_the_list_of_actions_comes_from_the_service(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    _connect(monkeypatch, core, USER)
    shown = runner.invoke(app, ["respond", "list"])
    assert shown.exit_code == 0, shown.output
    assert "isolate_host" in shown.output
    data = json.loads(runner.invoke(app, ["respond", "list", "-f", "json"]).stdout)
    assert data["journal_trusted"]
    (action,) = data["actions"]
    core.engine.undo(action["id"])
    assert json.loads(runner.invoke(app, ["respond", "list", "-f", "json"]).stdout)["actions"] == []
    every = json.loads(runner.invoke(app, ["respond", "list", "--all", "-f", "json"]).stdout)
    assert [a["state"] for a in every["actions"]] == ["undone"]


def test_the_list_without_a_service_reads_the_installed_log(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore, tmp_path: Path
) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    monkeypatch.setattr(service_cli, "data_dir", lambda: tmp_path)
    shown = runner.invoke(app, ["respond", "list", "--no-key"])
    assert shown.exit_code == 0, shown.output
    assert "isolate_host" in shown.output
    monkeypatch.setattr(service_cli, "data_dir", lambda: tmp_path / "none")
    missing = runner.invoke(app, ["respond", "list"])
    assert missing.exit_code == ExitCode.SERVICE_DOWN
    assert "not running" in missing.output


@pytest.fixture
def asking(core: ServiceCore, tmp_path: Path) -> ServiceCore:
    """The same attack under a policy that asks first."""
    core.engine.release_all()
    text = POLICY.replace("mode: enforce", "mode: ask")
    (tmp_path / "policy.yml").write_text(text, encoding="utf-8")
    assert core.reload_policy()["reloaded"]
    machine = core.machine
    assert isinstance(machine, FakeOS)
    word = machine.start_process("C:\\Program Files\\Microsoft Office\\root\\WINWORD.EXE")
    machine.advance(4)
    machine.start_process("C:\\Windows\\System32\\cmd.exe", parent=word.pid)
    core.feed(machine.take_events())
    return core


def test_a_question_is_shown_and_answered(
    monkeypatch: pytest.MonkeyPatch, asking: ServiceCore
) -> None:
    _connect(monkeypatch, asking, ADMIN)
    assert "prohori respond waiting" in runner.invoke(app, ["service", "status"]).output
    shown = runner.invoke(app, ["respond", "waiting"])
    assert "isolate_host" in shown.output
    (question,) = json.loads(runner.invoke(app, ["respond", "waiting", "-f", "json"]).stdout)
    assert not asking.machine.firewall_rules()
    done = runner.invoke(app, ["respond", "approve", question["id"]])
    assert done.exit_code == 0, done.output
    assert asking.machine.firewall_rules()
    assert "asks nothing" in runner.invoke(app, ["respond", "waiting"]).output
    again = runner.invoke(app, ["respond", "approve", question["id"]])
    assert again.exit_code == ExitCode.USAGE


def test_no_does_nothing(monkeypatch: pytest.MonkeyPatch, asking: ServiceCore) -> None:
    _connect(monkeypatch, asking, ADMIN)
    (question,) = json.loads(runner.invoke(app, ["respond", "waiting", "-f", "json"]).stdout)
    assert "declined" in runner.invoke(app, ["respond", "decline", question["id"]]).output
    assert not asking.machine.firewall_rules()


def test_an_ordinary_prompt_answers_behind_the_administrator_prompt(
    monkeypatch: pytest.MonkeyPatch, asking: ServiceCore
) -> None:
    calls: list[list[str]] = []

    def run_admin(_executable: Path, args: list[str]) -> int:
        calls.append(args)
        return AdminExit.OK

    _connect(monkeypatch, asking, USER)
    monkeypatch.setattr(service_cli, "installed_executable", lambda: Path("x"))
    monkeypatch.setattr(service_cli, "run_admin", run_admin)
    (question,) = json.loads(runner.invoke(app, ["respond", "waiting", "-f", "json"]).stdout)
    done = runner.invoke(app, ["respond", "approve", question["id"]])
    assert "was done" in done.output
    assert "acts by itself" in runner.invoke(app, ["respond", "reset-limit"]).output
    assert "follows the policy" in runner.invoke(app, ["policy", "reload"]).output
    assert calls == [
        ["--admin", "approve", "--id", question["id"]],
        ["--admin", "reset-limit"],
        ["--admin", "reload-policy"],
    ]
    monkeypatch.setattr(service_cli, "run_admin", lambda *_: AdminExit.NOT_CONTAINED)
    for command in (["respond", "reset-limit"], ["policy", "reload"]):
        assert runner.invoke(app, command).exit_code == ExitCode.SERVICE_FAILED


@pytest.mark.parametrize(
    "command",
    [
        ["respond", "waiting"],
        ["respond", "approve", "prop-1"],
        ["respond", "decline", "prop-1"],
        ["respond", "reset-limit"],
        ["policy", "reload"],
    ],
)
def test_answers_need_the_service(monkeypatch: pytest.MonkeyPatch, command: list[str]) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    done = runner.invoke(app, command)
    assert done.exit_code == ExitCode.SERVICE_DOWN
    assert "not running" in done.output


def test_release_goes_through_the_service(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    _connect(monkeypatch, core, ADMIN)
    result = runner.invoke(app, ["respond", "release", "--all"])
    assert result.exit_code == 0, result.output
    assert core.engine.in_effect() == []
    again = runner.invoke(app, ["respond", "release", "--all"])
    assert "Nothing is in effect" in again.stdout


def test_an_unelevated_undo_is_refused_by_the_service(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    _connect(monkeypatch, core, USER)
    result = runner.invoke(app, ["respond", "release", "--all"])
    assert result.exit_code == ExitCode.UNDO_FAILED
    assert "administrator" in result.stderr
    assert len(core.engine.in_effect()) == 1


def test_without_a_service_undo_needs_the_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    monkeypatch.delenv("PROHORI_AUDIT_DIR", raising=False)
    result = runner.invoke(app, ["respond", "undo", "act-1"])
    assert result.exit_code == ExitCode.USAGE
    plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)  # CI forces colour in error panels
    words = " ".join(re.sub(r"[\u2500-\u257f|]", " ", plain).split())
    assert "give the audit folder with" in words


# ---------------------------------------------------------------------- install, start, stop


class Admin:
    """Stands in for the administrator step: records what would run, answers with ``code``."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, code: int = 0) -> None:
        self.code = code
        self.calls: list[tuple[str, list[str]]] = []
        monkeypatch.setattr(service_cli, "run_admin", self)

    def __call__(self, executable: Path, args: list[str]) -> int:
        self.calls.append((executable.name, args))
        return self.code


INSTALLED = '"C:\\Program Files\\Prohori\\0a1b2c3d\\prohori-service.exe"'


def _state(
    monkeypatch: pytest.MonkeyPatch,
    installed: bool,
    state: str = "running",
    command_line: str = INSTALLED,
) -> None:
    value = ServiceState(
        installed=installed,
        state=state if installed else "not installed",
        command_line=command_line if installed else "",
    )
    monkeypatch.setattr(service_cli, "query_service", lambda: value)


@pytest.fixture
def build(tmp_path: Path) -> Path:
    folder = tmp_path / "My Build"
    folder.mkdir()
    (folder / EXE_NAME).write_bytes(b"MZ")
    return folder


def test_install_runs_the_builds_own_executable(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore, build: Path
) -> None:
    admin = Admin(monkeypatch)
    _state(monkeypatch, installed=False)
    monkeypatch.setattr(service_cli, "current_user", lambda: "S-1-5-21-1-2-3-1001")
    _connect(monkeypatch, core, USER)
    result = runner.invoke(app, ["service", "install", "--from", str(build), "--yes"])
    assert result.exit_code == 0, result.output
    assert "Create a System Restore point" in result.stdout
    assert "It is running." in result.stdout
    executable, args = admin.calls[0]
    assert executable == EXE_NAME
    assert args[:2] == ["--admin", "install"]
    assert args[args.index("--source") + 1] == str(build.resolve())
    assert args[args.index("--user-sid") + 1] == "S-1-5-21-1-2-3-1001"


def test_install_asks_first_and_checks_the_build(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, build: Path
) -> None:
    admin = Admin(monkeypatch)
    _state(monkeypatch, installed=False)
    declined = runner.invoke(app, ["service", "install", "--from", str(build)], input="n\n")
    assert "Nothing changed." in declined.stdout
    assert admin.calls == []
    empty = runner.invoke(app, ["service", "install", "--from", str(tmp_path)])
    assert empty.exit_code == ExitCode.USAGE
    _state(monkeypatch, installed=True)
    twice = runner.invoke(app, ["service", "install", "--from", str(build), "--yes"])
    assert twice.exit_code == ExitCode.SERVICE_FAILED
    assert "already installed" in twice.stderr
    assert admin.calls == []


def test_update_runs_the_newer_build(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, build: Path
) -> None:
    admin = Admin(monkeypatch)
    words = ["service", "update", "--from", str(build), "--yes"]
    _state(monkeypatch, installed=False)
    assert "is not installed" in runner.invoke(app, words).stderr
    _state(monkeypatch, installed=True)
    assert runner.invoke(app, ["service", "update"]).exit_code == ExitCode.USAGE
    empty = runner.invoke(app, ["service", "update", "--from", str(tmp_path)])
    assert empty.exit_code == ExitCode.USAGE
    assert admin.calls == []
    result = runner.invoke(app, words)
    assert result.exit_code == 0, result.output
    assert "is updated" in result.stdout
    assert admin.calls == [(EXE_NAME, ["--admin", "update", "--source", str(build.resolve())])]
    monkeypatch.setattr(service_cli, "on_linux", lambda: True)
    assert "Update prohori there" in runner.invoke(app, words).stderr


def test_a_declined_prompt_changes_nothing(monkeypatch: pytest.MonkeyPatch, build: Path) -> None:
    Admin(monkeypatch, code=AdminExit.DECLINED)
    _state(monkeypatch, installed=False)
    monkeypatch.setattr(service_cli, "current_user", lambda: None)
    result = runner.invoke(app, ["service", "install", "--from", str(build), "--yes"])
    assert result.exit_code == ExitCode.SERVICE_FAILED
    assert "declined; nothing changed" in result.stderr


def test_start_and_stop_run_the_installed_executable(monkeypatch: pytest.MonkeyPatch) -> None:
    admin = Admin(monkeypatch)
    _state(monkeypatch, installed=True, state="stopped")
    answers = iter([None, None, object()])  # it needs a moment
    monkeypatch.setattr(service_cli, "connect_service", lambda: next(answers))
    monkeypatch.setattr("time.sleep", lambda _seconds: None)
    started = runner.invoke(app, ["service", "start"])
    assert started.exit_code == 0
    assert "It is running" in started.stdout
    monkeypatch.setattr(service_cli, "_wait_for_service", lambda: None)
    silent = runner.invoke(app, ["service", "start"])
    assert silent.exit_code == ExitCode.SERVICE_DOWN
    assert "does not answer yet" in silent.stderr
    admin.calls.pop()
    stopped = runner.invoke(app, ["service", "stop", "--yes"])
    assert "nothing watches this PC" in stopped.stdout
    assert admin.calls == [
        (EXE_NAME, ["--admin", "start"]),
        (EXE_NAME, ["--admin", "stop"]),
    ]
    _state(monkeypatch, installed=False)
    assert runner.invoke(app, ["service", "start"]).exit_code == ExitCode.SERVICE_FAILED
    _state(monkeypatch, installed=True, command_line='"C:\\Users\\me\\prohori-service.exe"')
    foreign = runner.invoke(app, ["service", "stop", "--yes"])
    assert foreign.exit_code == ExitCode.SERVICE_FAILED
    assert "nothing was started" in foreign.stderr
    assert len(admin.calls) == 2  # never run


def test_uninstall_shows_what_is_undone_and_kept(
    monkeypatch: pytest.MonkeyPatch, core: ServiceCore
) -> None:
    admin = Admin(monkeypatch)
    _state(monkeypatch, installed=True)
    _connect(monkeypatch, core, USER)
    result = runner.invoke(app, ["service", "uninstall", "--yes"])
    assert result.exit_code == 0, result.output
    assert "Undone first: 1 containment action(s)" in result.stdout
    assert "isolate_host" in result.stdout
    assert "is kept" in result.stdout
    assert admin.calls == [(EXE_NAME, ["--admin", "uninstall"])]
    runner.invoke(app, ["service", "uninstall", "--remove-data", "--yes"])
    assert admin.calls[-1] == (EXE_NAME, ["--admin", "uninstall", "--remove-data"])


def test_a_failed_release_is_explained(monkeypatch: pytest.MonkeyPatch) -> None:
    Admin(monkeypatch, code=AdminExit.RELEASE_FAILED)
    _state(monkeypatch, installed=True, state="stopped")
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    result = runner.invoke(app, ["service", "uninstall", "--yes"])
    assert result.exit_code == ExitCode.SERVICE_FAILED
    assert "Prohori was not removed" in result.stderr


def test_status_tells_installed_from_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    _state(monkeypatch, installed=True, state="stopped")
    text = runner.invoke(app, ["service", "status"]).stdout
    assert "It is installed (stopped)" in text
    data = json.loads(runner.invoke(app, ["service", "status", "-f", "json"]).stdout)
    assert data == {"running": False, "installed": True}


# ---------------------------------------------------------------------- sysmon (step 46b)


def _sysmon(monkeypatch: pytest.MonkeyPatch, state: SysmonState) -> None:
    monkeypatch.setattr(service_cli, "query_sysmon", lambda: state)
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)


def test_sysmon_shows_what_this_pc_has(monkeypatch: pytest.MonkeyPatch) -> None:
    _sysmon(monkeypatch, SysmonState(Feature.DISABLED))
    result = runner.invoke(app, ["service", "sysmon"])
    assert result.exit_code == 0, result.output
    assert "built in, ready to turn on" in result.stdout
    assert "prohori service sysmon --install" in result.stdout
    data = json.loads(runner.invoke(app, ["service", "sysmon", "-f", "json"]).stdout)
    assert data == {
        "feature": "disabled",
        "service": None,
        "running": False,
        "plan": "enable_and_install",
        "prohori_reads_it": False,
    }


def test_sysmon_install_accepts_the_terms_only_after_asking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sysmon(monkeypatch, SysmonState(Feature.DISABLED))
    _state(monkeypatch, installed=True)
    admin_step = Admin(monkeypatch)
    declined = runner.invoke(app, ["service", "sysmon", "--install"], input="n\n")
    assert "licence terms" in declined.stdout
    assert "Nothing changed." in declined.stdout
    assert admin_step.calls == []
    result = runner.invoke(app, ["service", "sysmon", "--install", "--yes"])
    assert result.exit_code == 0, result.output
    assert admin_step.calls == [("prohori-service.exe", ["--admin", "sysmon", "--accept-eula"])]
    assert "within a minute" in result.stdout


def test_reconfiguring_says_the_old_settings_are_saved(monkeypatch: pytest.MonkeyPatch) -> None:
    state = SysmonState(Feature.ABSENT, "Sysmon64", r"C:\Windows\Sysmon64.exe", True, "SysmonDrv")
    _sysmon(monkeypatch, state)
    _state(monkeypatch, installed=True)
    admin_step = Admin(monkeypatch)
    result = runner.invoke(app, ["service", "sysmon", "--install", "--yes"])
    assert result.exit_code == 0, result.output
    assert "will be replaced" in result.stdout
    assert "sysmon-before-prohori.reg" in result.stdout
    assert admin_step.calls == [("prohori-service.exe", ["--admin", "sysmon"])]


def test_sysmon_install_explains_a_restart_and_an_unavailable_sysmon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _sysmon(monkeypatch, SysmonState(Feature.DISABLED))
    _state(monkeypatch, installed=True)
    Admin(monkeypatch, code=AdminExit.RESTART_NEEDED)
    restart = runner.invoke(app, ["service", "sysmon", "--install", "--yes"])
    assert restart.exit_code == ExitCode.SERVICE_FAILED
    assert "restart the PC" in restart.output
    _sysmon(monkeypatch, SysmonState(Feature.ABSENT))
    missing = runner.invoke(app, ["service", "sysmon", "--install", "--yes"])
    assert missing.exit_code == ExitCode.SERVICE_FAILED
    assert "no built-in Sysmon" in missing.output


def test_sysmon_install_needs_the_service(monkeypatch: pytest.MonkeyPatch) -> None:
    _sysmon(monkeypatch, SysmonState(Feature.DISABLED))
    _state(monkeypatch, installed=False)
    result = runner.invoke(app, ["service", "sysmon", "--install", "--yes"])
    assert result.exit_code == ExitCode.SERVICE_FAILED
    assert "not installed" in result.output


# ---------------------------------------------------------------------- Linux


def _linux(monkeypatch: pytest.MonkeyPatch, *, installed: bool, code: int = 0) -> list[list[str]]:
    calls: list[list[str]] = []

    def run_admin(_executable: Path, args: list[str]) -> int:
        calls.append(args)
        return code

    monkeypatch.setattr(service_cli, "on_linux", lambda: True)
    monkeypatch.setattr(service_cli, "on_mac", lambda: False)
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    state = ServiceState(installed, "running" if installed else "not installed")
    monkeypatch.setattr(service_cli, "query_service", lambda: state)
    monkeypatch.setattr(service_cli, "run_admin", run_admin)
    return calls


def test_on_linux_the_environment_itself_is_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _linux(monkeypatch, installed=False)
    refused = runner.invoke(app, ["service", "install"], input="n\n")
    assert "Nothing changed" in refused.output
    assert calls == []
    monkeypatch.setattr(service_cli, "connect_service", object)
    done = runner.invoke(app, ["service", "install", "--yes"])
    assert done.exit_code == 0, done.output
    assert calls[0][:3] == ["--admin", "install", "--source"]
    assert "/var/lib/prohori" in done.output.replace("\\", "/")
    assert runner.invoke(app, ["service", "install", "--from", "x"]).exit_code == ExitCode.USAGE


def test_on_linux_it_is_installed_once_and_removed(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _linux(monkeypatch, installed=True)
    assert runner.invoke(app, ["service", "install", "--yes"]).exit_code == ExitCode.SERVICE_FAILED
    done = runner.invoke(app, ["service", "uninstall", "--yes"])
    assert done.exit_code == 0, done.output
    assert calls == [["--admin", "uninstall"]]
    assert "prohori" in done.output


def test_windows_needs_a_build() -> None:
    result = runner.invoke(app, ["service", "install", "--yes"])
    assert result.exit_code == ExitCode.USAGE
    assert "folder of the service build" in result.output  # GitHub colours option names


def test_on_linux_the_reason_is_said_plainly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _linux(monkeypatch, installed=False, code=AdminExit.FAILED)
    failed = runner.invoke(app, ["service", "install", "--yes"])
    assert failed.exit_code == ExitCode.SERVICE_FAILED
    assert "it failed" in failed.output
    assert "event log" not in failed.output
    service_cli._to_stderr("Traceback\n  x\nprohori.x.InstallError: /srv/a: belongs to user 7\n")
    service_cli._to_stderr("the step: FAILED []")
    assert capsys.readouterr().err == "/srv/a: belongs to user 7\nthe step: FAILED []\n"
