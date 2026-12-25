# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori checkup`` with scripted facts: the PC running the tests is never read (R8)."""

import json
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import checkup as checkup_cli
from prohori.cli import service as service_cli
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.checkup import CHECK_IDS, Facts, System, run_checks
from prohori.endpoint.checkup import checks as c
from prohori.endpoint.checkup.folders import PREFIX
from prohori.endpoint.service import LoopbackClient
from prohori.endpoint.service.layout import ServiceState
from tests.unit.cli.test_service_cli import INSTALLED
from tests.unit.endpoint.test_checkup import DENIED, HOME_24H2_OLD, facts
from tests.unit.endpoint.test_service_checkups import Rig as CheckupRig
from tests.unit.endpoint.test_service_hardening import ADMIN, USER
from tests.unit.endpoint.test_service_hardening import Rig as HardeningRig

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
WINDOWS_INFO = facts().windows.as_dict()


@pytest.fixture
def scripted(monkeypatch: pytest.MonkeyPatch) -> list[Facts]:
    shown = [facts()]
    monkeypatch.setattr(checkup_cli, "collect_facts", lambda: shown[0])
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)  # no service runs
    return shown


def test_a_hardened_pc(scripted: list[Facts]) -> None:
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == 0, done.output
    assert "Security checkup: Windows 11 Pro 26H2, build 26300.7300" in done.output
    assert "Nothing needs attention." in done.output
    assert f"Summary: {len(CHECK_IDS)} ok." in done.output
    assert "Prohori changed nothing" in done.output
    for heading in ("Antivirus", "Firewall and network", "Device security", "Logging"):
        assert f"\n{heading}\n" in done.output


def test_what_needs_attention_comes_first_with_advice(scripted: list[Facts]) -> None:
    scripted[0] = facts(
        {
            f"reg:{c.REG_UAC_LUA}": 0,
            "user.is_admin": True,
            "tpm": DENIED,
            "firewall": [{"Name": "Public", "Enabled": "False", "LogBlocked": "True"}],
        },
        windows=HOME_24H2_OLD,
    )
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == 0, done.output
    out = done.output
    assert "Not run as administrator: 1 check(s) need an administrator prompt" in out
    attention = out[out.index("What needs attention") :]
    assert attention.index("User Account Control: off") < attention.index("Everyday account")
    assert attention.index(
        "Windows Firewall: off for Public (at risk, high risk)"
    ) < attention.index("Everyday account")
    assert "What to do: Turn the firewall on" in attention
    assert "N/A" in out  # Home: no attack surface reduction rules, no Remote Desktop
    assert "1 needs admin" in out


def test_json(scripted: list[Facts]) -> None:
    scripted[0] = facts({f"reg:{c.REG_SECURE_BOOT}": 0})
    done = runner.invoke(app, ["checkup", "-f", "json"])
    assert done.exit_code == 0, done.output
    data = json.loads(done.output)
    assert data["windows"]["build"] == 26300
    assert data["elevated"] is True
    assert data["summary"]["at_risk"] == 1
    assert len(data["results"]) == len(CHECK_IDS)
    secure_boot = next(r for r in data["results"] if r["id"] == "secure-boot")
    assert secure_boot["status"] == "at_risk"
    assert secure_boot["advice"]


def test_one_check_with_details(scripted: list[Facts]) -> None:
    done = runner.invoke(app, ["checkup", "--check", "smb1", "-c", "uac"])
    assert done.exit_code == 0, done.output
    assert "SMBv1 file sharing" in done.output
    assert "Why: The 1980s file-sharing protocol" in done.output
    assert "Windows Firewall" not in done.output
    assert "Summary: 2 ok." in done.output


def test_list_and_unknown_checks(scripted: list[Facts]) -> None:
    done = runner.invoke(app, ["checkup", "--list"])
    assert done.output.split() == list(CHECK_IDS)
    bad = runner.invoke(app, ["checkup", "--check", "nope"])
    assert bad.exit_code == ExitCode.USAGE
    assert "no check named nope" in bad.output


def test_state_text_from_the_pc_is_sanitized(scripted: list[Facts]) -> None:
    passive = facts()
    values = dict(passive.values)
    values["defender.status"] = {**values["defender.status"], "AMRunningMode": "Passive Mode"}
    values["av.products"] = ["Evil\x1b[31mAV"]
    scripted[0] = Facts(values, passive.windows, passive.elevated)
    done = runner.invoke(app, ["checkup", "-c", "defender-realtime"])
    assert "\x1b" not in done.output
    assert "protected by Evil" in done.output


def test_linux_has_checks_of_its_own(
    scripted: list[Facts], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(checkup_cli, "this_system", lambda: System.LINUX)
    scripted[0] = Facts({"aslr": "0\n"}, system=System.LINUX, name="Ubuntu 24.04 LTS")
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == 0, done.output
    assert "Ubuntu 24.04 LTS" in done.output
    assert "Random memory layout: off" in done.output
    assert "prohori checkup fix" not in done.output
    data = json.loads(runner.invoke(app, ["checkup", "-f", "json"]).output)
    assert data["system"] == {"kind": "linux", "name": "Ubuntu 24.04 LTS"}
    assert "linux-firewall" in runner.invoke(app, ["checkup", "--list"]).output
    assert runner.invoke(app, ["checkup", "-c", "smb1"]).exit_code == ExitCode.USAGE
    fix = runner.invoke(app, ["checkup", "fix", "linux-firewall"])
    assert fix.exit_code == ExitCode.USAGE
    assert "on Windows only" in fix.output


def test_the_linux_services_answer_is_read_back() -> None:
    latest = {
        "windows_info": facts().windows.as_dict(),
        "windows": "Ubuntu 24.04 LTS",
        "system": "linux",
        "elevated": True,
        "time": "2026-12-24T09:00:00+00:00",
        "results": [r.as_dict() for r in run_checks(Facts({}, system=System.LINUX))],
    }
    reading = checkup_cli._reading_of(latest)
    assert reading is not None
    assert reading.facts.describe() == "Ubuntu 24.04 LTS"
    assert checkup_cli._reading_of({**latest, "system": "amiga"}) is None


# ---------------------------------------------------------------- fixes (step 47b)


class FixRig(HardeningRig):
    calls: list[list[str]]


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[FixRig]:
    """A running service core with a fake hardener; the administrator step drives it."""
    rig = FixRig(tmp_path)
    monkeypatch.setattr(
        service_cli, "connect_service", lambda: LoopbackClient(rig.core.handle, USER)
    )
    monkeypatch.setattr(
        service_cli,
        "query_service",
        lambda: ServiceState(installed=True, state="running", command_line=INSTALLED),
    )
    calls: list[list[str]] = []

    def admin_step(_executable: Path, args: list[str]) -> int:
        calls.append(args)
        fix_id = args[args.index("--fix") + 1]
        answer = LoopbackClient(rig.core.handle, ADMIN).send(
            "checkup_fix", id=fix_id, undo="--undo" in args
        )
        assert rig.core.hardening is not None
        rig.core.hardening.wait(10)
        job = rig.core.hardening.jobs[-1]
        return 0 if answer.ok and job.result is not None and job.result.ok else 10

    monkeypatch.setattr(service_cli, "run_admin", admin_step)
    rig.calls = calls
    yield rig
    rig.close()


def test_fix_says_what_it_changes_asks_and_undoes(service: FixRig) -> None:
    declined = runner.invoke(app, ["checkup", "fix", "firewall"], input="n\n")
    assert "Turn Windows Firewall on for every profile. It changes:" in declined.output
    assert "Firewall, Public profile" in declined.output
    assert "Note: Programs that wait for connections" in declined.output
    assert "Nothing changed." in declined.output
    assert service.calls == []
    done = runner.invoke(app, ["checkup", "fix", "firewall", "--yes"])
    assert done.exit_code == 0, done.output
    assert service.calls == [["--admin", "checkup-fix", "--fix", "firewall"]]
    assert service.hardener.values["Public:Enabled"] == "True"
    assert "done" in done.output
    listed = runner.invoke(app, ["checkup", "fix", "--list"])
    assert "firewall" in listed.output
    assert "in effect" in listed.output
    undone = runner.invoke(app, ["checkup", "fix", "--undo", "firewall", "--yes"])
    assert undone.exit_code == 0, undone.output
    assert "put back as it was" in undone.output
    assert service.hardener.values["Public:Enabled"] == "False"


def test_a_fix_windows_refuses_fails_with_the_reason(service: FixRig) -> None:
    service.hardener.ignore.add("Public:Enabled")
    done = runner.invoke(app, ["checkup", "fix", "firewall", "--yes", "-f", "json"])
    assert done.exit_code == ExitCode.SERVICE_FAILED
    data = json.loads(done.stdout)
    assert data["job"]["result"]["outcome"] == "not_accepted"
    assert "checkup fix --list" in done.stderr


def test_fix_refusals_before_anything_runs(
    service: FixRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    unknown = runner.invoke(app, ["checkup", "fix", "defender-tamper"])
    assert unknown.exit_code == ExitCode.USAGE
    assert "no fix for 'defender-tamper'" in unknown.output
    monkeypatch.setenv("SESSIONNAME", "RDP-Tcp#3")
    remote = runner.invoke(app, ["checkup", "fix", "remote-desktop", "--yes"])
    assert remote.exit_code == ExitCode.USAGE
    assert "Remote Desktop session" in remote.output
    monkeypatch.setattr(service_cli, "connect_service", lambda: None)
    down = runner.invoke(app, ["checkup", "fix", "autorun", "--yes"])
    assert down.exit_code == ExitCode.SERVICE_DOWN
    assert service.calls == []
    offline = runner.invoke(app, ["checkup", "fix", "--list", "-f", "json"])
    assert len(json.loads(offline.stdout)["fixes"]) >= 20


def test_the_checkup_points_to_fixes(scripted: list[Facts]) -> None:
    scripted[0] = facts({f"reg:{c.REG_SCRIPT_BLOCK}": None, f"reg:{c.REG_SECURE_BOOT}": 0})
    done = runner.invoke(app, ["checkup"])
    assert "Prohori can do it: prohori checkup fix script-block-logging" in done.output
    assert "fix secure-boot" not in done.output
    data = json.loads(runner.invoke(app, ["checkup", "-f", "json"]).output)
    fixes = {r["id"]: r["fix"] for r in data["results"]}
    assert fixes["script-block-logging"] == "script-block-logging"
    assert fixes["secure-boot"] is None


# ---------------------------------------------------------------------- asking the service

FIREWALL_OFF = {
    "firewall": [
        {"Name": n, "Enabled": "False", "LogBlocked": "True"}
        for n in ("Domain", "Private", "Public")
    ]
}


@pytest.fixture
def with_service(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[CheckupRig]:
    rig = CheckupRig(tmp_path)
    rig.facts = facts(FIREWALL_OFF)
    monkeypatch.setattr(
        service_cli, "connect_service", lambda: LoopbackClient(rig.core.handle, USER)
    )
    monkeypatch.setattr(checkup_cli, "SERVICE_POLL_SECONDS", 0.01)
    local = facts()

    def read_here() -> Facts:
        rig.reading_here = True
        return local

    monkeypatch.setattr(checkup_cli, "collect_facts", read_here)
    yield rig
    rig.close()


def test_the_service_answers_when_it_runs(with_service: CheckupRig) -> None:
    done = runner.invoke(app, ["checkup"])
    assert done.exit_code == 0, done.output
    assert "Read by the Prohori service (as SYSTEM, with your settings)" in done.output
    assert "Windows Firewall" in done.output
    assert "Not run as administrator" not in done.output
    assert not with_service.reading_here
    (record,) = with_service.records("checkup")
    assert record["data"]["trigger"] == "request"
    as_json = json.loads(runner.invoke(app, ["checkup", "-f", "json", "-c", "firewall"]).stdout)
    assert as_json["source"] == "service"
    assert as_json["checked_at"] == record["time"]  # a run a moment ago is shown, not repeated
    assert [r["id"] for r in as_json["results"]] == ["firewall"]
    assert as_json["windows"]["build"] == 26300
    assert len(with_service.records("checkup")) == 1


def test_local_reads_from_this_prompt(with_service: CheckupRig) -> None:
    done = runner.invoke(app, ["checkup", "--local", "-f", "json"])
    assert json.loads(done.stdout)["source"] == "prompt"
    assert with_service.reading_here
    assert with_service.records("checkup") == []


def test_a_failed_service_run_falls_back_to_this_prompt(with_service: CheckupRig) -> None:
    with_service.failure = OSError("PowerShell did not answer")
    done = runner.invoke(app, ["checkup", "-f", "json"])
    assert json.loads(done.stdout)["source"] == "prompt"
    assert "could not run the checkup" in done.stderr
    assert with_service.reading_here


def test_a_service_that_takes_too_long_is_not_waited_for(
    with_service: CheckupRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(checkup_cli, "SERVICE_WAIT_SECONDS", 0.05)
    with_service.gate = threading.Event()  # the run never finishes reading
    done = runner.invoke(app, ["checkup", "-f", "json"])
    assert json.loads(done.stdout)["source"] == "prompt"
    with_service.gate.set()


def test_a_service_without_the_checkup_is_not_asked(
    monkeypatch: pytest.MonkeyPatch, scripted: list[Facts], tmp_path: Path
) -> None:
    rig = HardeningRig(tmp_path)  # a core with no checkup reader
    try:
        monkeypatch.setattr(
            service_cli, "connect_service", lambda: LoopbackClient(rig.core.handle, USER)
        )
        done = runner.invoke(app, ["checkup", "-f", "json"])
        assert json.loads(done.stdout)["source"] == "prompt"
    finally:
        rig.close()


@pytest.mark.parametrize(
    "latest",
    [
        {"error": "OSError: x"},
        {"windows_info": None},
        {"windows_info": {"build": 1}},
        {"windows_info": WINDOWS_INFO, "results": [{"id": "x"}]},
        {"windows_info": WINDOWS_INFO, "results": []},
    ],
)
def test_an_odd_service_answer_is_not_used(latest: dict[str, object]) -> None:
    assert checkup_cli._reading_of(latest) is None


@pytest.mark.parametrize("written", ["D:\\Work", "D:/Work/", "D:\\Work\\"])
def test_protect_takes_a_folder_as_people_write_it(
    monkeypatch: pytest.MonkeyPatch, written: str
) -> None:
    made: list[str] = []
    monkeypatch.setattr(checkup_cli, "this_system", lambda: System.WINDOWS)
    monkeypatch.setattr(checkup_cli, "make_fix", lambda fix, **_: made.append(fix.id))
    assert runner.invoke(app, ["checkup", "protect", written, "--yes"]).exit_code == 0
    assert made == [f"{PREFIX}D:\\Work"]
