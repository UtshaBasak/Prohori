# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``check-pc`` and ``help-me`` on Linux (step 91c), with a made-up journal, made-up log files and a
made-up tree of files."""

# Made-up paths of temporary folders; nothing is written there.
# ruff: noqa: S108

import gzip
import io
import json
import re
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import check_pc, checkup, help_me
from prohori.cli.app import app
from prohori.endpoint.checkup.model import Status
from prohori.endpoint.helpme import linux as steps
from prohori.endpoint.helpme.plans import PLANS, SOURCES, Situation, steps_for
from prohori.endpoint.helpme.render import plan_text
from prohori.endpoint.lookback import linux, macos, words, words_linux
from prohori.endpoint.lookback.logs import Report, System, Verdict
from prohori.endpoint.lookback.places import Autostart, Place, Places
from prohori.endpoint.lookback.places_linux import Tree
from prohori.endpoint.lookback.render import as_bundle, as_page, as_text
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.sensors.hub import ChannelState
from tests.unit.endpoint.test_help_me import _result

runner = CliRunner()
NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=UTC)
RULES = builtin()


def entry(message: str, minutes: float, **more: str) -> str:
    stamp = int((NOW - timedelta(minutes=minutes)).timestamp() * 10**6)
    fields = {
        "__REALTIME_TIMESTAMP": str(stamp),
        "SYSLOG_IDENTIFIER": "sshd",
        "_COMM": "sshd",
        "_PID": "812",
        "_HOSTNAME": "pc",
        "_UID": "0",
        "MESSAGE": message,
        **more,
    }
    return json.dumps(fields)


def wrong(minutes: float, name: str = "amina") -> str:
    return entry(f"Failed password for {name} from 203.0.113.9 port 40000 ssh2", minutes)


def right(minutes: float, address: str = "203.0.113.9") -> str:
    return entry(f"Accepted password for amina from {address} port 40001 ssh2", minutes)


class Journal:
    """``journalctl`` with made-up entries, given oldest first."""

    def __init__(self, *lines: str, code: int = 0, oldest: float = 90 * 24 * 60) -> None:
        self.lines = lines
        self.code = code
        self.oldest = oldest
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> tuple[int, str]:
        self.calls.append(args)
        if "--lines=+1" in args:
            return self.code, entry("start", self.oldest) if self.oldest else ""
        return self.code, "\n".join(reversed(self.lines))


def look(run: Any, folder: Path = Path("nowhere"), days: int = 30) -> Report:
    return linux.look_back(RULES, NOW, days, run, folder)


# ---------------------------------------------------------------------- the logs


def test_a_quiet_pc() -> None:
    run = Journal(right(5, "127.0.0.1"))
    report = look(run)
    assert report.verdict is Verdict.NOTHING
    (coverage,) = report.coverage
    assert (coverage.log, coverage.state, coverage.records) == ("journal", ChannelState.READING, 1)
    assert run.calls[0][0] == "/usr/bin/journalctl"
    assert "--identifier=sshd" in run.calls[0]


def test_a_guessed_password_is_a_sign_of_an_attack() -> None:
    lines = [wrong(20 - n / 10) for n in range(30)]
    report = look(Journal(*lines, right(10)))
    kinds = {f.kind: f for f in report.findings}
    assert report.findings[0].kind == "PRH-AUTH-003"
    assert report.verdict is Verdict.SIGNS
    assert kinds["linux-ssh-session"].examples == ("amina from 203.0.113.9",)
    assert "Failed password" in report.records["PRH-AUTH-001"][0]
    assert "PRH-AUTH-003" not in {f.kind for f in look(Journal(*lines)).findings}


def test_what_anybody_wrote_under_the_name_of_sshd_does_not_count() -> None:
    forged = [
        entry(f"Failed password for amina from 203.0.113.9 port {n} ssh2", 5, _UID="1000")
        for n in range(30)
    ]
    assert look(Journal(*forged, "not json", "[]")).verdict is Verdict.NOTHING


def log_line(minutes: float, text: str) -> str:
    moment = (NOW - timedelta(minutes=minutes)).isoformat()
    return f"{moment} pc sshd[812]: {text}"


def test_a_short_journal_is_replaced_by_the_log_files(tmp_path: Path) -> None:
    guess = "Failed password for amina from 203.0.113.9 port 4 ssh2"
    (tmp_path / "auth.log").write_text(
        "\n".join(log_line(60 - n / 10, guess) for n in range(30)), encoding="utf-8"
    )
    old = "\n".join(
        [log_line(60 * 24 * 20, "Accepted password for amina from 192.0.2.4 port 4 ssh2")]
    )
    (tmp_path / "auth.log.2.gz").write_bytes(gzip.compress(old.encode()))
    (tmp_path / "auth.log.3.gz").write_bytes(b"broken")
    report = look(Journal(wrong(1), oldest=30), tmp_path)
    assert [c.log for c in report.coverage] == ["auth.log"]
    assert {f.kind for f in report.findings} == {"PRH-AUTH-001", "linux-ssh-session"}
    # A journal that goes back far enough is enough, and both together would count twice.
    assert [c.log for c in look(Journal(wrong(1)), tmp_path).coverage] == ["journal"]


def test_logs_that_cannot_be_read_are_said(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(linux, "is_root", lambda: False)

    def broken(_args: list[str]) -> tuple[int, str]:
        raise FileNotFoundError

    assert look(broken).coverage[0].state is ChannelState.MISSING
    report = look(Journal(code=1, oldest=0))
    assert report.coverage[0].state is ChannelState.DENIED
    text = as_text(report, 30, Language.EN)
    assert "Journal: not read: needs `sudo`" in text
    assert "run this again with `sudo`" in text
    assert "Windows" not in text


def mac_line(message: str, program: str = "/usr/sbin/sshd", second: int = 0) -> str:
    told = {
        "timestamp": f"2026-12-25 11:{second // 60:02d}:{second % 60:02d}.123456+0000",
        "processImagePath": program,
        "processID": 312,
        "eventMessage": message,
    }
    return json.dumps(told)


def test_the_log_of_a_mac() -> None:
    lines = [
        mac_line("Failed password for amina from 203.0.113.9 port 40000 ssh2", second=n)
        for n in range(30)
    ]
    lines.append(mac_line("Accepted password for amina from 203.0.113.9 port 4 ssh2", second=60))
    forged = mac_line("Accepted password for root from 203.0.113.9 port 4 ssh2", "/tmp/sshd")
    text = "\n".join([*lines, forged, "not json", '{"count":31,"finished":1}'])
    since = NOW - timedelta(days=7)
    calls: list[list[str]] = []

    def run(args: list[str]) -> tuple[int, str]:
        calls.append(args)
        return 0, text

    coverage, found = macos.read_log(since, run)
    assert calls[0][:4] == ["/usr/bin/log", "show", "--style", "ndjson"]
    assert (coverage.state, coverage.records) == (ChannelState.READING, 31)
    report = Report(since, NOW)
    linux.judge_events(report, coverage, found, RULES, NOW)
    assert report.findings[0].kind == "PRH-AUTH-003"
    assert macos.read_log(since, lambda _a: (64, ""))[0].state is ChannelState.DENIED

    def broken(_args: list[str]) -> tuple[int, str]:
        raise FileNotFoundError

    assert macos.read_log(since, broken)[0].state is ChannelState.MISSING


# ---------------------------------------------------------------------- the places


@pytest.fixture
def tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(Tree, "changeable", lambda _self, _path: False)
    files = {
        "etc/passwd": "root:x:0:0:root:/root:/bin/bash\namina:x:1000:1::/home/amina:/bin/bash\n",
        "etc/group": "sudo:x:27:amina\n",
        "etc/hosts": "127.0.0.1 localhost\n",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    for home in ("root", "home/amina"):
        (tmp_path / home).mkdir(parents=True)
    return tmp_path


def found_in(tree: Path) -> dict[str, tuple[str, ...]]:
    places, seen = linux.read_places(tree, lambda _args: (1, ""))
    return {f.kind: f.examples for f in linux.judge(places, seen)}


def test_nothing_in_an_ordinary_pc(tree: Path) -> None:
    assert found_in(tree) == {}


def test_each_kind_of_place(tree: Path) -> None:
    (tree / "etc/ld.so.preload").write_text("/usr/local/lib/x.so\n")
    (tree / "etc/crontab").write_text("@daily root /dev/shm/x\n")
    (tree / "home/amina/.ssh").mkdir()
    (tree / "home/amina/.ssh/authorized_keys").write_text("ssh-ed25519 AAAAExample me@laptop\n")
    (tree / "etc/group").write_text("sudo:x:27:amina\ndocker:x:1:helper\n")
    (tree / "etc/hosts").write_text("203.0.113.5 www.paypal.com\n")
    found = found_in(tree)
    assert found["linux-preload"] == ("/usr/local/lib/x.so",)
    assert "/dev/shm/x" in found["linux-autostart"][0]
    assert found["linux-keys"][0].endswith("me@laptop")
    assert "AAAA" not in found["linux-keys"][0]
    assert "helper (group docker)" in found["linux-administrators"]
    assert found["hosts-file"] == ("www.paypal.com -> 203.0.113.5",)


def test_what_rpm_brought_is_left_out(tree: Path) -> None:
    (tree / "etc/crontab").write_text("01 * * * * root run-parts /etc/cron.hourly\n")
    asked: list[list[str]] = []

    def rpm(args: list[str]) -> tuple[int, str]:
        asked.append(args)
        return 0, "/etc/crontab\n"

    assert linux.read_places(tree, rpm)[0].autostarts == []
    assert asked == [["/usr/bin/rpm", "-qal"]]
    assert len(linux.read_places(tree, lambda _a: (1, ""))[0].autostarts) == 1


def test_what_needs_root_is_said_once_for_each_place() -> None:
    places = Places(
        not_read={
            "/var/spool/cron/crontabs": "needs root",
            "/root/.ssh/authorized_keys": "needs root",
            "/root/.bashrc": "needs root",
            "/home/karim": "not there",
        }
    )
    assert set(linux.not_read(places)) == {linux.CRON, linux.KEYS, linux.START}


@pytest.mark.parametrize(
    ("path", "odd"),
    [
        ("/dev/shm/x", True),
        ("/tmp/x", True),
        ("/memfd:x (deleted)", True),
        ("/tmp/.mount_Viewer1a2b/viewer", False),
        ("/usr/bin/firefox", False),
        ("/opt/tool", False),
    ],
)
def test_programs_that_run_from_odd_places(path: str, odd: bool) -> None:
    machine = FakeOS()
    found = linux.running([_process(machine, path)])
    assert bool(found) is odd


def _process(machine: FakeOS, path: str) -> Any:
    from dataclasses import replace

    return replace(next(iter(machine.processes())), executable=path)


# ---------------------------------------------------------------------- the words


def test_nothing_is_missing_in_either_language() -> None:
    assert set(words_linux.WORDS[Language.EN]) == set(words_linux.WORDS[Language.BN])
    assert set(words_linux.WORDS[Language.EN]) <= set(words.WORDS[Language.EN])
    kinds = set(linux.RULES) | set(re.findall(r'"(linux-[a-z-]+)"', _source()))
    assert set(words_linux.BANGLA) == kinds
    assert set(steps.STEPS[Language.EN]) == set(steps.STEPS[Language.BN]) == set(steps.SOURCES)
    assert set(steps.UI[Language.EN]) == set(steps.UI[Language.BN])
    for step, (_what, how) in steps.STEPS[Language.EN].items():
        for name in re.findall(r"`[^`]+`", how):
            assert name in steps.STEPS[Language.BN][step][1], (step, name)
    assert {s for named in steps.SOURCES.values() for s in named} <= set(SOURCES)


def _source() -> str:
    from prohori.endpoint.lookback import remote

    return "".join(Path(str(m.__file__)).read_text(encoding="utf-8") for m in (linux, remote))


@pytest.mark.parametrize("situation", [s for s in Situation if s is not Situation.LOST])
def test_no_plan_names_windows(situation: Situation) -> None:
    text = plan_text(situation, {}, Language.EN, linux=True)
    advice = text.split("Whom to call")[0]
    assert not re.search(r"Windows|Defender|Settings > Apps|Ctrl\+Shift", advice), advice
    shown = {step.id: step for step in steps_for(situation, {}, linux=True)}
    assert list(shown) == [step.id for step in PLANS[situation].steps]


def test_every_place_a_reader_sees_has_words(tree: Path) -> None:
    report = Report(NOW - timedelta(days=30), NOW, system=System.LINUX, places=linux.LOOKED_AT)
    report.not_read = {linux.KEYS: "needs administrator rights"}
    for language in Language:
        page = as_page(report, 30, language)
        assert "Windows" not in page
        assert "sudo" in page


# ---------------------------------------------------------------------- the commands


@pytest.fixture
def pc(tree: Path, monkeypatch: pytest.MonkeyPatch) -> FakeOS:
    machine = FakeOS()
    monkeypatch.setattr(check_pc, "on_linux", lambda: True)
    run = Journal(right(24 * 60, "192.0.2.4"))
    real = linux.look_back

    def back(rules: Any, _now: datetime, days: int) -> Report:
        return real(rules, NOW, days, run, tree)

    places = linux.read_places(tree, lambda _args: (1, ""))
    monkeypatch.setattr(linux, "look_back", back)
    monkeypatch.setattr(linux, "read_places", lambda: places)
    monkeypatch.setattr(help_me, "make_machine", lambda: machine)
    monkeypatch.setattr(checkup, "collect_facts", lambda: None)
    monkeypatch.setattr(help_me, "run_checks", lambda _f: [_result("Firewall", Status.AT_RISK)])
    return machine


@pytest.mark.usefixtures("pc")
def test_check_pc(tmp_path: Path) -> None:
    bundle = tmp_path / "for-helper.zip"
    done = runner.invoke(app, ["check-pc", "--bundle", str(bundle)])
    assert done.exit_code == 3, done.output
    assert "Somebody signed in to this PC over the network (SSH)" in done.output
    assert "Keys to sign in with: looked at" in done.output
    with zipfile.ZipFile(bundle) as packed:
        assert "records/linux-ssh-session.txt" in packed.namelist()
        assert "Accepted password" in packed.read("records/linux-ssh-session.txt").decode()
        assert "Windows" not in packed.read("READ-ME.txt").decode()


def test_help_me(pc: FakeOS) -> None:
    done = runner.invoke(app, ["help-me", "program", "--look"])
    assert done.exit_code == 0, done.output
    assert "clamscan -r -i ~" in done.output
    assert "Some of this PC's protections are off" in done.output
    assert "Installed apps" not in done.output
    assert {call.name for call in pc.calls} == {"processes"}
    data = json.loads(runner.invoke(app, ["help-me", "program", "-f", "json"]).stdout)
    how = {step["id"]: step["how"] for step in data["steps"]}
    assert "App Center" in how["remove-program"]


def test_remote_tools_of_linux() -> None:
    from prohori.endpoint.lookback.remote import remote_access, remote_tool

    assert remote_tool("/usr/sbin/xrdp") == "xrdp"
    assert remote_tool("/usr/bin/x11vnc") == "VNC"
    unit = Autostart(Place.UNIT, "anydesk.service", "/usr/bin/anydesk --service")
    (finding,) = remote_access([], [unit], linux=True)
    assert finding.kind == "linux-remote-tool"


def test_the_bundle_of_windows_is_as_before() -> None:
    report = Report(NOW, NOW, records={"PRH-WIN-001": ["<Event/>"]})
    with zipfile.ZipFile(io.BytesIO(as_bundle(report, 30))) as packed:
        assert packed.read("records/PRH-WIN-001.xml").startswith(b"<Events>")
