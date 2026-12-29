# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The pages about this PC, with the core of a real service on a made-up PC."""

import subprocess
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.checkup import Area, Result, Risk, Status
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import (
    COMMANDS,
    Caller,
    LoopbackClient,
    Response,
    ServiceCore,
    ServiceUnavailableError,
    UntrustedServerError,
)
from prohori.endpoint.service.protocol import ErrorCode
from prohori.ui.access import Access
from prohori.ui.data import EmptySource
from prohori.ui.pc import READS, NotAnsweredError, ThisPc, tell_story
from tests.unit.ui.conftest import SCRIPT, Browser
from tests.unit.ui.test_pages import Page

MakeApp = Callable[..., Any]
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
SHELL = r"C:\Windows\System32\cmd.exe"
POLICY = """\
version: 1
mode: enforce
playbooks:
  - id: office
    when: {rule: PRH-PROC-002}
    do: [isolate_host]
    mode: MODE
"""
PATHS = ("/pc", "/pc/stories", "/pc/stories/story-1", "/pc/actions", "/pc/checkup", "/pc/audit")


@dataclass
class Watched:
    """A client that writes down what is sent, and can answer in the place of the service."""

    inner: LoopbackClient
    sent: list[str] = field(default_factory=list)
    instead: dict[str, Any] = field(default_factory=dict)

    def send(self, cmd: str, **args: object) -> Response:
        self.sent.append(cmd)
        if cmd in self.instead:
            given = self.instead[cmd]
            if isinstance(given, Exception):
                raise given
            return given if isinstance(given, Response) else Response("r", ok=True, result=given)
        return self.inner.send(cmd, **args)


@pytest.fixture(params=["enforce"])
def client(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Watched]:
    """A service that saw Word start a shell, and acted, or (``ask``) asks about it."""
    machine = FakeOS()
    policy = POLICY.replace("MODE", request.param)
    (tmp_path / "policy.yml").write_text(policy, encoding="utf-8")
    keys = MemoryKeyStore(b"c" * 32)
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=keys, fsync=False) as log:
        core = ServiceCore(machine, log, builtin(), policy_file=tmp_path / "policy.yml")
        word = machine.start_process(WORD)
        shell = machine.start_process(SHELL, parent=word.pid)
        for number in range(12):
            machine.write_file(f"C:\\Users\\me\\{SCRIPT}\x1b{number:02}.txt", by=shell.pid)
        core.feed(machine.take_events())
        yield Watched(LoopbackClient(core.handle, Caller(user="me", elevated=False)))


@pytest.fixture
def browser(client: Watched, make_app: MakeApp, access: Access, tmp_path: Path) -> Browser:
    pc = ThisPc(lambda: client, tmp_path / "audit")
    browser = Browser(make_app(EmptySource(), pc=pc))
    browser.get(f"/open?key={access.key}")
    return browser


@pytest.mark.parametrize("client", ["ask"], indirect=True)
def test_the_protection_and_what_waits(browser: Browser) -> None:
    text = browser.get("/pc").text
    assert "Prohori has been watching this PC since" in text
    assert "It acts by itself where the policy allows it" in text
    assert "May it cut this PC off the network?" in text
    assert "<code>prohori respond approve " in text
    assert "<form" not in text  # answering is not done here
    assert "<code>prohori respond waiting</code>" in browser.get("/pc/stories/story-1").text


def test_a_story_from_the_list_to_its_end(browser: Browser) -> None:
    listed = browser.get("/pc/stories").text
    assert 'href="/pc/stories/story-1"' in listed
    assert "WINWORD.EXE" in listed
    text = browser.get("/pc/stories/story-1").text
    order = [text.index(f"<h2>{h}</h2>") for h in ("What happened", "How sure are we")]
    order += [text.index("<h2>What to do now</h2>"), text.index("<h2>Alerts</h2>")]
    assert order == sorted(order)
    assert "files written or deleted: 12" in text
    assert "<code>prohori respond undo " in text
    assert "&lt;script&gt;" in text
    assert "<script" not in text
    assert "\x1b" not in text
    assert "C:\\Users\\me\\" not in text  # the account's name is taken out
    assert "no story" in browser.get("/pc/stories/story-9").text


def test_what_prohori_did(browser: Browser, client: Watched) -> None:
    text = browser.get("/pc/actions").text
    assert "cut this PC off the network" in text
    assert "in effect" in text
    assert "Take it back: <code>prohori respond undo " in text
    client.instead["actions"] = [
        {"id": "act-9", "action": "new_one", "state": "failed", "error": "no", "target": SCRIPT}
    ]
    text = browser.get("/pc/actions").text
    assert "new_one" in text
    assert "failed: no" in text
    assert "Take it back" not in text
    client.instead["actions"] = []
    assert "it only told you" in browser.get("/pc/actions").text


def _result(status: Status, title: str) -> dict[str, Any]:
    found = Result(title, next(iter(Area)), title, status, "Off", Risk.HIGH, "Because.", "Do this.")
    return found.as_dict()


def test_the_checkup(browser: Browser, client: Watched) -> None:
    client.instead["checkup"] = {"latest": None}
    assert "has not looked yet" in browser.get("/pc/checkup").text
    rows = [
        _result(Status.AT_RISK, "Firewall"),
        _result(Status.OK, "Antivirus"),
        _result(Status.UNKNOWN, f"Odd {SCRIPT}"),
    ]
    latest = {"time": "2026-12-26T10:00:00Z", "windows": "Windows 11", "results": rows}
    client.instead["checkup"] = {"latest": latest}
    answer = browser.get("/pc/checkup")
    assert "Looked at 2026-12-26 10:00 UTC: Windows 11" in answer.text
    flagged, others = answer.text.split("Everything else", 1)
    assert "Firewall" in flagged
    assert "Do this." in flagged
    assert "Antivirus" in others
    assert Page(answer.text).problems == []
    client.instead["checkup"] = {"latest": {**latest, "results": [{"id": "x"}]}}
    assert "cannot be read" in browser.get("/pc/checkup").text


def test_a_look_that_failed_is_not_shown_as_all_well(browser: Browser, client: Watched) -> None:
    latest = {"time": "2026-12-26T10:00:00Z", "results": [], "error": "OSError: no"}
    client.instead["checkup"] = {"latest": latest, "running": None}
    text = browser.get("/pc/checkup").text
    assert "The last look did not work." in text
    assert "<p>Nothing.</p>" not in text
    assert 'http-equiv="refresh"' not in text
    client.instead["checkup"] = {"latest": latest, "running": "fix"}
    text = browser.get("/pc/checkup").text
    assert "looking again now" in text
    assert 'http-equiv="refresh"' in text
    assert "<form" not in text  # here nothing is asked for


def test_whether_a_fix_waits_for_a_restart(client: Watched, tmp_path: Path) -> None:
    def waits(fix: str, made: object, booted: datetime | None) -> bool:
        client.instead["checkup_fixes"] = {"in_effect": [{"fix": fix, "time": made}]}
        (found,) = ThisPc(lambda: client, tmp_path, lambda: booted).fixes()
        return bool(found["restart"])

    start = datetime(2026, 12, 29, 11, 0, 30, tzinfo=UTC)
    assert waits("smb1", "2026-12-29T11:00:45.1Z", start)  # in the same minute, but after it
    assert not waits("smb1", "2026-12-29T11:00:15.1Z", start)
    assert not waits("smb1", "2026-12-29T11:00:45.1Z", None)
    assert not waits("smb1", "2026-12-29T11:00:45", start)
    assert not waits("smb1", None, start)
    assert not waits("autorun", "2026-12-29T11:00:45.1Z", start)
    booted = ThisPc(lambda: client, tmp_path).booted()
    assert booted is not None
    assert booted < datetime.now(UTC)


def test_the_audit_log_is_checked(browser: Browser, tmp_path: Path) -> None:
    text = browser.get("/pc/audit").text
    assert "Whole" in text
    assert "signatures were not checked" in text
    log = next((tmp_path / "audit").glob("audit*.jsonl"))
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join([lines[0], *lines[2:]]))
    broken = browser.get("/pc/audit").text
    assert "Broken" in broken
    assert "Do not trust" in broken


@pytest.mark.parametrize("path", PATHS)
def test_these_pages_can_be_used_by_everybody(browser: Browser, path: str) -> None:
    answer = browser.get(path)
    assert answer.status_code == 200
    page = Page(answer.text)
    assert page.problems == []
    assert page.headings.count(1) == 1
    assert all(b - a <= 1 for a, b in zip(page.headings, page.headings[1:], strict=False))


# ---------------------------------------------------------------------- only asked


def test_the_service_is_only_asked(browser: Browser, client: Watched) -> None:
    for path in PATHS:
        browser.get(path)
    assert set(client.sent) == READS - {
        "vault",
        "checkup_fixes",
        "policy",
    }  # the app asks for those
    for path in PATHS:
        for method in ("POST", "PUT", "DELETE"):
            assert browser.ask(method, path).status_code == 405


@pytest.mark.parametrize("command", sorted(set(COMMANDS) - READS))
def test_no_other_command_can_be_sent(client: Watched, tmp_path: Path, command: str) -> None:
    with pytest.raises(ValueError, match=command):
        ThisPc(lambda: client, tmp_path).ask(command)
    assert client.sent == []


def test_every_command_that_is_sent_needs_no_administrator() -> None:
    assert not [name for name in READS if COMMANDS[name][1]]


# ---------------------------------------------------------------------- when it cannot answer


def test_no_service_is_said_plainly(make_app: MakeApp, access: Access) -> None:
    browser = Browser(make_app(EmptySource()))
    browser.get(f"/open?key={access.key}")
    for path in PATHS[:-1]:
        text = browser.get(path).text
        assert "Prohori is not watching this PC" in text
        assert "prohori service start" in text
    assert "no audit log on this PC" in browser.get("/pc/audit").text


@pytest.mark.parametrize(
    ("given", "said"),
    [
        (UntrustedServerError("x"), "Nothing was sent to it"),
        (ServiceUnavailableError("gone"), "does not answer"),
        (OSError(5, "broken pipe"), "does not answer"),
        (Response.failure("r", ErrorCode.FAILED, f"no {SCRIPT}"), "no &lt;script&gt;"),
        (ImportError("psutil"), "do not know whether it watches this PC"),
    ],
)
def test_a_service_that_cannot_answer(
    browser: Browser, client: Watched, given: object, said: str
) -> None:
    client.instead["status"] = given
    answer = browser.get("/pc")
    assert answer.status_code == 200
    assert said in answer.text


def test_problems_of_the_service_are_told(browser: Browser, client: Watched) -> None:
    client.instead["proposals"] = []
    client.instead["status"] = {
        "mode": "observe",
        "level": "watch",
        "breaker_tripped": True,
        "last_gap": {"since": "2026-12-26T01:00:00Z", "until": "2026-12-26T02:00:00Z"},
        "policy_problems": [f"line 3 {SCRIPT}"],
        "journal_problems": ["seq 4"],
        "checkup": {"audit_ok": False, "attention": 2},
        "failures": {"looks": 3},
        "sensors": {"gaps": ["Sysmon is not installed"]},
    }
    text = browser.get("/pc").text
    for said in (
        "never acts by itself",
        "<strong>watch</strong>",
        "<code>prohori respond reset-limit</code>",
        "from 2026-12-26 01:00 UTC to 2026-12-26 02:00 UTC",
        "line 3 &lt;script&gt;",
        "seq 4",
        "no longer checks out",
        "found 2 protection(s)",
        "A part of the service fails: looks",
        "Sysmon is not installed",
    ):
        assert said in text, said


def test_a_log_that_cannot_be_read(
    client: Watched, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(*_: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr("prohori.ui.pc.verify", refused)
    with pytest.raises(NotAnsweredError, match="Permission denied"):
        ThisPc(lambda: client, tmp_path / "audit").audit()


def test_other_computers_see_nothing_of_this_pc(
    make_app: MakeApp, access: Access, client: Watched, tmp_path: Path
) -> None:
    app = make_app(EmptySource(), pc=ThisPc(lambda: client, tmp_path / "audit"))
    far = Browser(app, address="192.0.2.7")
    far.get(f"/open?key={access.key}")
    assert far.get("/incidents").status_code == 200
    for path in PATHS:
        answer = far.get(path)
        assert answer.status_code == 403
        assert "WINWORD" not in answer.text
    assert client.sent == []


@pytest.mark.parametrize(
    ("severity", "signs", "said"),
    [("low", [], "Not very sure"), ("high", [], "Fairly sure"), ("low", ["a", "b", "c"], "Quite")],
)
def test_how_sure_a_story_is(severity: str, signs: list[str], said: str) -> None:
    view = {"began": "x", "program": "a.exe", "alerts": [{"title": "One"}], "touched": []}
    told = tell_story(view, {"severity": severity, "signs": signs, "alert_count": 1})
    assert told.sure.startswith(said)
    assert "one suspicious sign" in told.what[0]
    assert len(told.now) == 2


def test_the_pages_load_without_the_parts_for_a_pc() -> None:
    """Whoever installed the ui extra alone gets the pages for logs."""
    code = (
        "import sys\n"
        "for name in ('psutil', 'keyring', 'win32api', 'win32pipe', 'pywintypes', 'duckdb'):\n"
        "    sys.modules[name] = None\n"
        "import prohori.ui.pages, prohori.cli.ui\n"
        "from prohori.cli import service\n"
        "from prohori.ui.pc import ThisPc, NotAnsweredError, NotRunningError\n"
        "try:\n"
        "    ThisPc(service.connect_service, service.data_dir()).ask('status')\n"
        "except NotRunningError:\n"
        "    print('fine' if sys.platform != 'win32' else 'says that nothing runs')\n"
        "except NotAnsweredError as error:\n"
        "    print('fine' if 'prohori[endpoint,ui]' in str(error) else error)\n"
    )
    done = subprocess.run(  # noqa: S603 - this Python, our own code
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert done.stdout.strip() == "fine", done.stderr
