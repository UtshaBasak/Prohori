# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The buttons of the app, against the core of a real service on a made-up PC. No test starts an
administrator prompt: a stand-in hands the same words to the service as an administrator would."""

import re
import threading
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import typer

from prohori.desktop.acts import Act, Acts
from prohori.desktop.checks import Checks
from prohori.desktop.desk import Desk
from prohori.desktop.plans import ActError
from prohori.desktop.updates import Updates
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.checkup import Status
from prohori.endpoint.checkup.fixes import FIXES
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, Response, ServiceCore, admin
from prohori.ui.access import Access
from prohori.ui.data import EmptySource
from prohori.ui.pages import build_app
from prohori.ui.pc import ThisPc
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page
from tests.unit.ui.test_pc import POLICY, SHELL, WORD, Watched, _result

__all__ = ["access", "tokens"]  # fixtures
EXE = Path("C:/Program Files/Prohori/1/prohori-service.exe")
#: The commands of the service behind the words for the administrator.
COMMANDS = {"approve": "approve", "decline": "decline", "undo": "undo"}


class Prompt:
    """Stands in for the system's question and what runs behind it."""

    def __init__(self, core: ServiceCore) -> None:
        self.client = LoopbackClient(core.handle, Caller(user="me", elevated=True))
        self.answer: int | Exception = 0
        self.started: list[list[str]] = []

    def __call__(self, executable: Path, words: list[str]) -> int:
        assert executable == EXE
        self.started.append(words)
        if isinstance(self.answer, Exception):
            raise self.answer
        if self.answer:
            return self.answer
        if words[1] in COMMANDS:
            done = self.client.send(COMMANDS[words[1]], id=words[words.index("--id") + 1])
            return 0 if done.ok else int(admin.AdminExit.NOT_CONTAINED)
        if words[1] == "release-all":
            done = self.client.send("release_all")
            return 0 if done.ok and all(r["ok"] for r in done.result) else 11
        if words[1] == "policy-level":
            level = words[words.index("--level") + 1]
            done = self.client.send("policy_level", level=level, replace="--replace" in words)
            # as the administrator's step reads it: a refusal is an answer with problems
            good = done.ok and not done.result["problems"]
            return 0 if good else int(admin.AdminExit.NOT_CONTAINED)
        return 0


@pytest.fixture(params=["ask"])
def service(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[tuple[Watched, Prompt]]:
    machine = FakeOS()
    policy = tmp_path / "policy.yml"
    policy.write_text(POLICY.replace("MODE", request.param), encoding="utf-8")
    keys = MemoryKeyStore(b"c" * 32)
    with AuditLog(tmp_path / "audit", clock=machine.now, keys=keys, fsync=False) as log:
        core = ServiceCore(machine, log, builtin(), policy_file=policy)
        word = machine.start_process(WORD)
        machine.start_process(SHELL, parent=word.pid)
        core.feed(machine.take_events())
        client = LoopbackClient(core.handle, Caller(user="me", elevated=False))
        yield Watched(client), Prompt(core)


@pytest.fixture
def acts(service: tuple[Watched, Prompt], tmp_path: Path) -> Acts:
    client, prompt = service
    return Acts(ThisPc(lambda: client, tmp_path / "audit"), lambda: EXE, prompt)


@pytest.fixture
def make(access: Access, tokens: Any, tmp_path: Path) -> Callable[[Acts | None, ThisPc], Browser]:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups

    def build(acts: Acts | None, pc: ThisPc) -> Browser:
        desk = Desk(Checks(tmp_path / "reports"), Updates(tmp_path / "app.json"), acts)
        lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
        progress = Progress(tmp_path / "learn.json")
        app = build_app(EmptySource(), access, lookups, tokens, pc, progress, desk)
        browser = Browser(app)
        browser.get(f"/open?key={access.key}")
        return browser

    return build


@pytest.fixture
def browser(acts: Acts, make: Callable[[Acts | None, ThisPc], Browser]) -> Browser:
    return make(acts, acts.pc)


def follow(browser: Browser, page: str, do: str) -> httpx.Response:
    """Press the button for ``do`` on ``page``, and then the one on the page that asks."""
    links = [
        found.replace("&amp;", "&")
        for found in re.findall(r'href="(/act\?[^"]+)"', browser.get(page).text)
        if f"do={do}&" in found
    ]
    asked = browser.get(links[0])
    assert asked.status_code == 200
    assert "Nothing has happened yet" in asked.text
    assert Page(asked.text).problems == []
    fields = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', asked.text))
    return browser.ask("POST", "/act", data=fields)


# ---------------------------------------------------------------------- the buttons


def test_a_question_is_answered_and_then_taken_back(
    browser: Browser, service: tuple[Watched, Prompt]
) -> None:
    client, prompt = service
    answer = follow(browser, "/pc", "approve")
    assert (answer.status_code, answer.headers["location"]) == (303, "/pc")
    assert client.send("proposals").result == []
    assert [a["state"] for a in client.send("actions").result] == ["active"]
    assert "in effect" in browser.get("/pc/actions").text
    assert follow(browser, "/pc/actions", "undo").headers["location"] == "/pc/actions"
    assert client.send("actions").result == []
    assert [words[1] for words in prompt.started] == ["approve", "undo"]


def test_a_question_is_declined(browser: Browser, service: tuple[Watched, Prompt]) -> None:
    client, _ = service
    assert follow(browser, "/pc", "decline").status_code == 303
    assert client.send("proposals").result == []
    assert client.send("actions", all=True).result == []


def test_a_fix_of_the_checkup(browser: Browser, service: tuple[Watched, Prompt]) -> None:
    client, prompt = service
    fix = next(iter(FIXES))
    weak = {**_result(Status.AT_RISK, "x"), "id": fix}
    other = {**weak, "id": "no-fix-for-this"}
    client.instead["checkup"] = {"latest": {"time": "2026-12-26", "results": [weak, other]}}
    assert browser.get("/pc/checkup").text.count("Let Prohori do it") == 1
    assert follow(browser, "/pc/checkup", "fix").status_code == 303
    assert prompt.started == [["--admin", "checkup-fix", "--fix", fix]]


def test_a_fix_is_shown_as_made(
    browser: Browser, acts: Acts, service: tuple[Watched, Prompt]
) -> None:
    client, _ = service
    weak = {**_result(Status.AT_RISK, "SMBv1 file sharing"), "id": "smb1"}
    seen = {"latest": {"time": "2026-12-29T10:55:48Z", "results": [weak]}, "running": None}
    client.instead["checkup"] = seen
    made = {"fix": "smb1", "time": "2026-12-29T11:05:45Z"}
    client.instead["checkup_fixes"] = {"in_effect": [made]}

    acts.pc.booted = lambda: datetime(2026, 12, 21, tzinfo=UTC)
    text = browser.get("/pc/checkup").text
    assert "Let Prohori do it" not in text
    assert "Restart the PC to finish it." in text
    assert "Restart your PC to finish." in text
    assert "SMBv1 file sharing, 2026-12-29 11:05 UTC: waits for a restart" in text
    assert "do=unfix" in text
    assert Page(text).problems == []

    acts.pc.booted = lambda: datetime(2026, 12, 30, tzinfo=UTC)
    assert "Let Prohori do it" in browser.get("/pc/checkup").text  # somebody undid it since
    client.instead["checkup"] = {**seen, "running": "fix"}
    text = browser.get("/pc/checkup").text
    assert "Let Prohori do it" not in text
    assert "It is looking again now." in text
    assert 'http-equiv="refresh"' in text


def test_the_checkup_looks_again_without_an_administrator(
    browser: Browser, acts: Acts, service: tuple[Watched, Prompt]
) -> None:
    client, prompt = service
    client.instead["checkup"] = {"latest": None}
    client.instead["checkup_run"] = Response("r", ok=False, message="a checkup is running")
    text = browser.get("/pc/checkup").text
    assert "run <code>prohori checkup</code>" not in text
    proof = re.search(r'name="proof" value="([^"]+)"', text)
    assert proof is not None
    answer = browser.ask("POST", "/pc/checkup", data={"proof": proof[1]})
    assert (answer.status_code, answer.headers["location"]) == (303, "/pc/checkup")
    assert client.sent.count("checkup_run") == 1
    assert prompt.started == []
    assert browser.ask("POST", "/pc/checkup", data={"proof": "x"}).status_code == 403
    client.instead["checkup_run"] = OSError("gone")
    with pytest.raises(ActError, match="does not answer"):
        acts.look_again()
    acts.pc.connect = lambda: None
    with pytest.raises(ActError, match="does not run"):
        acts.look_again()


def test_a_level_is_chosen(browser: Browser, acts: Acts) -> None:
    text = browser.get("/settings").text
    assert "follows a policy that you wrote yourself" in text
    assert text.count("do=level") == 3
    assert Page(text).problems == []
    planned = acts.plan("level", "protect")
    assert "Protect by itself" in planned.title
    assert "honest program" in planned.risk


def test_a_fresh_install_can_choose_a_level(acts: Acts, browser: Browser, tmp_path: Path) -> None:
    (tmp_path / "policy.yml").unlink()
    acts.pc.connect().send("reload_policy")  # type: ignore[union-attr]
    text = browser.get("/settings").text
    assert "No level is chosen yet" in text
    assert text.count("do=level") == 3
    assert "wrote yourself" not in acts.plan("level", "ask").risk
    acts.do(acts.plan("level", "ask"))
    text = browser.get("/settings").text
    assert text.count("do=level") == 2
    assert "in use" in text
    assert "#level" in browser.get("/pc").text


def test_a_policy_of_ones_own_is_put_aside(acts: Acts, tmp_path: Path) -> None:
    planned = acts.plan("level", "protect")
    assert "put aside, not deleted" in planned.risk
    acts.do(planned)
    assert acts.pc.level() == ("protect", False)
    (kept,) = tmp_path.glob("policy.before-*.yml")
    assert "id: office" in kept.read_text(encoding="utf-8")


def test_a_level_takes_the_place_of_another(acts: Acts, browser: Browser, tmp_path: Path) -> None:
    (tmp_path / "policy.yml").unlink()
    acts.do(acts.plan("level", "watch"))
    assert acts.pc.status()["level"] == "watch"
    assert follow(browser, "/settings", "level").headers["location"] == "/settings"
    assert acts.pc.status()["level"] == "ask"
    assert "in use" in browser.get("/settings").text


def test_the_week_names_no_command_in_the_app(browser: Browser) -> None:
    text = browser.get("/pc").text
    assert "question waits for you." in text
    assert "(prohori" not in text


def test_a_level_the_service_refuses(
    acts: Acts, service: tuple[Watched, Prompt], tmp_path: Path
) -> None:
    before = (tmp_path / "policy.yml").read_text(encoding="utf-8")
    service[0].instead["policy"] = {"level": None, "file": False}  # it was not there when asked
    with pytest.raises(ActError, match="the service refused it"):
        acts.do(acts.plan("level", "protect"))
    assert (tmp_path / "policy.yml").read_text(encoding="utf-8") == before


# ---------------------------------------------------------------------- what is refused


@pytest.mark.parametrize(
    ("do", "about"),
    [
        ("approve", "prop-999"),
        ("approve", ""),
        ("undo", "act-999"),
        ("fix", "nothing"),
        ("unfix", "../x"),
        ("level", "off"),
        ("stop", "x"),
        ("uninstall", ""),
        ("", ""),
        ("undo", "act-1 --remove-data"),
    ],
)
def test_only_what_the_service_knows_can_be_done(
    browser: Browser, service: tuple[Watched, Prompt], do: str, about: str
) -> None:
    proof = re.findall(r'name="proof" value="(\w+)"', browser.get("/").text)[0]
    assert browser.get("/act", params={"do": do, "about": about}).status_code == 409
    fields = {"proof": proof, "do": do, "about": about}
    assert browser.ask("POST", "/act", data=fields).status_code == 409
    assert service[1].started == []


def test_only_our_own_form_does_anything(
    browser: Browser, service: tuple[Watched, Prompt], access: Access
) -> None:
    ask = service[0].send("proposals").result[0]["id"]
    for proof in ("", "x"):
        fields = {"proof": proof, "do": "approve", "about": ask}
        assert browser.ask("POST", "/act", data=fields).status_code == 403
    far = Browser(browser.app, address="192.0.2.7")
    far.get(f"/open?key={access.key}")
    assert far.get("/act", params={"do": "approve", "about": ask}).status_code == 404
    assert service[1].started == []


def test_reading_the_question_does_nothing(
    browser: Browser, service: tuple[Watched, Prompt]
) -> None:
    ask = service[0].send("proposals").result[0]["id"]
    for _ in range(3):
        browser.get("/act", params={"do": "approve", "about": ask})
    assert service[1].started == []
    assert len(service[0].send("proposals").result) == 1


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        (int(admin.AdminExit.DECLINED), "You said no to the system"),
        (int(admin.AdminExit.NOT_CONTAINED), "It was not done"),
        (77, "ended with code 77"),
        (typer.Exit(2), "sudo prohori respond approve"),
        (OSError(5, "refused"), "could not be started"),
    ],
)
def test_what_did_not_work_is_said(
    browser: Browser, service: tuple[Watched, Prompt], answer: int | Exception, said: str
) -> None:
    service[1].answer = answer
    done = follow(browser, "/pc", "approve")
    assert done.status_code == 409
    assert said in done.text
    assert len(service[0].send("proposals").result) == 1


def test_one_question_of_the_system_at_a_time(acts: Acts) -> None:
    ask = acts.pc.status()["waiting"][0]["id"]
    planned = acts.plan("approve", ask)
    asked, go_on = threading.Event(), threading.Event()

    def slow(_exe: Path, _words: list[str]) -> int:
        asked.set()
        go_on.wait(10)
        return 0

    acts.run_admin = slow
    first = threading.Thread(target=acts.do, args=(planned,))
    first.start()
    assert asked.wait(10)
    with pytest.raises(ActError, match="still open"):
        acts.do(planned)
    go_on.set()
    first.join(10)
    acts.do(planned)  # and afterwards again


def test_the_command_line_says_the_same(acts: Acts) -> None:
    ask = acts.pc.status()["waiting"][0]["id"]
    fix = next(iter(FIXES))
    said = [
        Acts.command(acts.plan(act, about))
        for act, about in [("approve", ask), ("decline", ask), ("fix", fix), ("unfix", fix)]
    ]
    assert said == [
        f"prohori respond approve {ask}",
        f"prohori respond decline {ask}",
        f"prohori checkup fix {fix}",
        f"prohori checkup fix {fix} --undo",
    ]
    assert Acts.command(acts.plan("level", "ask")) == "prohori policy init --level ask"
    assert len(Act) == 14


def test_no_service_no_buttons(
    make: Callable[[Acts | None, ThisPc], Browser], tmp_path: Path
) -> None:
    nobody = ThisPc(lambda: None, tmp_path)
    acts = Acts(nobody, lambda: EXE, lambda *_: pytest.fail("nothing is started"))
    browser = make(acts, nobody)
    assert "turn on the protection of this PC" in browser.get("/settings").text
    answer = browser.get("/act", params={"do": "undo", "about": "act-1"})
    assert "service does not run" in answer.text
    assert make(None, nobody).get("/act").status_code == 409
