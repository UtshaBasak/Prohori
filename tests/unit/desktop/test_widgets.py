# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The widgets, the page to choose them, the extensions, and staying beside the clock: the pages."""

import re
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.desktop.acts import Acts
from prohori.desktop.checks import Checks
from prohori.desktop.desk import Desk
from prohori.desktop.running import Runner
from prohori.desktop.updates import WIDGETS, Choices, Updates
from prohori.ui.access import Access
from prohori.ui.data import EmptySource
from prohori.ui.pages import _here, build_app
from prohori.ui.pc import ThisPc
from prohori.ui.tokens import TokenFile
from tests.unit.desktop.test_acts import acts, service
from tests.unit.ui.conftest import SCRIPT, Browser, access, tokens
from tests.unit.ui.test_pages import Page

__all__ = ["access", "acts", "service", "tokens"]  # fixtures


class Clock:
    """In the place of Windows' clock."""

    can_start = True

    def __init__(self) -> None:
        self.stays: list[bool] = []
        self.shown: list[str] = []
        self.started: bool = False

    def follow(self, stay: bool) -> None:
        self.stays.append(stay)

    def show(self, page: str = "") -> None:
        self.shown.append(page)

    def starts(self) -> bool:
        return self.started

    def start_with_pc(self, on: bool) -> None:
        self.started = on


@pytest.fixture
def desk(acts: Acts, tmp_path: Path) -> Desk:
    calls: list[list[str]] = []

    def run(
        words: Any, typed: str, _folder: Path, _seconds: int
    ) -> tuple[int, str]:  # what a check says, without a program
        calls.append([*words, typed])
        return 3, f"it\n  goes to x\n  high    it starts like a bank {SCRIPT}\nnote: `x`"

    runner = Runner(tmp_path / "r", tmp_path / "s.env", tmp_path / "audit", run=run)
    made = Desk(Checks(tmp_path / "r"), Updates(tmp_path / "app.json"), acts, runner=runner)
    made.beside = Clock()
    return made


def browse(desk: Desk, pc: ThisPc, access: Access, tokens: TokenFile, tmp_path: Path) -> Browser:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups

    lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
    progress = Progress(tmp_path / "learn.json")
    browser = Browser(build_app(EmptySource(), access, lookups, tokens, pc, progress, desk))
    browser.get(f"/open?key={access.key}")
    return browser


@pytest.fixture
def browser(desk: Desk, acts: Acts, access: Access, tokens: TokenFile, tmp_path: Path) -> Browser:
    return browse(desk, acts.pc, access, tokens, tmp_path)


def proof(browser: Browser, page: str) -> str:
    found = re.search(r'name="proof" value="([^"]+)"', browser.get(page).text)
    assert found is not None
    return found[1]


@pytest.mark.parametrize("watched", [True, False])
@pytest.mark.parametrize("kind", list(WIDGETS))
def test_every_widget(
    desk: Desk,
    acts: Acts,
    access: Access,
    tokens: TokenFile,
    tmp_path: Path,
    kind: str,
    watched: bool,
) -> None:
    pc = acts.pc if watched else ThisPc(lambda: None, tmp_path)
    browser = browse(desk, pc, access, tokens, tmp_path)
    answer = browser.get(f"/widget/{kind}")
    assert answer.status_code == 200
    assert Page(answer.text).problems == []
    assert 'aria-label="Pages"' not in answer.text  # no menu: it is small
    assert browser.get("/widgets").status_code == 200


def test_a_widget_opens_with_a_key_of_its_own(browser: Browser, access: Access) -> None:
    answer = browser.get(f"/open?key={access.key}&to=check")
    assert answer.headers["location"] == "/widget/check"
    assert browser.get(f"/open?key={access.key}&to=//evil").headers["location"] == "/"
    assert browser.get("/widget/nothing").status_code == 404


def test_the_protection_shows_the_open_question(browser: Browser) -> None:
    text = browser.get("/widget/status").text
    assert "May Prohori cut this PC off the network?" in text
    assert "Answer" in text


def test_what_happened_is_told_short(browser: Browser) -> None:
    text = browser.get("/widget/happened").text
    assert "WINWORD.EXE" in text
    assert "Program Files" not in text


@pytest.mark.parametrize(
    ("typed", "tool"),
    [("https://bank.example", "link"), ("Your parcel waits: https://x.example", "message")],
)
def test_a_link_or_a_message_is_checked(
    browser: Browser, desk: Desk, typed: str, tool: str
) -> None:
    form = {"proof": proof(browser, "/widget/check"), "text": typed}
    assert browser.ask("POST", "/widget/check", data=form).headers["location"] == "/widget/check"
    assert desk.runner is not None
    for _ in range(100):
        if not desk.runner.jobs[tool].running:
            break
        time.sleep(0.05)
    text = browser.get("/widget/check").text
    assert "Careful with this" in text
    assert "it starts like a bank" in text
    assert "goes to x" not in text  # the reasons only
    assert SCRIPT not in text
    assert "See everything" in text
    assert "it starts like a bank" in browser.get(f"/tool/{tool}").text


def test_a_widget_brings_up_the_app(browser: Browser, desk: Desk) -> None:
    form = {"proof": proof(browser, "/widget/help"), "kind": "help", "page": "undo"}
    assert browser.ask("POST", "/widget/open", data=form).headers["location"] == "/widget/help"
    assert isinstance(desk.beside, Clock)
    assert desk.beside.shown[0].endswith("/act?do=release&about=all")
    for wrong in ({"page": "https://evil.example"}, {"kind": "x"}, {"proof": "x"}):
        assert browser.ask("POST", "/widget/open", data=form | wrong).status_code in (403, 404)
    assert len(desk.beside.shown) == 1


def test_widgets_are_chosen_and_taken_away(browser: Browser, desk: Desk) -> None:
    text = browser.get("/widgets").text
    assert text.count("Put it on the desktop") == len(WIDGETS)
    assert Page(text).problems == []
    form = {"proof": proof(browser, "/widgets"), "kind": "check"}
    browser.ask("POST", "/widgets", data=form | {"do": "add"})
    browser.ask("POST", "/widgets", data={"proof": form["proof"], "do": "top", "on": "on"})
    kept = desk.updates.choices()
    assert (kept.widgets, kept.on_top) == (["check"], True)
    assert "Take it off the desktop" in browser.get("/widgets").text
    browser.ask("POST", "/widgets", data=form | {"do": "drop"})
    assert desk.updates.choices().widgets == []
    assert browser.ask("POST", "/widgets", data=form | {"kind": "x"}).status_code == 404


def test_staying_and_starting_are_choices(browser: Browser, desk: Desk) -> None:
    assert isinstance(desk.beside, Clock)
    form = {"proof": proof(browser, "/settings"), "stay": "on", "start": "on"}
    browser.ask("POST", "/settings", data=form)
    assert desk.updates.choices().stay
    assert desk.beside.started
    text = browser.get("/settings").text
    assert 'name="stay" value="on" checked' in text
    assert 'name="start" value="on" checked' in text
    browser.ask("POST", "/settings", data={"proof": form["proof"]})
    assert not desk.updates.choices().stay
    assert not desk.beside.started


def test_with_the_protection_the_app_stays_in_sight(desk: Desk) -> None:
    from prohori.desktop.guardian import Guardian
    from prohori.endpoint.service.layout import ServiceState

    assert desk.acts is not None
    assert isinstance(desk.beside, Clock)
    desk.acts.beside = True
    desk.acts.guardian = Guardian(lambda: ServiceState(True, "stopped"), lambda: None)
    desk.acts.run_admin = lambda *_: 0
    planned = desk.plan("watch", "pc")
    assert "starts with Windows" in planned.what  # said before it is done
    desk.do("watch", "pc", planned.seen)
    assert desk.updates.choices().stay
    assert desk.beside.started
    assert desk.beside.stays == [True]


def test_the_choices_are_kept(tmp_path: Path) -> None:
    updates = Updates(tmp_path / "app.json")
    updates.stay()
    updates.add_widget("help")
    updates.add_widget("status")
    updates.keep_place("status", (-1200, 40))
    updates.choose(look=True)
    kept = updates.choices()
    assert (kept.stay, kept.widgets, kept.places) == (
        True,
        ["status", "help"],
        {"status": (-1200, 40)},
    )
    (tmp_path / "app.json").write_text('{"look_for_updates": true, "asked": true}', "utf-8")
    assert updates.choices() == Choices()
    old = '{"look_for_updates": true, "asked": true, "looked": 1, "latest": "", "places": []}'
    (tmp_path / "app.json").write_text(old, "utf-8")
    assert updates.choices() == Choices()


def test_the_extensions_can_be_found(browser: Browser) -> None:
    text = browser.get("/extensions").text
    for name in ("Chrome and Edge", "Firefox", "VS Code", "prohori-chrome.zip", "prohori-vscode"):
        assert name in text
    assert Page(text).problems == []
    assert 'href="/extensions"' in browser.get("/").text


def test_a_time_is_short_and_of_this_pc() -> None:
    now = datetime(2026, 12, 29, 12, 0).astimezone()
    assert _here(now.isoformat(), now) == "today 12:00"
    assert _here((now - timedelta(days=1)).isoformat(), now) == "yesterday 12:00"
    assert _here((now - timedelta(days=9)).isoformat(), now) == "20 Dec 12:00"
    assert _here(None, now) == ""
