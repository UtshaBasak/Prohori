# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Help in the pages and in the app, and undoing everything. No test looks at the PC it runs on."""

import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from prohori.desktop.acts import Acts
from prohori.desktop.look import Looks, look
from prohori.desktop.plans import ActError
from prohori.endpoint.helpme.plans import Situation
from prohori.endpoint.lookback import render
from prohori.endpoint.service.admin import SIMPLE
from prohori.ui.access import Access
from prohori.ui.data import EmptySource, Source
from tests.unit.desktop.test_acts import Prompt, acts, browser, follow, make, service
from tests.unit.ui.conftest import SCRIPT, Browser, access, let_in, make_app, tokens
from tests.unit.ui.test_pages import Page
from tests.unit.ui.test_pc import Watched

__all__ = ["access", "acts", "browser", "let_in", "make", "make_app", "service", "tokens"]

FOUND = {
    "verdict": "signs",
    "findings": [
        {
            "verdict": "signs",
            "what": f"A log was emptied {SCRIPT}",
            "advice": "Ask who did it.",
            "examples": ["one", "two", "three", "four"],
        }
    ],
}


def test_help_is_in_both(let_in: Callable[[Source], Browser], browser: Browser) -> None:
    plain = let_in(EmptySource()).get("/help").text
    assert "I think I've been hacked" in plain
    assert "Ransomware" in plain
    assert "/act?" not in plain
    assert "do=release" in browser.get("/help").text


@pytest.mark.parametrize("situation", list(Situation))
@pytest.mark.parametrize("language", ["en", "bn"])
def test_every_plan(browser: Browser, situation: Situation, language: str) -> None:
    answer = browser.get(f"/help/plan/{situation.value}?l={language}")
    assert answer.status_code == 200
    page = Page(answer.text)
    assert page.problems == []
    assert page.headings.count(1) == 1
    assert f'<div lang="{language}">' in answer.text
    assert "<ol>" in answer.text


def test_no_other_plan(browser: Browser) -> None:
    assert browser.get("/help/plan/nothing").status_code == 404
    assert '<div lang="en">' in browser.get("/help/plan/scam?l=xx").text


# ---------------------------------------------------------------------- the look at this PC


def _press(browser: Browser) -> None:
    import re

    text = browser.get("/help/look").text
    proof = re.findall(r'name="proof" value="(\w+)"', text)[0]
    assert browser.ask("POST", "/help/look", data={"proof": proof}).status_code == 303


def _wait(looks: Looks) -> None:
    until = time.monotonic() + 10
    while looks.running and time.monotonic() < until:
        time.sleep(0.01)
    assert not looks.running


def _looks(browser: Browser) -> Looks:
    looks: Looks = browser.app.app.routes[-1].endpoint.__self__.desk.looks
    return looks


def test_a_look_from_the_button_to_its_answer(browser: Browser) -> None:
    looks = _looks(browser)
    go_on = threading.Event()
    asked: list[int] = []

    def make() -> dict[str, Any]:
        asked.append(1)
        go_on.wait(10)
        return FOUND

    looks.make = make
    _press(browser)
    going = browser.get("/help/look").text
    assert 'http-equiv="refresh"' in going
    looks.start()  # a second press changes nothing
    go_on.set()
    _wait(looks)
    text = browser.get("/help/look").text
    assert len(asked) == 1
    assert "There are signs of an attack" in text
    assert "&lt;script&gt;" in text
    assert "<code>three</code>" in text
    assert "<code>four</code>" not in text
    assert Page(text).problems == []


@pytest.mark.parametrize(
    ("verdict", "said"), [("nothing", "Nothing suspicious found"), ("look", "worth a look")]
)
def test_the_other_answers(browser: Browser, verdict: str, said: str) -> None:
    looks = _looks(browser)
    looks.make = lambda: {"verdict": verdict, "findings": []}
    _press(browser)
    _wait(looks)
    assert said in browser.get("/help/look").text


def test_a_look_that_fails(browser: Browser) -> None:
    def broken() -> dict[str, Any]:
        raise PermissionError("secret path")

    looks = _looks(browser)
    looks.make = broken
    _press(browser)
    _wait(looks)
    text = browser.get("/help/look").text
    assert "PermissionError" in text
    assert "secret path" not in text


def test_only_the_app_and_only_on_this_pc(
    let_in: Callable[[Source], Browser], browser: Browser, access: Access
) -> None:
    plain = let_in(EmptySource())
    assert "prohori check-pc" in plain.get("/help/look").text
    assert plain.ask("POST", "/help/look").status_code == 405
    assert browser.ask("POST", "/help/look", data={"proof": "x"}).status_code == 403
    far = Browser(browser.app, address="192.0.2.7")
    far.get(f"/open?key={access.key}")
    assert "prohori check-pc" in far.get("/help/look").text


def test_the_look_is_the_one_of_help_me(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("prohori.cli.help_me.look_at_this_pc", lambda: "report")
    monkeypatch.setattr(render, "as_dict", lambda report: {"given": report})
    assert look() == {"given": "report"}


# ---------------------------------------------------------------------- undoing everything


def test_everything_is_undone(browser: Browser, service: tuple[Watched, Prompt]) -> None:
    client, prompt = service
    assert "nothing to undo" in browser.get("/act?do=release&about=all").text
    follow(browser, "/pc", "approve")
    assert len(client.send("actions").result) == 1
    answer = follow(browser, "/help", "release")
    assert answer.headers["location"] == "/pc/actions"
    assert client.send("actions").result == []
    assert prompt.started[-1] == ["--admin", "release-all"]
    assert SIMPLE["release-all"] == "release_all"


def test_the_plan_says_how_much(acts: Acts, service: tuple[Watched, Prompt]) -> None:
    with pytest.raises(ActError, match="nothing to undo"):
        acts.plan("release", "all")
    acts.do(acts.plan("approve", acts.pc.status()["waiting"][0]["id"]))
    planned = acts.plan("release", "whatever")
    assert "one action" in planned.what
    assert planned.about == "all"
    assert Acts.command(planned) == "prohori respond release --all"


def test_the_week_in_short(browser: Browser) -> None:
    text = browser.get("/pc").text
    assert "The last seven days" in text
    assert "1 alert: 1 high" in text
