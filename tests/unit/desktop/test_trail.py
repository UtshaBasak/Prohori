# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The button that leads back, since the app's window has none of its own."""

from prohori.desktop.trail import MAX_PAGES, Trail
from tests.unit.desktop.test_acts import acts, browser, make, service
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page

__all__ = ["access", "acts", "browser", "make", "service", "tokens"]  # fixtures
BUTTON = 'href="/back"'


def back(browser: Browser) -> str:
    answer = browser.get("/back")
    assert answer.status_code == 303
    path = answer.headers["location"]
    browser.get(path)  # as the window does
    return str(path)


def test_the_way_back_through_the_pages(browser: Browser) -> None:
    assert BUTTON not in browser.get("/").text  # there is nothing before the first page
    text = browser.get("/help").text
    assert BUTTON in text
    assert text.index(BUTTON) < text.index('class="brand"')  # at the top left
    assert Page(text).problems == []
    browser.get("/help/plan/account?l=bn")
    browser.get("/help/plan/account?l=bn")  # a page that renews itself counts once
    browser.get("/pc")
    assert [back(browser) for _ in range(4)] == ["/help/plan/account?l=bn", "/help", "/", "/"]
    assert BUTTON not in browser.get("/").text


def test_a_question_and_an_error_are_nothing_to_come_back_to(browser: Browser) -> None:
    browser.get("/")
    browser.get("/settings")
    asked = browser.get("/act?do=level&about=watch")
    assert "Nothing has happened yet" in asked.text
    assert BUTTON in asked.text
    assert back(browser) == "/settings"
    lost = browser.get("/no-such-page")
    assert lost.status_code == 404
    assert BUTTON in lost.text
    assert back(browser) == "/settings"
    assert back(browser) == "/"


def test_a_page_that_is_gone_does_not_hold_anybody() -> None:
    trail = Trail()
    trail.note("/", keep=True)
    trail.note("/incidents/x", keep=True)
    trail.note("/help", keep=True)
    assert trail.back() == "/incidents/x"
    assert trail.note("/incidents/x", keep=False)
    assert trail.back() == "/"


def test_it_does_not_grow_for_ever() -> None:
    trail = Trail()
    assert trail.back() == "/"
    for number in range(MAX_PAGES + 10):
        trail.note(f"/rules/{number}", keep=True)
    assert len(trail._pages) == MAX_PAGES
