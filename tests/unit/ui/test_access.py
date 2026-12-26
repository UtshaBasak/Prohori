# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Who gets a page, and what every answer carries (ADR-0191)."""

from collections.abc import Callable
from typing import Any

import pytest

from prohori.ui.access import HEADERS, Access, host_name, names_for
from prohori.ui.data import EmptySource, Source
from tests.unit.ui.conftest import PORT, Browser

LetIn = Callable[[Source], Browser]
MakeApp = Callable[..., Any]


def test_nothing_without_the_key(make_app: MakeApp) -> None:
    browser = Browser(make_app(EmptySource()))
    for path in (
        "/",
        "/incidents",
        "/alerts",
        "/rules",
        "/nothing",
        "/static/",
        "/open/x",
        "/connect",
    ):
        answer = browser.get(path)
        assert answer.status_code == 401, path
        assert "needs its key" in answer.text
    assert browser.get("/static/ui.css").status_code == 200


@pytest.mark.parametrize("key", ["", "x", "é", "\x00", "a" * 5000])
def test_a_wrong_key_opens_nothing(make_app: MakeApp, key: str) -> None:
    browser = Browser(make_app(EmptySource()))
    answer = browser.get("/open", params={"key": key})
    assert answer.status_code == 401
    assert "set-cookie" not in answer.headers


def test_the_key_becomes_a_cookie_no_website_can_use(access: Access, make_app: MakeApp) -> None:
    browser = Browser(make_app(EmptySource()))
    answer = browser.get("/open", params={"key": access.key})
    assert (answer.status_code, answer.headers["location"]) == (303, "/")
    cookie = answer.headers["set-cookie"]
    assert "HttpOnly" in cookie
    assert "samesite=strict" in cookie.lower()
    assert access.key not in cookie
    assert f"prohori_{PORT}=" in cookie
    assert browser.get("/").status_code == 200


def test_a_ticket_works_once(access: Access, make_app: MakeApp) -> None:
    ticket = access.ticket()
    app = make_app(EmptySource())
    assert Browser(app).get("/open", params={"key": ticket}).status_code == 303
    assert Browser(app).get("/open", params={"key": ticket}).status_code == 401
    assert not access.admits("")


def test_the_cookie_of_another_run_is_nothing(let_in: LetIn, make_app: MakeApp) -> None:
    browser = let_in(EmptySource())
    other = Browser(make_app(EmptySource(), Access(PORT)))
    other.cookies = browser.cookies
    assert other.get("/").status_code == 401


@pytest.mark.parametrize(
    "host",
    ["evil.example", "evil.example:8737", "127.0.0.1.evil.example", "192.0.2.1", "", "[::2]"],
)
def test_another_name_is_refused_even_with_the_cookie(let_in: LetIn, host: str) -> None:
    answer = let_in(EmptySource()).get("/", headers={"Host": host})
    assert answer.status_code == 421
    assert "Wrong address" in answer.text


@pytest.mark.parametrize("host", ["localhost:8737", "127.0.0.1", "[::1]:8737", "LOCALHOST:9"])
def test_the_names_of_this_pc_are_answered(let_in: LetIn, host: str) -> None:
    assert let_in(EmptySource()).get("/", headers={"Host": host}).status_code == 200


def test_every_answer_carries_the_headers(let_in: LetIn, monkeypatch: pytest.MonkeyPatch) -> None:
    browser = let_in(EmptySource())
    stranger = Browser(browser.app)

    def broken(*_: object) -> None:
        raise ZeroDivisionError("secret detail")

    answers = [
        browser.get("/"),
        browser.get("/nothing"),
        browser.get("/static/ui.css"),
        browser.ask("POST", "/"),
        stranger.get("/"),
        browser.get("/", headers={"Host": "evil.example"}),
    ]
    monkeypatch.setattr(EmptySource, "overview", broken)
    answers.append(browser.get("/"))
    assert [a.status_code for a in answers] == [200, 404, 200, 405, 401, 421, 500]
    assert "secret detail" not in answers[-1].text
    for answer in answers:
        for name, value in HEADERS.items():
            assert answer.headers[name] == value
    policy = HEADERS["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src" not in policy
    assert "unsafe" not in policy


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
def test_nothing_can_be_changed(let_in: LetIn, method: str) -> None:
    browser = let_in(EmptySource())
    for path in ("/", "/incidents", "/incidents/INC-1", "/alerts", "/rules", "/open"):
        assert browser.ask(method, path).status_code == 405, path


def test_no_other_origin_is_let_read(let_in: LetIn) -> None:
    answer = let_in(EmptySource()).get("/", headers={"Origin": "https://evil.example"})
    assert not [name for name in answer.headers if name.startswith("access-control")]


def test_the_name_in_a_host_header() -> None:
    assert host_name("[::1]:8737") == "::1"
    assert host_name(" LocalHost:1 ") == "localhost"
    assert host_name("192.0.2.1") == "192.0.2.1"


def test_the_names_a_server_answers_to() -> None:
    assert names_for("127.0.0.1", ["my-pc"]) == (names_for("localhost")[0], False)
    names, everywhere = names_for("0.0.0.0", ["My-PC"])  # noqa: S104
    assert "my-pc" in names
    assert everywhere
    names, everywhere = names_for("2001:db8::5")
    assert "2001:db8::5" in names
    assert not everywhere


def test_every_address_but_no_strange_name_when_bound_to_all() -> None:
    access = Access(PORT, *names_for("0.0.0.0", ["my-pc"]))  # noqa: S104
    assert access.answers_to("192.0.2.9:8737")
    assert access.answers_to("my-pc:8737")
    assert not access.answers_to("evil.example:8737")


def test_the_keys_are_not_in_its_text(access: Access) -> None:
    ticket = access.ticket()
    assert not [s for s in (access.key, access.session, ticket) if s in repr(access)]
