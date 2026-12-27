# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The lookup API: who may ask, what is answered, and how a browser is connected."""

import json
import os
import re
import stat
import sys
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from prohori.cli import app as command
from prohori.enrich import Enricher, Provider
from prohori.enrich.addresses import IPAddress
from prohori.enrich.provider import ProviderData, RateLimitedError
from prohori.ownfolder import config_folder
from prohori.schema import Incident
from prohori.ui.access import HEADERS, Access
from prohori.ui.data import EmptySource, Source, open_source
from prohori.ui.lookup import RENEW_AFTER, BusyError, Lookups
from prohori.ui.tokens import FILE_NAME, Pairing, TokenError, TokenFile
from tests.unit.reports.conftest import hostile
from tests.unit.ui.conftest import Browser, make_incident, write_database, write_folder

__all__ = ["hostile"]  # a fixture

CHROME = "chrome-extension://" + "abcdefghijklmnop" * 2
OTHER = "chrome-extension://" + "ponmlkjihgfedcba" * 2
FIREFOX = "moz-extension://01234567-89ab-cdef-0123-456789abcdef"
SITE = "https://evil.example"
IP = "203.0.113.7"
ASKED = ("/api/v1/status", f"/api/v1/enrich/{IP}", f"/api/v1/incidents?ip={IP}")

LetIn = Callable[[Source], Browser]
MakeApp = Callable[..., Any]


def bearer(token: str, origin: str = "") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"} | ({"Origin": origin} if origin else {})


def cors(answer: httpx.Response) -> list[str]:
    return [name for name in answer.headers if name.startswith("access-control")]


def code_on(browser: Browser) -> str:
    """The code on the page, after pressing its button."""
    proof = re.findall(r'name="proof" value="(\w+)"', browser.get("/connect").text)[0]
    assert browser.ask("POST", "/connect", data={"proof": proof}).status_code == 303
    digits = re.findall(r"<strong>(\d{3} \d{3})</strong>", browser.get("/connect").text)[0]
    return str(digits).replace(" ", "")


def pair(browser: Browser, code: str, origin: str = CHROME, **more: Any) -> httpx.Response:
    headers = {"Origin": origin} if origin else {}
    return browser.ask("POST", "/api/v1/pair", json={"code": code}, headers=headers, **more)


@pytest.fixture(params=["folder", "database"])
def source(request: pytest.FixtureRequest, tmp_path: Path) -> Source:
    incidents = [make_incident(1), make_incident(2, entities={}, indicators=[])]
    if request.param == "folder":
        return open_source(write_folder(tmp_path / "triage", incidents))
    return open_source(write_database(tmp_path / "p.duckdb", incidents))


# ---------------------------------------------------------------------- who may ask


@pytest.mark.parametrize("path", ASKED)
def test_no_answer_without_a_token(let_in: LetIn, tokens: TokenFile, path: str) -> None:
    browser = let_in(EmptySource())  # its cookie counts nothing here
    token = tokens.token()
    wrong = ["", "Bearer", "Bearer x", f"Basic {token}", f"Bearer {token}x", token, "Bearer é"]
    for value in wrong:
        answer = browser.get(path, headers={"Authorization": value.encode()})
        assert answer.status_code == 401, value
        assert answer.headers["www-authenticate"] == "Bearer"
        assert cors(answer) == []
    assert browser.get(path).status_code == 401
    assert browser.get(path, headers=bearer(token)).status_code == 200


def test_the_token_opens_no_page(make_app: MakeApp, tokens: TokenFile) -> None:
    browser = Browser(make_app(EmptySource()))
    assert browser.get("/", headers=bearer(tokens.token())).status_code == 401
    assert browser.get("/api/v1/nothing").json() == {"error": "Not found"}


def test_no_website_is_answered(let_in: LetIn, tokens: TokenFile) -> None:
    browser = let_in(EmptySource())
    paired = pair(browser, code_on(browser)).json()["token"]
    for origin in (SITE, "null", "http://127.0.0.1:8737", OTHER, FIREFOX, CHROME + ".evil"):
        for token in (tokens.token(), paired):
            answer = browser.get(ASKED[0], headers=bearer(token, origin))
            assert (answer.status_code, cors(answer)) == (401, []), origin
        before = browser.ask("OPTIONS", ASKED[0], headers={"Origin": origin})
        assert (before.status_code, cors(before)) == (403, []), origin


def test_other_computers_are_not_answered(make_app: MakeApp, tokens: TokenFile) -> None:
    far = Browser(make_app(EmptySource()), address="192.0.2.7")
    given = bearer(tokens.token()) | {"X-Forwarded-For": "127.0.0.1"}
    assert far.get(ASKED[0], headers=given).status_code == 403
    assert pair(far, "123456").status_code == 403
    assert far.ask("OPTIONS", "/api/v1/pair", headers={"Origin": CHROME}).status_code == 403


def test_a_wrong_name_is_refused_with_the_token(make_app: MakeApp, tokens: TokenFile) -> None:
    browser = Browser(make_app(EmptySource()))
    given = bearer(tokens.token()) | {"Host": "evil.example"}
    assert browser.get(ASKED[0], headers=given).status_code == 421


# ---------------------------------------------------------------------- the answers


def test_what_is_known_of_an_address(let_in: LetIn, tokens: TokenFile) -> None:
    browser, given = let_in(EmptySource()), bearer(tokens.token())
    answer = browser.get(ASKED[1], headers=given).json()
    assert answer["indicator"]["value"] == IP
    assert answer["public"] is False
    assert answer["indicator"]["enrichment"][0]["provider"]
    assert browser.get("/api/v1/enrich/example.com", headers=given).status_code == 400
    assert browser.get("/api/v1/enrich/fe80::1%25eth0", headers=given).status_code == 400


def test_the_incidents_of_an_address(let_in: LetIn, tokens: TokenFile, source: Source) -> None:
    browser, given = let_in(source), bearer(tokens.token())
    answer = browser.get(ASKED[2], headers=given).json()
    assert answer["total"] == 1
    (incident,) = answer["incidents"]
    assert incident["id"] == "INC-0000000000000001"
    assert incident["severity_word"] == "High"
    assert incident["what_to_do"][0] == "Block the address."
    assert browser.get(incident["page"]).status_code == 200
    mapped = browser.get(f"/api/v1/incidents?ip=::ffff:{IP}", headers=given).json()
    assert (mapped["ip"], mapped["total"]) == (IP, 1)
    assert browser.get("/api/v1/incidents?ip=203.0.113.70", headers=given).json()["total"] == 0
    for wrong in ("", "?ip=", "?ip=203.0.113", "?ip='"):
        assert browser.get(f"/api/v1/incidents{wrong}", headers=given).status_code == 400


def test_hostile_text_is_cleaned(
    let_in: LetIn, tokens: TokenFile, hostile: Incident, tmp_path: Path
) -> None:
    browser = let_in(open_source(write_folder(tmp_path / "bad", [hostile])))
    answer = browser.get(ASKED[2], headers=bearer(tokens.token()))
    assert answer.headers["content-type"] == "application/json"
    assert "\\u001b" not in answer.text
    assert answer.json()["total"] == 1
    for name, value in HEADERS.items():
        assert answer.headers[name] == value


def test_problems_are_told_in_short(
    let_in: LetIn, tokens: TokenFile, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_database(tmp_path / "p.duckdb", [make_incident(1)])
    browser, given = let_in(open_source(path)), bearer(tokens.token())
    path.write_bytes(b"broken " * 3000)
    assert "cannot be" in browser.get(ASKED[2], headers=given).json()["error"]

    def broken(*_: object) -> None:
        raise ZeroDivisionError("secret detail")

    monkeypatch.setattr(Lookups, "look_up", broken)
    answer = browser.get(ASKED[1], headers=given)
    assert (answer.status_code, answer.json()) == (500, {"error": "Something went wrong"})


# ---------------------------------------------------------------------- lookups


class Outside(Provider):
    """A provider on the network that writes down what it is asked."""

    name = "outside"
    external = True

    def __init__(self, asked: list[str], *, limited: bool = False) -> None:
        super().__init__(timedelta(0))  # keeps nothing
        self.asked = asked
        self.limited = limited

    def lookup(self, address: IPAddress) -> ProviderData | None:
        self.asked.append(str(address))
        if self.limited:
            raise RateLimitedError("quota used up")
        return {"country_code": "US"}


LINK = "/api/v1/link"


def test_what_is_odd_about_a_link(let_in: LetIn, tokens: TokenFile) -> None:
    browser = let_in(EmptySource())
    token = tokens.connect(CHROME)
    headers = bearer(token, CHROME)
    found = browser.ask("POST", LINK, headers=headers, json={"url": "https://paypa1.com/login"})
    assert found.status_code == 200
    assert found.json()["host"] == "paypa1.com"
    assert found.json()["serious"] is True
    reason = "the name looks the same as paypal.com and is not it"
    assert found.json()["findings"][0]["reason"] == reason
    assert found.headers["access-control-allow-origin"] == CHROME
    front = {"url": "http://paypa1.com.secure-login.example/confirm"}
    both = browser.ask("POST", LINK, headers=headers, json=front).json()
    assert both["serious"] is True
    reason = "it starts like paypal.com, but the site is secure-login.example"
    assert reason in [f["reason"] for f in both["findings"]]
    fine = browser.ask("POST", LINK, headers=headers, json={"url": "https://example.com"}).json()
    assert (fine["serious"], fine["findings"]) == (False, [])
    before = browser.ask("OPTIONS", LINK, headers={"Origin": CHROME})
    assert before.headers["access-control-allow-methods"] == "POST"


@pytest.mark.parametrize(
    ("body", "status"),
    [
        (b"{}", 400),
        (b'{"url": 7}', 400),
        (b"[", 400),
        (json.dumps({"url": ""}).encode(), 400),
        (json.dumps({"url": "https://x.example/" + "a" * 20_000}).encode(), 400),
        (b'"' + b"a" * 70_000 + b'"', 413),
    ],
)
def test_what_is_no_link(let_in: LetIn, tokens: TokenFile, body: bytes, status: int) -> None:
    headers = {**bearer(tokens.connect("")), "Content-Type": "application/json"}
    assert (
        let_in(EmptySource()).ask("POST", LINK, headers=headers, content=body).status_code == status
    )


def test_no_link_without_a_token(let_in: LetIn, tokens: TokenFile, make_app: MakeApp) -> None:
    browser, good = let_in(EmptySource()), tokens.connect(CHROME)
    for headers in ({}, bearer("x"), bearer(good, SITE), bearer(good, OTHER)):
        answer = browser.ask("POST", LINK, headers=headers, json={"url": "https://example.com"})
        assert answer.status_code == 401
        assert cors(answer) == []
    assert browser.ask("OPTIONS", LINK, headers={"Origin": SITE}).status_code == 403


def test_a_private_address_is_never_looked_up_online(make_app: MakeApp, tokens: TokenFile) -> None:
    asked: list[str] = []
    lookups = Lookups(lambda: Enricher([Outside(asked)]), online=True)
    browser = Browser(make_app(EmptySource(), asked=lookups))
    given = bearer(tokens.token())
    assert browser.get("/api/v1/status", headers=given).json()["online"] is True
    for private in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "::1", IP, "::ffff:10.0.0.5"):
        answer = browser.get(f"/api/v1/enrich/{private}", headers=given).json()
        assert "not sent to external providers" in answer["notes"][0]
    assert asked == []
    browser.get("/api/v1/enrich/8.8.8.8", headers=given)
    assert asked == ["8.8.8.8"]
    lookups.close()


def test_a_used_up_quota_is_not_for_ever() -> None:
    asked: list[str] = []
    now = [0.0]
    lookups = Lookups(lambda: Enricher([Outside(asked, limited=True)]), clock=lambda: now[0])
    lookups.look_up("8.8.8.8")
    lookups.look_up("8.8.8.8")
    assert len(asked) == 1  # left out for the rest of the run, as the enricher does
    now[0] = RENEW_AFTER + 1
    lookups.look_up("8.8.8.8")
    assert len(asked) == 2


def test_too_many_lookups_at_once(let_in: LetIn, tokens: TokenFile, make_app: MakeApp) -> None:
    lookups = Lookups(lambda: Enricher([]), patience=0.01)
    browser = Browser(make_app(EmptySource(), asked=lookups))
    with lookups._lock:
        with pytest.raises(BusyError):
            lookups.look_up(IP)
        assert browser.get(ASKED[1], headers=bearer(tokens.token())).status_code == 503


# ---------------------------------------------------------------------- connecting


@pytest.mark.parametrize("origin", [CHROME, FIREFOX])
def test_a_browser_is_connected_by_a_code(let_in: LetIn, tokens: TokenFile, origin: str) -> None:
    browser = let_in(EmptySource())
    assert "Nothing yet" in browser.get("/connect").text
    before = browser.ask("OPTIONS", "/api/v1/pair", headers={"Origin": origin})
    assert before.status_code == 204
    assert before.headers["access-control-allow-methods"] == "POST"
    answer = pair(browser, code_on(browser), origin)
    assert answer.status_code == 200
    assert answer.headers["access-control-allow-origin"] == origin
    token = answer.json()["token"]
    assert token != tokens.token()
    page = browser.get("/connect").text
    assert "Connected." in page
    assert "http-equiv" not in page  # it no longer loads itself again
    asked = browser.get(ASKED[0], headers=bearer(token, origin))
    assert asked.status_code == 200
    assert asked.headers["access-control-allow-origin"] == origin
    assert asked.headers["vary"] == "Origin"
    known = browser.ask("OPTIONS", ASKED[0], headers={"Origin": origin})
    assert known.headers["access-control-allow-methods"] == "GET"


def test_a_browser_ends_its_own_connection(let_in: LetIn, tokens: TokenFile) -> None:
    browser = let_in(EmptySource())
    first = pair(browser, code_on(browser)).json()["token"]
    second = pair(browser, code_on(browser), FIREFOX).json()["token"]
    path = "/api/v1/leave"
    asked = browser.ask("OPTIONS", path, headers={"Origin": CHROME})
    assert asked.headers["access-control-allow-methods"] == "POST"
    assert browser.ask("POST", path, headers=bearer(first, FIREFOX)).status_code == 401
    assert browser.ask("POST", path, headers=bearer(first, CHROME)).json() == {"ended": True}
    assert not tokens.admits(first, CHROME)
    assert tokens.admits(second, FIREFOX)
    assert len(tokens.connected()) == 1
    # the user's own token ends in the terminal only
    assert browser.ask("POST", path, headers=bearer(tokens.token())).status_code == 400


def test_a_program_is_connected_too(let_in: LetIn) -> None:
    browser = let_in(EmptySource())
    answer = pair(browser, code_on(browser), origin="")
    assert cors(answer) == []
    assert browser.get(ASKED[0], headers=bearer(answer.json()["token"])).status_code == 200
    assert "A program on this PC" in browser.get("/connect").text


def test_a_code_works_once(let_in: LetIn) -> None:
    browser = let_in(EmptySource())
    code = code_on(browser)
    assert pair(browser, code).status_code == 200
    assert pair(browser, code).status_code == 403


def test_a_code_ends_after_five_wrong_ones(let_in: LetIn) -> None:
    browser = let_in(EmptySource())
    code = code_on(browser)
    wrong = "000000" if code != "000000" else "000001"
    for _ in range(Pairing.TRIES):
        assert pair(browser, wrong).status_code == 403
    assert pair(browser, code).status_code == 403
    assert "tried five times" in browser.get("/connect").text


def test_a_code_ends_after_five_minutes() -> None:
    now = [100.0]
    pairing = Pairing(clock=lambda: now[0])
    assert not pairing.use("")
    code = pairing.new()
    assert re.fullmatch(r"\d{6}", code)
    assert code not in repr(pairing)
    now[0] += Pairing.LIFETIME - 1
    assert pairing.shown()[:2] == (code, 1)
    now[0] += 1
    assert pairing.shown() == ("", 0, "")
    assert not pairing.use(code)


def test_no_code_without_the_button(let_in: LetIn, make_app: MakeApp) -> None:
    browser = let_in(EmptySource())
    for sent in ({}, {"proof": "x"}, {"proof": "é"}):
        assert browser.ask("POST", "/connect", data=sent).status_code == 403
    assert browser.ask("POST", "/connect", content=b"x" * 5000).status_code == 413
    assert "<strong>" not in browser.get("/connect").text
    assert Browser(make_app(EmptySource())).ask("POST", "/connect").status_code == 401


def test_no_website_can_send_a_code(let_in: LetIn, tokens: TokenFile) -> None:
    browser = let_in(EmptySource())
    code = code_on(browser)
    for origin in (SITE, "null", "http://127.0.0.1:8737"):
        answer = pair(browser, code, origin)
        assert (answer.status_code, cors(answer)) == (403, [])
        before = browser.ask("OPTIONS", "/api/v1/pair", headers={"Origin": origin})
        assert (before.status_code, cors(before)) == (403, [])
    assert tokens.connected() == []
    assert pair(browser, code).status_code == 200  # those tries did not count


@pytest.mark.parametrize(
    ("body", "status"),
    [(b"", 400), (b"[1]", 400), (b'{"code": 123456}', 400), (b"{" * 900, 400), (b"x" * 2000, 413)],
)
def test_what_is_no_code(let_in: LetIn, body: bytes, status: int) -> None:
    headers = {"Origin": CHROME, "Content-Type": "application/json"}
    answer = let_in(EmptySource()).ask("POST", "/api/v1/pair", content=body, headers=headers)
    assert answer.status_code == status


def test_a_code_as_plain_text_is_not_taken(let_in: LetIn) -> None:
    browser = let_in(EmptySource())
    body = json.dumps({"code": code_on(browser)})
    headers = {"Content-Type": "text/plain"}
    assert browser.ask("POST", "/api/v1/pair", content=body, headers=headers).status_code == 400


# ---------------------------------------------------------------------- the file


def test_the_file_keeps_hashes_and_is_for_its_owner_only(tokens: TokenFile) -> None:
    mine = tokens.token()
    theirs = tokens.connect(CHROME)
    text = tokens.path.read_text(encoding="utf-8")
    assert mine in text
    assert theirs not in text
    assert TokenFile(tokens.path).token() == mine
    assert [p.name for p in tokens.path.parent.iterdir()] == ["ui.json"]
    if sys.platform != "win32":
        assert stat.S_IMODE(tokens.path.stat().st_mode) == 0o600
        assert stat.S_IMODE(tokens.path.parent.stat().st_mode) == 0o700


def test_connecting_again_takes_the_place_of_the_first(tokens: TokenFile) -> None:
    first = tokens.connect(CHROME)
    second = tokens.connect(CHROME)
    tokens.connect(FIREFOX)
    assert len(tokens.connected()) == 2
    assert not tokens.admits(first, CHROME)
    assert tokens.admits(second, CHROME)
    assert not tokens.admits(second, FIREFOX)


def test_forgetting_ends_every_token_at_once(let_in: LetIn, tokens: TokenFile) -> None:
    browser = let_in(EmptySource())
    mine, theirs = tokens.token(), tokens.connect(CHROME)
    assert browser.get(ASKED[0], headers=bearer(theirs, CHROME)).status_code == 200
    assert TokenFile(tokens.path).forget() == 1
    assert browser.get(ASKED[0], headers=bearer(theirs, CHROME)).status_code == 401
    assert browser.get(ASKED[0], headers=bearer(mine)).status_code == 401


@pytest.mark.parametrize("text", ["", "{}", "[]", "[" * 9999, '{"format": "x", "token": ""}'])
def test_a_damaged_file_lets_nobody_in(let_in: LetIn, tokens: TokenFile, text: str) -> None:
    tokens.path.parent.mkdir()
    tokens.path.write_text(text, encoding="utf-8")
    browser = let_in(EmptySource())
    assert browser.get(ASKED[0], headers=bearer("x")).status_code == 503
    assert browser.get("/connect").status_code == 503
    assert browser.ask("OPTIONS", ASKED[0], headers={"Origin": CHROME}).status_code == 403
    with pytest.raises(TokenError, match="forget-browsers"):
        tokens.token()
    assert tokens.forget() == 0
    assert tokens.token()


def test_a_folder_that_cannot_be_written(tmp_path: Path, let_in: LetIn, tokens: TokenFile) -> None:
    (tmp_path / "file").write_text("", encoding="utf-8")
    with pytest.raises(TokenError, match="cannot"):
        TokenFile(tmp_path / "file" / "ui.json").token()
    browser = let_in(EmptySource())
    code = code_on(browser)
    tokens.path.parent.write_text("", encoding="utf-8")
    assert pair(browser, code).status_code == 503


def test_the_command_shows_and_forgets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LOCALAPPDATA", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path))
    runner = CliRunner()
    first = runner.invoke(command, ["ui", "--show-token"]).output.strip()
    assert first == runner.invoke(command, ["ui", "--show-token"]).output.strip()
    assert config_folder() == tmp_path / "prohori"
    assert "Ended 0" in runner.invoke(command, ["ui", "--forget-browsers"]).output
    assert first not in runner.invoke(command, ["ui", "--show-token"]).output
    (config_folder() / FILE_NAME).write_text("x", encoding="utf-8")
    done = runner.invoke(command, ["ui", "--show-token"])
    assert done.exit_code == 2
    assert "damaged" in done.output


def test_the_folder_without_the_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LOCALAPPDATA", "XDG_CONFIG_HOME"):
        monkeypatch.delenv(name, raising=False)
    assert config_folder().is_relative_to(Path.home())
    assert os.sep in str(config_folder())


def test_forms_of_another_run_are_worth_nothing() -> None:
    one, other = Access(1), Access(1)
    assert one.form_proof() != other.form_proof()
    assert one.form_proof() == Access(1, session=one.session).form_proof()
