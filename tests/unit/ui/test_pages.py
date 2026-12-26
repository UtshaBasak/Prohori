# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The pages: what they say, hostile data in them, and that everybody can use them."""

import re
from collections.abc import Callable
from html.parser import HTMLParser
from pathlib import Path

import pytest

from prohori.reports.pdf import MissingPdfExtraError
from prohori.schema import Incident, Severity
from prohori.ui import pages
from prohori.ui.data import EmptySource, Source, open_source
from prohori.ui.plain import MARKS, tell
from tests.unit.reports.conftest import FORMULA, hostile
from tests.unit.ui.conftest import SCRIPT, Browser, make_incident, write_database, write_folder

LetIn = Callable[[Source], Browser]
__all__ = ["hostile"]  # a fixture

ID = "INC-0000000000000001"
PATHS = (
    "/",
    "/incidents",
    f"/incidents/{ID}",
    "/alerts",
    "/rules",
    "/rules/PRH-AUTH-001",
    "/connect",
    "/pc",
    "/pc/audit",
    "/help",
    "/help/look",
    "/help/plan/scam",
    "/learn",
    "/learn/parcel-message",
    "/learn/ssh-guessing",
    "/no",
)


@pytest.fixture
def browser(let_in: LetIn, tmp_path: Path) -> Browser:
    return let_in(open_source(write_folder(tmp_path, [make_incident(1), make_incident(2)], "x")))


def test_the_overview(browser: Browser) -> None:
    text = browser.get("/").text
    assert "2 incidents" in text
    assert "2 alerts" in text
    assert f'href="/incidents/{ID}"' in text
    assert "1 entry could not be read" in text


def test_nothing_yet_says_what_to_do(let_in: LetIn, tmp_path: Path) -> None:
    empty = let_in(EmptySource())
    for path in ("/", "/incidents", "/alerts"):
        assert "prohori demo" in empty.get(path).text
    write_folder(tmp_path, [])
    clean = let_in(open_source(tmp_path)).get("/").text
    assert "no proof that nothing happened" in clean


def test_lists_can_be_narrowed_down(browser: Browser) -> None:
    text = browser.get("/incidents", params={"q": "number 2", "severity": "high"}).text
    assert "1 incident for your search" in text
    assert 'value="number 2"' in text
    assert '<option value="high" selected>' in text
    assert "0 alerts for your search" in browser.get("/alerts?severity=low").text
    assert "PRH-AUTH-002" not in browser.get("/alerts?rule=PRH-AUTH-001").text


def test_a_long_list_has_pages(let_in: LetIn, tmp_path: Path) -> None:
    write_folder(tmp_path, [make_incident(n) for n in range(1, 53)])
    browser = let_in(open_source(tmp_path))
    first = browser.get("/incidents?severity=high").text
    assert "Page 1 of 2" in first
    assert 'href="/incidents?severity=high&amp;page=2"' in first
    second = browser.get("/incidents?page=2").text
    assert second.count('<a href="/incidents/INC-') == 2
    assert 'rel="next"' not in second
    beyond = browser.get("/incidents?page=9").text
    assert "Page 2 of 2" in beyond
    assert beyond.count('<a href="/incidents/INC-') == 2


@pytest.mark.parametrize(
    "asked", ["page=0", "page=-1", "page=x", "page=٣", "page=99999999999", "severity=x", "q=%00"]
)
def test_what_makes_no_sense_is_left_out(browser: Browser, asked: str) -> None:
    assert browser.get(f"/incidents?{asked}").status_code == 200


def test_an_incident_begins_with_plain_words(browser: Browser) -> None:
    text = browser.get(f"/incidents/{ID}").text
    order = [text.index(f"<h2>{h}</h2>") for h in ("What happened", "How sure are we")]
    order += [text.index("<h2>What to do now</h2>"), text.index("<h2>Timeline</h2>")]
    assert order == sorted(order)
    assert "the address 203.0.113.7" in text
    assert "1 more under" in text
    assert "Not redacted" not in text  # nobody knows how the folder was made


@pytest.mark.parametrize("fmt", ["html", "md", "json", "csv", "pdf"])
def test_a_report_to_keep(browser: Browser, fmt: str) -> None:
    answer = browser.get(f"/incidents/{ID}/report.{fmt}")
    assert answer.status_code == 200
    assert answer.headers["content-disposition"] == f'attachment; filename="{ID}.{fmt}"'
    assert answer.content
    assert b"Not redacted" not in answer.content


def test_a_report_that_cannot_be_made(browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:
    assert browser.get(f"/incidents/{ID}/report.exe").status_code == 404
    assert browser.get("/incidents/INC-9/report.md").status_code == 404

    def missing(*_: object, **__: object) -> None:
        raise MissingPdfExtraError

    monkeypatch.setattr(pages, "render_bytes", missing)
    answer = browser.get(f"/incidents/{ID}/report.pdf")
    assert answer.status_code == 503
    assert "pdf" in answer.text


def test_the_rules(browser: Browser) -> None:
    text = browser.get("/rules?q=brute").text
    assert "PRH-AUTH-001" in text
    assert "PRH-RANSOM" not in text
    rule = browser.get("/rules/PRH-AUTH-001").text
    assert "Honest causes" in rule
    assert "What to do" in rule
    assert "one of your own" in browser.get("/rules/MY-1").text


def test_data_that_cannot_be_read_is_explained(let_in: LetIn, tmp_path: Path) -> None:
    path = write_database(tmp_path / "p.duckdb", [make_incident(1)])
    browser = let_in(open_source(path))
    path.write_bytes(b"broken " * 3000)
    answer = browser.get("/incidents")
    assert answer.status_code == 503
    assert "p.duckdb cannot be" in answer.text


def test_hostile_text_stays_text(let_in: LetIn, hostile: Incident, tmp_path: Path) -> None:
    folder = open_source(write_folder(tmp_path / "f", [hostile]))
    base = open_source(write_database(tmp_path / "p.duckdb", [hostile]))
    for browser in (let_in(folder), let_in(base)):
        for path in ("/", "/incidents", f"/incidents/{hostile.id}", "/alerts"):
            text = browser.get(path).text
            assert "&lt;script&gt;" in text, path
            assert "<script" not in text.lower()
            assert "\x1b" not in text
            links = re.findall(r'(?:href|src|action)="([^"]*)"', text)
            assert links
            assert all(link.startswith(("/", "#")) for link in links)
        echoed = browser.get("/incidents", params={"q": f'"{SCRIPT}'}).text
        assert "&#34;&lt;script&gt;" in echoed
        assert FORMULA not in browser.get("/incidents", params={"q": FORMULA}).text


# ---------------------------------------------------------------------- for everybody


class Page(HTMLParser):
    """What a screen reader needs of a page."""

    VOID = frozenset({"meta", "link", "input", "br"})

    def __init__(self, text: str) -> None:
        super().__init__()
        self.open: list[str] = []
        self.language = ""
        self.headings: list[int] = []
        self.ids: list[str] = []
        self.labels: list[str] = []
        self.fields: list[str] = []
        self.problems: list[str] = []
        self.text: dict[str, str] = {}
        self.feed(text)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        given = dict(attrs)
        if tag not in self.VOID:
            self.open.append(tag)
        if tag == "html":
            self.language = given.get("lang") or ""
        if re.fullmatch(r"h[1-6]", tag):
            self.headings.append(int(tag[1]))
        if "id" in given:
            self.ids.append(str(given["id"]))
        if tag == "label":
            self.labels.append(str(given.get("for")))
        if tag in ("input", "select") and given.get("type") != "hidden":
            self.fields.append(str(given.get("id")))
        if tag == "th" and "scope" not in given:
            self.problems.append("a heading of a table without scope")
        if tag in ("script", "iframe", "img") or any(name.startswith("on") for name in given):
            self.problems.append(f"{tag} {given}")
        if "style" in given:
            self.problems.append("an inline style, which the policy blocks")
        self.text.setdefault(tag, "")
        if tag == "a":
            self.text["a"] = ""

    def handle_data(self, data: str) -> None:
        for tag in self.open:
            self.text[tag] = self.text.get(tag, "") + data

    def handle_endtag(self, tag: str) -> None:
        if not self.open or self.open.pop() != tag:
            self.problems.append(f"{tag} is closed at the wrong place")
        if tag == "a" and not self.text["a"].strip():
            self.problems.append("a link without a text")


@pytest.mark.parametrize("path", PATHS)
def test_a_page_can_be_used_by_everybody(browser: Browser, path: str) -> None:
    answer = browser.get(path)
    assert answer.status_code == (404 if path == "/no" else 200)
    page = Page(answer.text)
    assert page.problems == []
    assert page.open == []
    assert page.language == "en"
    assert page.text["title"].strip().endswith("- Prohori")
    assert page.headings.count(1) == 1
    assert all(b - a <= 1 for a, b in zip(page.headings, page.headings[1:], strict=False))
    assert len(page.ids) == len(set(page.ids))
    assert "content" in page.ids  # where "Skip to the content" leads
    assert set(page.fields) <= set(page.labels)


def _light(colour: str) -> float:
    parts = [int(colour[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    red, green, blue = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(a: str, b: str) -> float:
    high, low = sorted((_light(a), _light(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def test_the_colours_can_be_read(browser: Browser) -> None:
    """WCAG AA: 4.5 to 1 for text, in the light and in the dark style."""
    style = browser.get("/static/ui.css").text
    blocks = [
        dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6})", block))
        for block in re.findall(r":root \{(.*?)\}", style, re.DOTALL)
    ]
    assert len(blocks) == 4  # of the reports and of the pages, each light and dark
    light = blocks[0] | blocks[2]
    dark = light | blocks[1] | blocks[3]
    for colours in (light, dark):
        for severity in ("low", "medium", "high", "critical"):
            assert _contrast(colours[severity], "#ffffff") >= 4.5, severity
        for ground in (colours["bg"], colours["panel"]):
            for text in ("fg", "muted", "link"):
                assert _contrast(colours[text], ground) >= 4.5, text


def test_a_severity_is_a_sign_and_a_word_too(browser: Browser) -> None:
    assert len({m.sign for m in MARKS.values()}) == len({m.word for m in MARKS.values()}) == 4
    text = browser.get("/incidents").text
    assert f'<span aria-hidden="true">{MARKS[Severity.HIGH].sign}</span> High' in text


# ---------------------------------------------------------------------- the plain words


def test_what_is_told_of_one_weak_sign() -> None:
    told = tell(make_incident(1, confidence="low", recommended_actions=[], indicators=[]))
    assert told.what[0].startswith("Prohori found one suspicious sign, on 24 October 2026 at 01:00")
    assert told.sure.startswith("Not very sure")
    assert told.now
    assert told.more_actions == 0
    assert "address" not in " ".join(told.what)


def test_what_is_told_of_many_signs() -> None:
    one = make_incident(1)
    alerts = [
        one.alerts[0].model_copy(update={"title": f"Sign {n % 5}", "id": f"a{n}"}) for n in range(9)
    ]
    ips = [{"type": "ip", "value": f"203.0.113.{n}"} for n in range(5)]
    incident = make_incident(
        1, indicators=ips, last_seen="2026-10-25T03:00:00Z", entities={"user.id": ["b", "a"]}
    ).model_copy(update={"alerts": tuple(alerts)})
    what = " ".join(tell(incident).what)
    assert "9 suspicious signs that belong together" in what
    assert "from 24 October 2026, 01:00 to 25 October 2026, 03:00" in what
    assert "(2 times)" in what
    assert "and more." in what
    assert "203.0.113.2 and 2 more" in what
    assert "accounts a and b" in what
