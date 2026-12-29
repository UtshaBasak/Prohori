# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The desktop app without its window: files handed to it, its settings, and its start."""

import asyncio
import io
import os
import re
import subprocess
import sys
import threading
import time
import types
from collections.abc import AsyncIterator, Callable
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, Mock

import httpx
import pytest

from prohori.desktop import main as app
from prohori.desktop.checks import UNKNOWN, CheckError, Checks, reports_folder, safe_name
from prohori.desktop.desk import Desk
from prohori.desktop.updates import DAY, Updates, ask_github, numbers
from prohori.desktop.upload import UploadError, receive
from prohori.learn.evidence import gather
from prohori.learn.model import find_lab
from prohori.ui import server
from prohori.ui.access import Access
from prohori.ui.data import FolderSource
from prohori.ui.pages import build_app
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page

__all__ = ["access", "tokens"]  # fixtures
LOG = gather(find_lab("ssh-guessing")).text.encode()


@pytest.fixture
def desk(tmp_path: Path) -> Desk:
    return Desk(
        Checks(tmp_path / "reports", now=lambda: datetime(2026, 12, 26, 9, 5)),  # noqa: DTZ001
        Updates(tmp_path / "app.json", ask=lambda: "v99.0.0"),
    )


@pytest.fixture
def make(access: Access, tokens: Any, tmp_path: Path) -> Callable[[Desk | None], Browser]:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups
    from prohori.ui.pc import ThisPc

    def build(desk: Desk | None) -> Browser:
        source = FolderSource(tmp_path / "reports")
        lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
        pc = ThisPc(lambda: None, tmp_path)
        progress = Progress(tmp_path / "learn.json")
        browser = Browser(build_app(source, access, lookups, tokens, pc, progress, desk))
        browser.get(f"/open?key={access.key}")
        return browser

    return build


@pytest.fixture
def browser(desk: Desk, make: Callable[[Desk | None], Browser]) -> Browser:
    return make(desk)


def proof(browser: Browser) -> str:
    return str(re.findall(r'name="proof" value="(\w+)"', browser.get("/").text)[0])


def hand_over(browser: Browser, name: str, data: bytes, **fields: str) -> httpx.Response:
    fields = {"proof": proof(browser), **fields}
    return browser.ask("POST", "/check", data=fields, files={"file": (name, data)})


# ---------------------------------------------------------------------- a file


def test_a_log_is_checked_and_its_reports_are_kept(browser: Browser, tmp_path: Path) -> None:
    assert "What was found so far" not in browser.get("/").text
    answer = hand_over(browser, "auth.log", LOG)
    assert (answer.status_code, answer.headers["location"]) == (303, "/")
    text = browser.get("/").text
    assert "auth.log is checked." in text
    assert "1 incident found" in text
    (folder,) = (tmp_path / "reports").iterdir()
    assert folder.name == "2026-12-26 09.05 auth.log"
    assert len(list(folder.glob("INC-*.html"))) == 1
    link = re.findall(r'href="(/incidents/INC-[^"]+)"', text)[0]
    assert "What to do now" in browser.get(link).text


def test_two_checks_in_one_minute_have_two_folders(browser: Browser, tmp_path: Path) -> None:
    for _ in range(2):
        hand_over(browser, "auth.log", LOG)
    names = sorted(p.name for p in (tmp_path / "reports").iterdir())
    assert names == ["2026-12-26 09.05 auth.log", "2026-12-26 09.05 auth.log (2)"]


def test_the_made_up_log(browser: Browser) -> None:
    answer = browser.ask("POST", "/check/sample", data={"proof": proof(browser)})
    assert answer.status_code == 303
    assert "sample-sign-ins.log is checked." in browser.get("/").text


@pytest.mark.parametrize("data", [b"", b"hello\nworld\n", b"\x00\x01\xff" * 500, b"{" * 9000])
def test_what_is_no_log_is_said_and_leaves_nothing(
    browser: Browser, tmp_path: Path, data: bytes
) -> None:
    answer = hand_over(browser, "holiday.jpg", data)
    assert answer.status_code == 400
    assert "Prohori does not know this kind of file" in answer.text
    assert not list((tmp_path / "reports").glob("*"))


def test_no_file_was_chosen(browser: Browser) -> None:
    body = (
        f'--x\r\nContent-Disposition: form-data; name="proof"\r\n\r\n{proof(browser)}\r\n'
        '--x\r\nContent-Disposition: form-data; name="file"; filename=""\r\n\r\n\r\n--x--\r\n'
    )
    headers = {"Content-Type": "multipart/form-data; boundary=x"}
    answer = browser.ask("POST", "/check", content=body.encode(), headers=headers)
    assert "Choose a file first" in answer.text


def test_only_our_own_form_is_taken(browser: Browser, tmp_path: Path) -> None:
    assert hand_over(browser, "auth.log", LOG, proof="x").status_code == 403
    assert browser.ask("POST", "/check/sample", data={}).status_code == 403
    assert browser.ask("POST", "/settings", data={"updates": "on"}).status_code == 403
    assert "did not arrive" in browser.ask("POST", "/check", content=b"x").text
    assert not (tmp_path / "reports").exists()


def test_too_large_a_file(browser: Browser, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("prohori.desktop.desk.MAX_LOG_BYTES", 1000)
    assert "too large" in hand_over(browser, "auth.log", b"x" * 100_000).text


def test_a_disk_that_refuses(desk: Desk, tmp_path: Path) -> None:
    (tmp_path / "reports").write_text("in the way", encoding="utf-8")
    file = tmp_path / "a"
    file.write_bytes(LOG)
    with pytest.raises(CheckError, match="cannot be saved"):
        desk.checks.check(file, "auth.log")


@pytest.mark.parametrize(
    ("given", "safe"),
    [
        ("auth.log", "auth.log"),
        ("..\\..\\Windows\\x.log", "x.log"),
        ("../../etc/passwd", "passwd"),
        ("a:b*c?.log", "a-b-c-.log"),
        ("রহিম.log", "log"),
        ("...", "log"),
        ("", "log"),
        ("a" * 300, "a" * 60),
    ],
)
def test_the_name_of_a_file_leads_nowhere(given: str, safe: str) -> None:
    assert safe_name(given) == safe


def test_prohori_ui_has_none_of_this(make: Callable[[Desk | None], Browser]) -> None:
    browser = make(None)
    assert "Check a log file" not in browser.get("/").text
    for path in ("/check", "/check/sample", "/settings"):
        assert browser.ask("POST", path).status_code in (404, 405)
    assert browser.get("/settings").status_code == 404


@pytest.mark.parametrize("path", ["/", "/settings"])
def test_the_pages_can_be_used_by_everybody(browser: Browser, path: str) -> None:
    answer = browser.get(path)
    assert answer.status_code == 200
    page = Page(answer.text)
    assert page.problems == []
    assert page.headings.count(1) == 1
    assert set(page.fields) <= set(page.labels)


# ---------------------------------------------------------------------- reading the form


def _read(parts: list[bytes], kind: str, limit: int = 10_000) -> tuple[dict[str, str], str, bytes]:
    async def stream() -> AsyncIterator[bytes]:
        for part in parts:
            yield part

    out = io.BytesIO()
    fields, name = asyncio.run(receive(stream(), kind, out, limit=limit))
    return fields, name, out.getvalue()


FORM = (
    b'--b\r\nContent-Disposition: form-data; name="proof"\r\n\r\nabc\r\n'
    b'--b\r\nContent-Disposition: form-data; name="file"; filename="a.log"\r\n'
    b"Content-Type: text/plain\r\n\r\nline\r\n--b not the end\r\n--\r\n\r\n--b--\r\n"
)


@pytest.mark.parametrize("size", [1, 2, 3, 7, 1000])
def test_a_form_cut_anywhere_is_read_the_same(size: int) -> None:
    parts = [FORM[i : i + size] for i in range(0, len(FORM), size)]
    fields, name, data = _read(parts, "multipart/form-data; boundary=b")
    assert (fields, name) == ({"proof": "abc"}, "a.log")
    assert data == b"line"  # the mark ends the file wherever it stands


@pytest.mark.parametrize(
    ("body", "kind"),
    [
        (FORM, "text/plain"),
        (FORM, "multipart/form-data"),
        (b"", "multipart/form-data; boundary=b"),
        (b"xx" + FORM, "multipart/form-data; boundary=b"),
        (FORM[:60], "multipart/form-data; boundary=b"),
        (FORM[:-40], "multipart/form-data; boundary=zz"),
        (b"--b--\r\n", "multipart/form-data; boundary=b"),
        (b"--b\r\nX: y\r\n\r\nabc\r\n--b--", "multipart/form-data; boundary=b"),
        (b"--b\r\n" + b"a" * 9000, "multipart/form-data; boundary=b"),
        (FORM.replace(b"abc", b"a" * 2000), "multipart/form-data; boundary=b"),
        (FORM.partition(b"line")[0] + b"line", "multipart/form-data; boundary=b"),
    ],
)
def test_what_is_no_form_of_ours(body: bytes, kind: str) -> None:
    with pytest.raises(UploadError):
        _read([body], kind)


# ---------------------------------------------------------------------- updates


def test_nothing_is_asked_until_it_is_switched_on(tmp_path: Path) -> None:
    asked: list[int] = []
    now = [1e9]

    def ask() -> str:
        asked.append(1)
        return "v99.1.0"

    updates = Updates(tmp_path / "app.json", ask=ask, clock=lambda: now[0])
    updates.look()
    assert (asked, updates.newer()) == ([], "")
    updates.choose(True)
    updates.look()
    updates.look()
    assert (len(asked), updates.newer()) == (1, "99.1.0")
    now[0] += DAY
    updates.look()
    assert len(asked) == 2
    updates.choose(False)
    assert updates.newer() == ""


def test_an_answer_that_fails_is_no_problem(tmp_path: Path) -> None:
    def ask() -> str:
        raise httpx.ConnectError("no network")

    updates = Updates(tmp_path / "app.json", ask=ask)
    updates.choose(True)
    updates.look()
    assert updates.newer() == ""
    (tmp_path / "app.json").write_text("[" * 9999, encoding="utf-8")
    assert not updates.choices().look_for_updates


def test_only_a_real_and_newer_version_counts(tmp_path: Path) -> None:
    assert numbers("v2.0.10") > numbers("2.0.9")
    assert numbers("v2.0.0rc1") == numbers("<script>") == ()
    updates = Updates(tmp_path / "app.json", ask=lambda: "v0.0.1")
    updates.choose(True)
    updates.look()
    assert updates.newer() == ""


def test_what_is_asked_says_nothing_about_the_user(respx_mock: Any) -> None:
    route = respx_mock.get("https://api.github.com/repos/UtshaBasak/Prohori/releases/latest")
    route.respond(json={"tag_name": "v2.0.0"})
    assert ask_github() == "v2.0.0"
    sent = route.calls.last.request
    assert re.fullmatch(r"prohori/[\d.]+", sent.headers["user-agent"])
    assert sent.url.query == b""


def test_the_settings(browser: Browser, desk: Desk) -> None:
    assert " checked" not in browser.get("/settings").text
    answer = browser.ask("POST", "/settings", data={"proof": proof(browser), "updates": "on"})
    assert answer.status_code == 303
    assert " checked" in browser.get("/settings").text
    assert "Version 99.0.0 is there" in browser.get("/").text
    browser.ask("POST", "/settings", data={"proof": proof(browser)})
    assert not desk.updates.choices().look_for_updates


@pytest.mark.parametrize("said", ["on", "off"])
def test_new_versions_are_asked_about_once(browser: Browser, desk: Desk, said: str) -> None:
    question = "Shall Prohori tell you when there is a new version?"
    assert question in browser.get("/").text
    assert browser.ask("POST", "/updates", data={"updates": said}).status_code in {400, 403}
    answer = browser.ask("POST", "/updates", data={"proof": proof(browser), "updates": said})
    assert (answer.status_code, answer.headers["location"]) == (303, "/")
    assert question not in browser.get("/").text
    assert desk.updates.choices().look_for_updates is (said == "on")


def test_the_answer_leaves_the_other_choice_alone(tmp_path: Path) -> None:
    updates = Updates(tmp_path / "app.json")
    updates.choose(False, True)
    updates.answer(True)
    assert (updates.choices().look_for_updates, updates.choices().watch_copied) == (True, True)


# ---------------------------------------------------------------------- the app


@pytest.fixture
def own_place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setattr(app, "reports_folder", lambda: tmp_path / "reports")
    return tmp_path


def test_the_app_answers(own_place: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert app.main(["--self-test"]) == 0
    assert "the pages answer" in capsys.readouterr().out


def test_the_window_shows_the_pages_and_ends_with_it(
    own_place: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[str, int]] = []

    def start(_then: object, **options: object) -> None:
        assert options["private_mode"] is True
        with httpx.Client(trust_env=False, follow_redirects=True) as client:
            seen.append((seen_link[0], client.get(seen_link[0]).status_code))

    seen_link: list[str] = []
    window = types.ModuleType("webview")
    window.settings = {}  # type: ignore[attr-defined]

    def create(_title: str, link: str, **_: object) -> object:
        seen_link.append(link)
        return MagicMock(native=None)

    window.create_window = create  # type: ignore[attr-defined]
    window.start = start  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "webview", window)
    if sys.platform == "win32":  # it reaches into the real library
        beside = "prohori.desktop.beside_windows"
        monkeypatch.setattr(f"{beside}.keep_the_cookies", lambda: None)
    assert app.main([]) == 0
    link, status = seen[0]
    assert status == 200
    with pytest.raises(httpx.TransportError), httpx.Client(trust_env=False) as client:
        client.get(link)


@pytest.mark.parametrize("draws", [True, False])
def test_a_build_has_to_draw_the_page(
    own_place: Path, monkeypatch: pytest.MonkeyPatch, draws: bool
) -> None:
    """A window that only fetches the page, without reading it, does not count."""
    monkeypatch.setitem(sys.modules, "webview", SimpleNamespace(windows=[Mock()]))
    monkeypatch.setattr(time, "sleep", lambda _: None)

    def show(link: str, then: Callable[[], None]) -> bool:
        with httpx.Client(follow_redirects=True) as client:
            assert client.get(link).status_code == 200
            if draws:
                client.get(httpx.URL(link).join("/static/ui.css"))
        then()
        return True

    monkeypatch.setattr(app, "show_window", show)
    assert app.main(["--window-test"]) == (0 if draws else 1)


def test_a_window_that_does_not_close_ends_the_test_of_a_build(
    own_place: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ended: list[int] = []
    over = threading.Event()

    def end(code: int) -> None:
        ended.append(code)
        over.set()

    window = Mock()
    monkeypatch.setitem(sys.modules, "webview", types.SimpleNamespace(windows=[window]))
    monkeypatch.setattr(time, "sleep", lambda _: None)
    monkeypatch.setattr(app, "CLOSE_SECONDS", 0.01)
    monkeypatch.setattr(os, "_exit", end)

    def show(link: str, then: Callable[[], None]) -> bool:
        then()
        return over.wait(10)

    monkeypatch.setattr(app, "show_window", show)
    app.main(["--window-test"])
    assert ended == [1]  # nothing was drawn either
    assert "no window, but did not close" in capsys.readouterr().out


def test_the_program_ends_whatever_still_waits(own_place: Path) -> None:
    """A thread of the system's window that never ends must not keep the closed app alive."""
    code = (
        "import sys, threading\n"
        "from prohori.desktop import main as app\n"
        "threading.Thread(target=threading.Event().wait).start()\n"
        "sys.argv = ['prohori-desktop', '--self-test']\n"
        "app.run()\n"
    )
    done = subprocess.run(  # noqa: S603 - our own words
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False
    )
    assert (done.returncode, "the pages answer" in done.stdout) == (0, True), done.stderr


def test_tidying_up_does_not_take_for_ever(
    own_place: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ended: list[int] = []
    over = threading.Event()

    def end(code: int) -> None:
        ended.append(code)
        over.set()

    monkeypatch.setattr(app, "TIDY_SECONDS", 0.05)
    monkeypatch.setattr(app.Backstage, "stop", lambda _self: over.wait(10))
    assert app.main(["--self-test"], end) == 0
    assert ended == [0]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux only")
def test_a_linux_without_a_screen_gets_no_window(monkeypatch: pytest.MonkeyPatch) -> None:
    assert app.has_web_view()
    monkeypatch.delenv("DISPLAY")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setitem(sys.modules, "webview", Mock())
    assert not app.show_window("http://127.0.0.1/")


def test_a_pc_that_can_show_no_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "webview", None)
    assert not app.show_window("http://127.0.0.1/")


def test_a_taken_port_is_no_problem(own_place: Path) -> None:
    with server.listen("127.0.0.1", 0) as taken:
        port = taken.getsockname()[1]
        backstage = app.Backstage(app.make_desk(), port)
        assert backstage.access.port != port
        backstage.listener.close()


def test_where_the_reports_go(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    assert reports_folder() == tmp_path / "Prohori reports"
    (tmp_path / "Documents").mkdir()
    assert reports_folder() == tmp_path / "Documents" / "Prohori reports"
    assert "guide" in UNKNOWN
