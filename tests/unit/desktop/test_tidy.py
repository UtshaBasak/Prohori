# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What somebody made in the app can be taken away again, and nothing else goes with it."""

import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from prohori.desktop import running
from prohori.desktop.checks import Checks
from prohori.desktop.desk import Desk
from prohori.desktop.plans import ActError
from prohori.desktop.running import Runner
from prohori.desktop.updates import Updates
from prohori.ui.access import Access
from prohori.ui.data import FolderSource
from prohori.ui.pages import build_app
from prohori.ui.pc import ThisPc
from prohori.ui.tokens import TokenFile
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page

__all__ = ["access", "tokens"]  # fixtures


@pytest.fixture
def desk(tmp_path: Path) -> Desk:
    checks = Checks(tmp_path / "reports", now=lambda: datetime(2026, 12, 29, 16, 52))  # noqa: DTZ001
    runner = Runner(tmp_path / "reports", tmp_path / "services.env", tmp_path / "audit")
    return Desk(checks, Updates(tmp_path / "app.json"), runner=runner)


@pytest.fixture
def browser(desk: Desk, access: Access, tokens: TokenFile, tmp_path: Path) -> Browser:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups

    source = FolderSource(desk.checks.folder)
    lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
    pc = ThisPc(lambda: None, tmp_path / "audit")
    progress = Progress(tmp_path / "learn.json")
    made = Browser(build_app(source, access, lookups, tokens, pc, progress, desk))
    made.get(f"/open?key={access.key}")
    return made


def press(browser: Browser, page: str, act: str) -> Any:
    links = re.findall(r'href="(/act\?[^"]+)"', browser.get(page).text)
    link = next(x.replace("&amp;", "&") for x in links if f"do={act}&" in x.replace("&amp;", "&"))
    asked = browser.get(link)
    assert asked.status_code == 200
    assert Page(asked.text).problems == []
    assert "administrator" not in asked.text
    fields = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', asked.text))
    return browser.ask("POST", "/act", data=fields)


def test_a_made_up_check_is_deleted(browser: Browser, desk: Desk) -> None:
    desk.check_sample()
    (folder,) = desk.checks.folder.iterdir()
    assert "Delete this check" in browser.get("/").text
    shown = browser.get("/incidents").text
    assert "sample-sign-ins.log" in shown
    assert Page(shown).problems == []
    answer = press(browser, "/", "forget-check")
    assert (answer.status_code, answer.headers["location"]) == (303, "/incidents")
    assert not folder.exists()
    after = browser.get("/incidents").text
    assert "0 incidents" in after
    assert "sample-sign-ins" not in after + browser.get("/").text
    with pytest.raises(ActError, match="no longer there"):
        desk.plan("forget-check", folder.name)


def test_all_are_deleted_and_what_is_not_ours_stays(browser: Browser, desk: Desk) -> None:
    desk.check_sample()
    desk.check_sample()
    first, second = sorted(desk.checks.folder.iterdir())
    (first / "my notes.txt").write_text("mine", encoding="utf-8")
    other = desk.checks.folder / "Holiday"
    other.mkdir()
    (other / "summary.md").write_text("mine", encoding="utf-8")
    assert press(browser, "/incidents", "forget-checks").status_code == 303
    assert [p.name for p in first.iterdir()] == ["my notes.txt"]
    assert not second.exists()
    assert (other / "summary.md").exists()
    assert desk.tidy.kept() == []


@pytest.mark.parametrize("name", ["..", "Holiday", "", "2026-12-29 16.52 x/../..", "C:/Windows"])
def test_no_other_folder_can_be_named(desk: Desk, name: str) -> None:
    desk.check_sample()
    with pytest.raises(ActError, match="no longer there"):
        desk.plan("forget-check", name)


@pytest.mark.skipif(sys.platform == "win32", reason="links need a right of their own on Windows")
def test_a_link_leads_nowhere(desk: Desk, tmp_path: Path) -> None:
    away = tmp_path / "away"
    away.mkdir()
    (away / "summary.md").write_text("theirs", encoding="utf-8")
    desk.checks.folder.mkdir()
    (desk.checks.folder / "2026-12-29 16.52 log").symlink_to(away, target_is_directory=True)
    assert desk.tidy.kept() == []


def test_a_file_that_cannot_be_deleted_is_told(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    desk.check_sample()
    planned = desk.plan("forget-checks", "all")

    def held(_path: Path, missing_ok: bool = False) -> None:
        raise PermissionError(f"in use {missing_ok}")

    monkeypatch.setattr(Path, "unlink", held)
    with pytest.raises(ActError, match="could not be deleted"):
        desk.tidy.do(planned)


def test_one_connection_is_ended(browser: Browser, tokens: TokenFile) -> None:
    tokens.connect("moz-extension://a")
    kept = tokens.connect("moz-extension://b")
    assert press(browser, "/connect", "disconnect").headers["location"] == "/connect"
    (left,) = tokens.connected()
    assert left.origin == "moz-extension://b"
    assert tokens.admits(kept, "moz-extension://b")


def test_an_answer_is_cleared(browser: Browser, desk: Desk) -> None:
    assert desk.runner is not None
    desk.runner.jobs["link"] = running.Job(False, 0, "what I asked")
    desk.looks.found = {"verdict": "nothing", "findings": []}
    proof = None
    for page in ("/tool/link", "/help/look"):
        text = browser.get(page).text
        assert "Clear this answer" in text
        proof = re.search(r'name="proof" value="([^"]+)"', text)
        assert proof is not None
        assert browser.ask("POST", f"{page}/clear", data={"proof": "x"}).status_code == 403
        assert browser.ask("POST", f"{page}/clear", data={"proof": proof[1]}).status_code == 303
        assert "Clear this answer" not in browser.get(page).text
    assert proof is not None
    desk.runner.jobs["link"] = running.Job()  # what still runs is not forgotten
    browser.ask("POST", "/tool/link/clear", data={"proof": proof[1]})
    assert "link" in desk.runner.jobs
