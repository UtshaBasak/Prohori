# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The user's own files and AI agents in the app, with real files in a folder of the test."""

import json
import re
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from prohori.cli.guard import hook_settings
from prohori.desktop.acts import Acts
from prohori.desktop.checks import Checks
from prohori.desktop.desk import Desk
from prohori.desktop.own import Own
from prohori.desktop.plans import ActError
from prohori.desktop.updates import Updates
from prohori.endpoint.agents.fixes import Fixer
from prohori.endpoint.guard.sessionlog import SessionLog
from prohori.endpoint.guard.snapshot import SnapshotStore
from prohori.endpoint.guard.staging import Store
from prohori.endpoint.guard.touches import Touch, TouchKind
from prohori.ui.access import Access
from prohori.ui.data import EmptySource
from prohori.ui.pages import build_app
from prohori.ui.pc import ThisPc
from prohori.ui.tokens import TokenFile
from tests.unit.desktop.test_acts import Prompt, acts, follow, make, service
from tests.unit.endpoint.test_agents_fixes import PYTHON, DiskOS
from tests.unit.endpoint.test_agents_inventory import places, put
from tests.unit.ui.conftest import Browser, access, tokens
from tests.unit.ui.test_pages import Page
from tests.unit.ui.test_pc import Watched

__all__ = ["access", "acts", "make", "service", "tokens"]  # fixtures


@pytest.fixture
def own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Own:
    home = tmp_path / "me"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.setattr("prohori.cli.agents._record_rollback", lambda *_: None)
    fixer = Fixer(
        DiskOS(), root=tmp_path / "fixes", python=PYTHON, hook_settings=hook_settings(PYTHON)
    )
    chosen = places(tmp_path)
    return Own(
        store=Store,
        snapshots=SnapshotStore,
        places=lambda: chosen,
        fixer=lambda: fixer,
        clock=lambda: time.time() + 3600,
    )


@pytest.fixture
def browser(own: Own, access: Access, tokens: object, tmp_path: Path) -> Browser:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups

    desk = Desk(Checks(tmp_path / "reports"), Updates(tmp_path / "app.json"), None, own=own)
    lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
    pc = ThisPc(lambda: None, tmp_path / "none")
    progress = Progress(tmp_path / "learn.json")
    app = build_app(EmptySource(), access, lookups, tokens, pc, progress, desk)  # type: ignore[arg-type]
    browser = Browser(app)
    browser.get(f"/open?key={access.key}")
    return browser


def fine(browser: Browser, path: str) -> str:
    answer = browser.get(path)
    assert answer.status_code == 200
    page = Page(answer.text)
    assert page.problems == []
    assert page.headings.count(1) == 1
    return answer.text


# ---------------------------------------------------------------------- deleted files


def test_deleted_files_come_back(browser: Browser, tmp_path: Path) -> None:
    assert "Nothing is kept" in fine(browser, "/files")
    names = [tmp_path / f"note {n}.txt" for n in range(7)]
    for file in names:
        file.write_text("mine", encoding="utf-8")
    Store().stage([str(f) for f in names], recursive=False)
    assert not names[0].exists()
    text = fine(browser, "/files")
    assert "7 files" in text
    assert "and 2 more" in text
    answer = follow(browser, "/files", "restore")
    assert (answer.status_code, answer.headers["location"]) == (303, "/files")
    assert [f.read_text(encoding="utf-8") for f in names] == ["mine"] * 7
    assert "Nothing is kept" in fine(browser, "/files")


def test_a_long_list_is_shown_to_its_end(browser: Browser, tmp_path: Path) -> None:
    names = [tmp_path / f"note {n}.txt" for n in range(34)]
    for file in names:
        file.write_text("mine", encoding="utf-8")
    Store().stage([str(f) for f in names], recursive=False)
    link = re.findall(r'href="(/act\?[^"]+)"', fine(browser, "/files"))[0].replace("&amp;", "&")
    text = fine(browser, link)
    assert "And 4 more" in text
    assert all(f"note {n}.txt" in text for n in range(34))


def test_a_file_that_is_there_again_is_not_replaced(browser: Browser, tmp_path: Path) -> None:
    file = tmp_path / "a.txt"
    file.write_text("old", encoding="utf-8")
    Store().stage([str(file)], recursive=False)
    file.write_text("new", encoding="utf-8")
    answer = follow(browser, "/files", "restore")
    assert answer.status_code == 409
    assert "something else is at the original path" in answer.text
    assert file.read_text(encoding="utf-8") == "new"


def test_what_was_read_is_what_is_done(browser: Browser, own: Own, tmp_path: Path) -> None:
    first, second = tmp_path / "a.txt", tmp_path / "b.txt"
    for file in (first, second):
        file.write_text("mine", encoding="utf-8")
    staging = Store().stage([str(first), str(second)], recursive=False)
    page = browser.get(f"/act?do=restore&about={staging.id}").text
    fields = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', page))
    Store().restore(staging.id, only=[str(first)])
    answer = browser.ask("POST", "/act", data=fields)
    assert answer.status_code == 409
    assert "has changed since you read it" in answer.text
    assert not second.exists()
    assert browser.ask("POST", "/act", data={**fields, "seen": ""}).status_code == 409


# ---------------------------------------------------------------------- settings of agents


def test_a_setting_is_changed_and_changed_back(browser: Browser, own: Own) -> None:
    settings = Path(own.places().home) / ".claude" / "settings.json"
    put(settings, {"permissions": {}})
    text = fine(browser, "/agents")
    assert "Let Prohori do it" in text
    assert follow(browser, "/agents", "agent-fix").headers["location"] == "/agents"
    assert "hooks" in json.loads(settings.read_text(encoding="utf-8"))
    assert "Changed by Prohori" in fine(browser, "/agents")
    assert follow(browser, "/agents", "agent-unfix").status_code == 303
    assert json.loads(settings.read_text(encoding="utf-8")) == {"permissions": {}}


# ---------------------------------------------------------------------- a session


def _session(target: Path, project: Path, session: str = "aaa-1") -> None:
    """An agent's session that wrote ``target`` over."""
    target.write_bytes(b"one\n")
    store = SnapshotStore()
    taken = store.take([Touch(TouchKind.FILE, str(target))], session=session, tool="Write")
    target.write_bytes(b"two\n")
    data = {
        "tool": "Write",
        "verdict": "allow",
        "agent": "claude-code",
        "project": str(project),
        "snapshot": taken.id,
        "items": [{"kind": "file", "target": taken.items[0].target, "type": "file"}],
    }
    SessionLog().record(session, "toolu_1", data, keep_days=14)
    SessionLog().finish(session, "toolu_1", "ran", store.seal(taken.id))


def test_a_session_is_taken_back(browser: Browser, tmp_path: Path) -> None:
    target = tmp_path / "work.txt"
    _session(target, tmp_path)
    assert "changed 1 file" in fine(browser, "/agents")
    assert follow(browser, "/agents", "rollback").status_code == 303
    assert target.read_bytes() == b"one\n"


def test_your_own_edit_stays(browser: Browser, own: Own, tmp_path: Path) -> None:
    target = tmp_path / "work.txt"
    _session(target, tmp_path)
    target.write_bytes(b"mine\n")
    with pytest.raises(ActError, match="nothing Prohori can put back"):
        own.plan("rollback", "aaa-1")
    assert target.read_bytes() == b"mine\n"


def test_a_session_that_goes_on_is_left_alone(own: Own, tmp_path: Path) -> None:
    _session(tmp_path / "work.txt", tmp_path)
    own.clock = time.time
    with pytest.raises(ActError, match="End the agent first"):
        own.plan("rollback", "aaa-1")


# ---------------------------------------------------------------------- what is not here


@pytest.mark.parametrize(
    ("do", "about"),
    [
        ("restore", "../../x"),
        ("restore", "20261212T000000Z-abcdef"),
        ("agent-fix", "0000000000"),
        ("agent-unfix", "act-1"),
        ("rollback", "none"),
        ("rollback", ""),
        ("purge", "20261212T000000Z-abcdef"),
        ("resume", "aaa-1"),
        ("approve", "prop-1"),
    ],
)
def test_nothing_else_can_be_done(browser: Browser, do: str, about: str) -> None:
    assert browser.get("/act", params={"do": do, "about": about}).status_code == 409


def test_not_for_other_computers_nor_in_prohori_ui(
    browser: Browser, access: Access, make: Callable[[Acts | None, ThisPc], Browser], acts: Acts
) -> None:
    far = Browser(browser.app, address="192.0.2.7")
    far.get(f"/open?key={access.key}")
    without = make(acts, acts.pc)
    for path in ("/files", "/agents"):
        assert far.get(path).status_code == 404
        assert without.get(path).status_code == 404
    assert "/agents" not in without.get("/pc").text
    assert "/agents" in browser.get("/pc").text


def test_the_copies_of_the_service(
    own: Own, access: Access, tokens: object, tmp_path: Path, browser: Browser
) -> None:
    pages = browser.app.app.routes[-1].endpoint.__self__
    for given, said in (
        ({"folders": 0}, "No folder is chosen"),
        ({"folders": 2}, "still to come"),
        ({"folders": 2, "id": "run-1", "files": 1200}, "holds 1,200 files from 2 folders"),
        ({"folders": 1, "id": "run-1", "error": "disk full"}, "disk full"),
        ({"folders": 1, "id": "run-1", "mass_change": True}, "Most of your files changed"),
    ):
        pages.pc.ask = lambda _command, given=given, **_: given
        assert said in fine(browser, "/files")


# ---------------------------------------------------------------------- the copies of the service

RUN = "20261229T165200Z-0a1b2c"


def test_copies_of_the_folders_come_back(
    own: Own,
    access: Access,
    tokens: TokenFile,
    acts: Acts,
    service: tuple[Watched, Prompt],
    tmp_path: Path,
) -> None:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups

    client, prompt = service
    desk = Desk(Checks(tmp_path / "reports"), Updates(tmp_path / "app.json"), acts, own=own)
    lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
    progress = Progress(tmp_path / "learn.json")
    browser = Browser(build_app(EmptySource(), access, lookups, tokens, acts.pc, progress, desk))
    browser.get(f"/open?key={access.key}")
    client.instead["vault"] = {"folders": 1, "id": RUN, "files": 2, "tested": 2, "runs": [RUN]}
    acts.guardian.user = lambda: "S-1-5-21-1-2-3-1001"
    acts.handed, acts.place = tmp_path / "handed", lambda: tmp_path / "Documents"
    laid = acts.handed / RUN / "C" / "a.txt"
    laid.parent.mkdir(parents=True)
    laid.write_text("one", encoding="utf-8")
    text = browser.get("/files").text
    assert "As they were on 2026-12-29 16:52 UTC" in text
    assert "all are good" in text
    assert Page(text).problems == []
    answer = follow(browser, "/files", "bring-back")
    assert (answer.status_code, answer.headers["location"]) == (303, "/files")
    words = ["--admin", "hand-out", "--user-sid", "S-1-5-21-1-2-3-1001", "--id", RUN]
    assert prompt.started == [words]
    back = tmp_path / "Documents" / "Prohori brought back 20261229 165200"
    assert (back / "C" / "a.txt").read_text(encoding="utf-8") == "one"
    assert "The files are back." in browser.get("/files").text
    with pytest.raises(ActError, match="is there already"):  # nothing is replaced
        acts.do(acts.plan("bring-back", RUN))
    with pytest.raises(ActError, match="not kept any more"):
        acts.plan("bring-back", "20261229T165200Z-ffffff")
