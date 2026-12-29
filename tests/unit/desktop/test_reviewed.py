# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the review before 2.0.0 found in the app (ADR-0212), each with the case that was wrong."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import typer

from prohori import ownprogram
from prohori.cli import agents as agents_cli
from prohori.desktop import main as app
from prohori.desktop import running
from prohori.desktop.acts import Acts
from prohori.desktop.plans import ActError, Planned
from prohori.desktop.running import Given, Job, Runner, file_name
from prohori.desktop.tools import TOOLS
from prohori.endpoint.content import files
from prohori.ui import data, server
from prohori.ui.access import Access
from prohori.ui.data import FolderSource, SourceError, open_source
from prohori.ui.pc import MAX_ROWS, NotAnsweredError, ThisPc
from tests.unit.desktop.test_acts import acts, browser, make, service
from tests.unit.ui.conftest import Browser, access, make_incident, tokens, write_folder
from tests.unit.ui.test_pc import Watched

__all__ = ["access", "acts", "browser", "make", "service", "tokens"]  # fixtures
BANGLA = "\u099a\u09be\u09b2\u09be\u09a8"


# ---------------------------------------------------------------------- the program in settings


def _frozen(monkeypatch: pytest.MonkeyPatch, program: Path) -> None:
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(program))
    monkeypatch.delenv("APPIMAGE", raising=False)
    monkeypatch.delenv("APPDIR", raising=False)


def test_the_app_never_names_itself_as_the_hook(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The app knows no ``-P -m``: an agent whose hook is the app would be refused every call."""
    end = ".exe" if sys.platform == "win32" else ""
    _frozen(monkeypatch, tmp_path / f"prohori-desktop{end}")
    fixer = agents_cli.make_fixer()
    assert fixer.python == str(tmp_path / f"prohori{end}")
    written = json.dumps(fixer.hook_settings)
    assert "prohori-desktop" not in written
    assert json.dumps(str(tmp_path / f"prohori{end}")) in written
    assert running.own_program() == [str(tmp_path / f"prohori{end}")]


def test_an_appimage_names_itself_and_not_where_it_is_unpacked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    unpacked = tmp_path / ".mount_x"
    _frozen(monkeypatch, unpacked / "prohori-desktop")
    monkeypatch.setenv("APPIMAGE", str(tmp_path / "prohori.AppImage"))
    monkeypatch.setenv("APPDIR", str(unpacked))
    assert ownprogram.own_interpreter() == str(tmp_path / "prohori.AppImage")
    # another program's AppImage started this one: its name is not ours
    monkeypatch.setenv("APPDIR", str(tmp_path / "other"))
    assert "AppImage" not in ownprogram.own_interpreter()


def test_a_python_names_itself() -> None:
    assert ownprogram.own_interpreter() == sys.executable


# ---------------------------------------------------------------------- the name of a file


@pytest.mark.parametrize(
    "name",
    [f"{BANGLA}.js", "a" * 200 + ".js", "invoice.pdf.js", "invoice\u202efdp.js", "my file (1).js"],
)
def test_a_file_is_judged_by_its_own_name(name: str, tmp_path: Path) -> None:
    kept = file_name(name)
    assert kept.endswith(".js")
    (tmp_path / kept).write_text("// nothing", encoding="utf-8")  # the disk takes it
    said = " ".join(f.reason for f in files.look(kept, b"// nothing").findings)
    assert "script" in said


def test_what_cannot_be_a_name_is_changed() -> None:
    assert file_name(BANGLA + ".pdf") == BANGLA + ".pdf"
    assert file_name("..\\..\\a/b:c?.txt") == "b-c-.txt"
    assert file_name("x\x00\n.txt") == "x--.txt"
    assert file_name("") == file_name("..") == "_"
    assert file_name("NUL.txt") == "_NUL.txt"
    assert file_name("console.txt") == "console.txt"
    assert len(file_name("b" * 500 + ".docx")) == running.MAX_NAME


# ---------------------------------------------------------------------- tools and their end


def _runner(tmp_path: Path, run: Callable[..., Any] = running.start) -> Runner:
    return Runner(tmp_path / "reports", tmp_path / "services.env", tmp_path / "audit", run=run)


def _wait(what: Callable[[], bool]) -> None:
    late = time.monotonic() + 20
    while not what():
        assert time.monotonic() < late
        time.sleep(0.02)


def test_closing_the_app_ends_a_tool_and_its_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        running, "own_program", lambda: [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    runner = _runner(tmp_path)
    file = tmp_path / "passwords.csv"
    file.write_text("secret", encoding="utf-8")
    runner.begin(TOOLS["file"], Given({}, file, "passwords.csv"))
    _wait(lambda: bool(running._started))
    (folder,) = runner._folders
    (program,) = running._started
    assert (folder / "passwords.csv").is_file()
    runner.stop()
    assert not folder.exists()
    assert program.wait(10) is not None
    _wait(lambda: not runner.jobs["file"].running)
    assert runner.jobs["file"].verdict == "failed"


def test_a_program_is_read_from_the_disk_and_ended_in_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = "import sys; sys.stdout.write(sys.stdin.read() + 'x' * 2_000_000); sys.exit(3)"
    monkeypatch.setattr(running, "own_program", lambda: [sys.executable, "-c", code])
    ended, text = running.start([], "typed", tmp_path, 60)
    assert ended == 3
    assert text.startswith("typedxxx")
    assert len(text) == 4 * running.MAX_TEXT
    monkeypatch.setattr(
        running, "own_program", lambda: [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    with pytest.raises(subprocess.TimeoutExpired):
        running.start([], "", tmp_path, 1)
    assert not running._started


def test_a_fault_of_ours_is_no_success(tmp_path: Path) -> None:
    def wrong(*_: object) -> tuple[int, str]:
        raise ValueError("a surprise")

    runner = _runner(tmp_path, wrong)
    runner.begin(TOOLS["link"], Given({"link": "https://example.com"}))
    _wait(lambda: not runner.jobs["link"].running)
    assert runner.jobs["link"].verdict == "failed"
    assert "ValueError" in runner.jobs["link"].problem
    assert Job(running=False).verdict == "failed"


def test_what_a_crash_left_is_taken_away(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    old, new, other = (tmp_path / n for n in ("prohori-tool-a", "prohori-tool-b", "mine"))
    upload = tmp_path / "prohori-upload-c"
    for folder in (old, new, other):
        folder.mkdir()
        (folder / "x.csv").write_text("x", encoding="utf-8")
    upload.write_text("x", encoding="utf-8")
    long_ago = time.time() - 2 * running.LEFT_SECONDS
    for path in (old, other, upload):
        os.utime(path, (long_ago, long_ago))
    running.sweep()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["mine", "prohori-tool-b"]


# ---------------------------------------------------------------------- the browser instead


def test_the_browser_gets_a_key_that_works_once(monkeypatch: pytest.MonkeyPatch) -> None:
    opened: list[str] = []

    class Stage:
        def __init__(self) -> None:
            self.access = Access(1)
            self.thread = threading.Thread(target=lambda: None)
            self.thread.start()

        def start(self) -> str:
            return f"http://127.0.0.1:1/open?key={self.access.ticket()}"

    class Desk:
        class updates:  # noqa: N801
            look = staticmethod(lambda: None)

        follow_choices = staticmethod(lambda: None)

    stage: Any = Stage()
    desk: Any = Desk()
    monkeypatch.setattr(app, "show_window", lambda _link, **_: False)
    monkeypatch.setattr(app, "sweep", lambda: None)
    monkeypatch.setattr(server, "open_browser", opened.append)
    app._open(desk, stage)
    key = opened[0].partition("key=")[2]
    assert key != stage.access.key
    assert stage.access.admits(key)
    assert not stage.access.admits(key)


# ---------------------------------------------------------------------- many actions, many checks


def _actions(*states: str) -> list[dict[str, str]]:
    return [
        {"id": f"act-{n}", "action": "suspend_process", "target": "x", "state": state}
        for n, state in enumerate(states)
    ]


def test_an_old_action_in_effect_is_never_forgotten(tmp_path: Path) -> None:
    client: Any = type(
        "Client",
        (),
        {"send": lambda _s, _c, **_a: Response_(_actions("active", *["undone"] * 250))},
    )()
    rows = ThisPc(lambda: client, tmp_path).actions()
    assert len(rows) == MAX_ROWS
    assert rows[0]["id"] == "act-250"
    assert rows[-1]["id"] == "act-0"
    assert rows[-1]["undoable"]


class Response_:
    ok = True
    message = ""

    def __init__(self, result: object) -> None:
        self.result = result


def test_the_newest_checks_are_shown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(data, "MAX_FOLDERS", 3)
    for n in range(5):
        write_folder(tmp_path / f"2026-12-2{n} 10.00 a.log", [make_incident(n + 1)])
    names = [p.parent.name[:10] for p in FolderSource(tmp_path).files()]
    assert names == ["2026-12-24", "2026-12-23", "2026-12-22"]


def test_one_bad_file_does_not_hide_the_others(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_folder(tmp_path / "a", [make_incident(1)])
    big = write_folder(tmp_path / "b", [make_incident(2)])
    size = (tmp_path / "a" / data.INCIDENTS_FILE).stat().st_size
    with (big / data.INCIDENTS_FILE).open("ab") as handle:
        handle.write(b"\n" * size)
    monkeypatch.setattr(data, "MAX_FILE_BYTES", size + 10)
    source = open_source(tmp_path)
    assert source.overview(5).alerts >= 1
    assert source.left_out() == 1
    with pytest.raises(SourceError, match="larger than"):
        open_source(big)


# ---------------------------------------------------------------------- what is said


def test_an_unread_checkup_is_not_good_news(browser: Browser, service: tuple[Watched, Any]) -> None:
    client, _ = service
    client.instead["checkup"] = NotAnsweredError("damaged")
    client.instead["proposals"] = []
    text = browser.get("/").text
    assert "nothing needs you" not in text
    assert "could not be read" in text


def test_a_refused_service_gets_no_advice_for_linux(acts: Acts) -> None:
    def refuse() -> Path:
        raise typer.Exit(1)

    acts.executable = refuse
    planned = Planned("pause", "pc", "", "", "", "", "/pc")
    with pytest.raises(ActError, match="does not run Prohori's own program"):
        acts.do(planned)


def test_a_change_behind_the_cut_is_a_change() -> None:
    lines = tuple(f"put back: file {n}" for n in range(40))
    one = Planned("rollback", "x", "t", "w", "r", "b", "/agents", lines=lines)
    other = Planned("rollback", "x", "t", "w", "r", "b", "/agents", lines=(*lines[:39], "other"))
    assert one.seen != other.seen
