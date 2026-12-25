# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori password check`` and watched files (step 88b). No service is asked."""

import hashlib
import json
import os
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from prohori.cli import app
from prohori.cli import password as command
from prohori.endpoint import leaks
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.leaks import fingerprint, read_list, times_in, times_seen, weaknesses
from prohori.endpoint.os import FakeOS
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import ServiceCore, filewatch
from prohori.schema import Event

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
#: Made up for these tests; used nowhere.
STRONG = "vellum-Orchard-93-kite"
KNOWN = "tulip-Harbour-17-drum"


def _answer(value: str, count: int) -> str:
    _start, rest = fingerprint(value)
    return f"{'0' * 35}:3\r\n{rest}:{count}\r\n{'F' * 35}:0\r\n"


# ---------------------------------------------------------------------- the password never leaves


@respx.mock
def test_only_five_characters_are_sent() -> None:
    whole = hashlib.sha1(KNOWN.encode(), usedforsecurity=False).hexdigest().upper()
    route = respx.get(url__startswith=leaks.SERVICE).mock(
        return_value=httpx.Response(200, text=_answer(KNOWN, 41))
    )
    result = runner.invoke(app, ["password", "check", "--online"], input=f"{KNOWN}\n")
    assert result.exit_code == 3
    assert "seen 41 times" in result.output
    (call,) = route.calls
    sent = f"{call.request.method} {call.request.url} {call.request.headers.raw} ".encode()
    sent += call.request.content
    assert str(call.request.url) == leaks.SERVICE + whole[:5]
    assert call.request.headers["Add-Padding"] == "true"
    lower = sent.lower()
    assert KNOWN.lower().encode() not in lower
    assert whole[:6].lower().encode() not in lower
    assert whole[5:].lower().encode() not in lower
    assert KNOWN not in result.output
    assert whole[5:] not in result.output


def test_without_online_nobody_is_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_start: str) -> str:
        raise AssertionError("the service was asked")

    monkeypatch.setattr(command, "_ask", fail)
    result = runner.invoke(app, ["password", "check"], input=f"{STRONG}\n")
    assert result.exit_code == 0
    assert "Not compared with known leaks" in result.output
    assert STRONG not in result.output


def test_without_a_terminal_it_does_not_wait() -> None:
    result = runner.invoke(app, ["password", "check"], input="")
    assert result.exit_code == 2
    assert "no terminal" in result.output


def test_there_is_no_way_to_give_it_on_the_command_line() -> None:
    result = runner.invoke(app, ["password", "check", STRONG])
    assert result.exit_code == 2


# ---------------------------------------------------------------------- judging


def test_the_answer_of_the_service() -> None:
    start, rest = fingerprint("password")
    assert (start, rest) == ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")
    assert times_in(_answer("password", 9), rest) == 9
    assert times_in(f"{rest}:0\n", rest) == 0
    assert times_in(f"{rest}:x\n<html>", rest) == 0
    assert times_in("", rest) == 0


def test_each_start_is_asked_once() -> None:
    asked: list[str] = []

    def ask(start: str) -> str:
        asked.append(start)
        return _answer(KNOWN, 7)

    assert times_seen([KNOWN, STRONG, KNOWN, ""], ask) == {KNOWN: 7, STRONG: 0}
    assert len(asked) == 2


@pytest.mark.parametrize(
    ("value", "words"),
    [
        ("password", "most used"),
        ("Football2024!", "most used"),
        ("kj3%", "4 characters"),
        ("aaaaabbbbbbbaaaaa", "repeats"),
        ("x9-qwertyuiop-77", "keyboard"),
        ("my0987654321thing", "keyboard"),
        ("x-abcdefghij-9K", "alphabet"),
    ],
)
def test_what_is_weak(value: str, words: str) -> None:
    assert any(words in found for found in weaknesses(value))


def test_what_is_not() -> None:
    assert weaknesses(STRONG) == []
    assert weaknesses("পাখি-আকাশে-ওড়ে-সকালে") == []


def test_lists_of_browsers() -> None:
    chrome = "name,url,username,password,note\nA,https://www.a.example/x,me,p1,\nB,,me,p2,\n"
    fox = '"url","username","password"\n"https://u@b.example:8080/","me","p,3"\n"x","y",""\n'
    warden = "folder,name,login_uri,login_username,login_password\n,C,,me,p4\n"
    assert [(e.site, e.value) for e in read_list("\ufeff" + chrome)] == [
        ("www.a.example", "p1"),
        ("B", "p2"),
    ]
    assert [(e.site, e.value) for e in read_list(fox)] == [("b.example", "p,3")]
    assert [e.site for e in read_list(warden)] == ["C"]
    with pytest.raises(ValueError, match="no column named password"):
        read_list("a,b\n1,2\n")


def test_a_whole_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = [("a", KNOWN), ("b", STRONG), ("c", "same-Word-for-Two-1"), ("d", "same-Word-for-Two-1")]
    text = "name,url,username,password\n"
    text += "".join(f"x,https://{site}.example,me,{value}\n" for site, value in rows)
    file = tmp_path / "list.csv"
    file.write_text(text, encoding="utf-8")
    monkeypatch.setattr(command, "_ask", lambda _start: _answer(KNOWN, 41))
    result = runner.invoke(app, ["password", "check", "--online", "--list", str(file)])
    assert result.exit_code == 3
    assert result.output.startswith("a.example: known from leaks: seen 41 times")
    assert "c.example: it is used 2 times in this list" in result.output
    assert "b.example" not in result.output
    assert "4 passwords, 3 of them weak or known" in result.output
    assert "Delete the list now" in result.output
    assert not any(value in result.output for _site, value in rows)
    data = runner.invoke(app, ["password", "check", "--list", str(file), "-f", "json"]).stdout
    assert len(json.loads(data)["found"]) == 2
    assert not any(value in data for _site, value in rows)
    file.write_text("a,b\n", encoding="utf-8")
    assert runner.invoke(app, ["password", "check", "--list", str(file)]).exit_code == 2
    file.write_text("url,password\nx,\n", encoding="utf-8")
    assert runner.invoke(app, ["password", "check", "--list", str(file)]).exit_code == 2


def test_a_service_that_does_not_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_start: str) -> str:
        raise OSError("no network")

    monkeypatch.setattr(command, "_ask", fail)
    result = runner.invoke(app, ["password", "check", "--online"], input=f"{STRONG}\n")
    assert result.exit_code == 2
    assert "cannot be asked" in result.output


# ---------------------------------------------------------------------- watched files


class Rig:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.mine = folder / "mine"
        self.mine.mkdir()
        self.one = self.mine / "one.txt"
        self.one.write_text("first", encoding="utf-8")
        self.machine = FakeOS()
        self.policy = folder / "policy.yml"
        self.watch(self.mine)
        self.start()

    def watch(self, *paths: Path) -> None:
        rows = "".join(f"  - '{path}'\n" for path in paths)
        listed = f"watch:\n{rows}" if paths else ""
        self.policy.write_text(f"version: 1\n{listed}", encoding="utf-8")

    def start(self) -> None:
        keys = MemoryKeyStore(b"f" * 32)
        self.log = AuditLog(self.folder / "a", clock=self.machine.now, keys=keys, fsync=False)
        self.core = ServiceCore(
            self.machine,
            self.log,
            builtin(),
            policy_file=self.policy,
            watched_file=self.folder / "state" / "watched.json",
        )
        self.core.start()

    def look(self) -> list[str]:
        """The alerts of this look."""
        before = len(self.told)
        self.machine.advance(60)
        self.core.file_watch.run("every")
        return self.told[before:]

    @property
    def told(self) -> list[str]:
        return [a["id"] for a in self.core.recent if a["rule"] == "PRH-FILE-001"]


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def _touch(path: Path, later: int = 5) -> None:
    info = path.stat()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + later * 10**9))


def test_changes_are_told(rig: Rig) -> None:
    assert rig.look() == []  # taken as it is
    assert rig.look() == []
    _touch(rig.one)
    assert rig.look() == []  # only touched
    rig.one.write_text("other", encoding="utf-8")
    _touch(rig.one, 9)
    assert len(rig.look()) == 1
    (rig.mine / "deep").mkdir()
    (rig.mine / "deep" / "two.txt").write_text("x", encoding="utf-8")
    assert len(rig.look()) == 1
    rig.one.unlink()
    assert len(rig.look()) == 1
    assert rig.look() == []
    status = rig.core.status()["watched"]
    assert (status["files"], status["not_read"]) == (1, {})
    rig.log.close()


def test_a_change_while_the_service_was_off_is_told(rig: Rig) -> None:
    rig.look()
    rig.core.on_stop("test")
    rig.log.close()
    rig.one.write_text("while it was off", encoding="utf-8")
    rig.start()
    assert len(rig.look()) == 1
    rig.log.close()


def test_paths_that_come_and_go(rig: Rig, tmp_path: Path) -> None:
    rig.look()
    other = tmp_path / "other.txt"
    other.write_text("x", encoding="utf-8")
    away = tmp_path / "away" / "file.txt"
    rig.watch(rig.mine, other, away)
    rig.core.reload_policy()
    assert rig.look() == []
    assert list(rig.core.status()["watched"]["not_read"]) == [str(away)]
    other.unlink()
    assert len(rig.look()) == 1
    rig.watch()
    rig.core.reload_policy()
    rig.look()
    assert rig.core.file_watch.known == {}
    assert rig.core.status()["watched"] is None
    rig.log.close()


def test_who_did_it_when_somebody_saw(rig: Rig) -> None:
    rig.look()
    rig.one.unlink()
    event = Event.model_validate(
        {
            "timestamp": rig.machine.now(),
            "log_source": "sysmon",
            "event": {"action": "file.deleted", "category": "file", "outcome": "success"},
            "process": {"pid": 9, "name": "tool.exe", "executable": "C:\\Tools\\tool.exe"},
            "file": {"path": str(rig.one)},
            "raw": "made up",
        }
    )
    rig.core.feed([event])
    told: list[Event] = []
    rig.core.file_watch.feed = told.extend
    rig.machine.advance(60)
    rig.core.file_watch.run("every")
    assert (told[0].extra["change"], told[0].extra["by"]) == ("gone", "C:\\Tools\\tool.exe")
    rig.log.close()


def test_very_many_changes_and_files(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    rig.look()
    for number in range(30):
        (rig.mine / f"{number}.txt").write_text("x", encoding="utf-8")
    assert len(rig.look()) == filewatch.MAX_EVENTS
    monkeypatch.setattr(filewatch, "MAX_FILES", 5)
    assert len(rig.look()) == 1  # whoever fills the folder does not blind it unnoticed
    assert rig.look() == []
    assert "more than 5 files" in str(rig.core.status()["watched"]["not_read"])
    monkeypatch.setattr(filewatch, "MAX_FILES", 2000)
    monkeypatch.setattr(filewatch, "MAX_HASHED", 2)
    rig.one.write_text("much longer now", encoding="utf-8")
    assert len(rig.look()) == 1
    rig.log.close()


def test_a_broken_store_is_a_new_beginning(rig: Rig, tmp_path: Path) -> None:
    rig.look()
    rig.log.close()
    store = tmp_path / "state" / "watched.json"
    assert store.is_file()
    store.write_text("[1]", encoding="utf-8")
    rig.start()
    assert rig.look() == []
    assert timedelta(minutes=1) == rig.core.file_watch.every
    rig.log.close()
