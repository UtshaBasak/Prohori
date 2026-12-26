# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Points, hints and the file they are kept in; the command; and the pages."""

import re
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.learn.evidence import gather
from prohori.learn.model import all_labs, find_lab
from prohori.learn.progress import FULL, Progress, ProgressError
from prohori.ui.access import Access
from prohori.ui.data import EmptySource, Source
from tests.unit.ui.conftest import Browser, access, let_in, make_app, tokens

__all__ = ["access", "let_in", "make_app", "tokens"]  # fixtures
LAB = find_lab("parcel-message")
FACTS = gather(LAB).facts
SITE = "secure-login.example"
runner = CliRunner()


@pytest.fixture
def progress(tmp_path: Path) -> Progress:
    return Progress(tmp_path / "deep" / "learn.json")


def test_points(progress: Progress) -> None:
    assert progress.answer(LAB, 1, SITE, FACTS)
    assert progress.of(LAB)[0].points == FULL
    assert not progress.answer(LAB, 2, "3", FACTS)
    assert not progress.answer(LAB, 2, "  ", FACTS)  # nothing typed costs nothing
    assert progress.answer(LAB, 2, "1", FACTS)
    assert progress.of(LAB)[1].points == FULL - 1
    for _ in range(5):
        progress.answer(LAB, 3, "2", FACTS)
    progress.answer(LAB, 3, "1", FACTS)
    assert progress.of(LAB)[2].points == 1
    assert progress.total() == (
        FULL + FULL - 1 + 1,
        FULL * sum(len(x.questions) for x in all_labs()),
        1,
    )
    assert not progress.answer(LAB, 1, "wrong", FACTS)  # done stays done
    assert progress.of(LAB)[0].points == FULL


def test_hints_and_at_their_end_the_answer(progress: Progress) -> None:
    assert progress.hint(LAB, 1, FACTS) == (LAB.questions[0].hints[0], False)
    assert progress.hint(LAB, 1, FACTS) == (LAB.questions[0].hints[1], False)
    assert progress.hint(LAB, 1, FACTS) == (SITE, True)
    state = progress.of(LAB)[0]
    assert (state.done, state.points) == (True, 0)
    progress.answer(LAB, 1, SITE, FACTS)
    assert progress.of(LAB)[0].points == 0


def test_beginning_again(progress: Progress) -> None:
    other = find_lab("poisoned-readme")
    progress.answer(LAB, 1, SITE, FACTS)
    progress.answer(other, 1, "5", gather(other).facts)
    progress.reset(LAB.id)
    assert not progress.of(LAB)[0].done
    assert progress.of(other)[0].done
    progress.reset()
    assert progress.total()[0] == 0


@pytest.mark.parametrize("text", ["", "[]", '{"format": "x"}', "[" * 9999])
def test_a_damaged_file(progress: Progress, text: str) -> None:
    progress.path.parent.mkdir()
    progress.path.write_text(text, encoding="utf-8")
    with pytest.raises(ProgressError, match="learn reset"):
        progress.of(LAB)
    progress.reset()
    assert not progress.of(LAB)[0].done


def test_a_folder_that_cannot_be_used(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("", encoding="utf-8")
    with pytest.raises(ProgressError, match="cannot"):
        Progress(tmp_path / "file" / "learn.json").answer(LAB, 1, SITE, FACTS)


# ---------------------------------------------------------------------- the command


@pytest.fixture
def own_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("LOCALAPPDATA", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def run(*words: str) -> tuple[int, str]:
    done = runner.invoke(app, ["learn", *words], env={"COLUMNS": "200", "NO_COLOR": "1"})
    return done.exit_code, done.output


def test_a_lab_from_the_beginning_to_the_end(own_folder: Path) -> None:
    code, text = run("start", LAB.id)
    assert code == 0
    assert "Your parcel is waiting" in text
    assert "     1) It presses you to act at once" in text
    file = own_folder / "prohori-lab" / "parcel-message.eml"
    assert file.read_text(encoding="utf-8") == LAB.message
    assert run("start", LAB.id)[0] == 0  # the same file again
    assert run("answer", LAB.id, "1", "paypal.com")[0] == 3
    assert "Hint:" in run("hint", LAB.id, "1")[1]
    code, text = run("answer", LAB.id, "1", SITE)
    assert code == 0
    assert "Next: 2." in text
    run("answer", LAB.id, "2", "1")
    code, text = run("answer", LAB.id, "3", "Open", "the", "shop's own page by hand and look there")
    assert code == 0
    assert "Lab done: 7 of 9 points." in text
    assert "done  Your parcel is waiting" in re.sub(" +", "  ", run("list")[1]).replace(
        "  is", " is"
    ).replace("  parcel", " parcel").replace("  waiting", " waiting")
    assert "forgotten" in run("reset", LAB.id)[1]
    assert "0 of 16 labs done" in run("list")[1]


def test_the_end_of_a_lab_names_rules_and_steps(own_folder: Path) -> None:
    lab = find_lab("files-in-danger")
    run("answer", lab.id, "1", "prh-ransom-001")
    run("answer", lab.id, "2", "1")
    text = run("answer", lab.id, "3", "1")[1]
    assert "PRH-RANSOM-001: " in text
    assert "ATT&CK: T1490" in text


def test_mistakes(own_folder: Path) -> None:
    assert run("start", "nothing")[0] == 2
    assert run("answer", LAB.id, "9", "x")[0] == 2
    assert run("reset", "nothing")[0] == 2
    other = own_folder / "mine" / "parcel-message.eml"
    other.parent.mkdir()
    other.write_text("my own mail", encoding="utf-8")
    assert run("start", LAB.id, "--out", str(other.parent))[0] == 2
    assert other.read_text(encoding="utf-8") == "my own mail"
    for _ in range(2):
        run("hint", LAB.id, "1")
    assert f"The answer: {SITE}" in run("hint", LAB.id, "1")[1]
    damaged = next((own_folder / "home").rglob("learn.json"))
    damaged.write_text("x", encoding="utf-8")
    for words in (("list",), ("hint", LAB.id, "1"), ("answer", LAB.id, "1", "x")):
        assert run(*words)[0] == 2
    assert run("reset")[0] == 0


# ---------------------------------------------------------------------- the pages


@pytest.fixture
def browser(let_in: Callable[[Source], Browser]) -> Browser:
    return let_in(EmptySource())


def send(browser: Browser, **fields: str) -> str:
    page = browser.get(f"/learn/{LAB.id}").text
    proof = re.findall(r'name="proof" value="(\w+)"', page)
    fields = {"proof": proof[0] if proof else "", **fields}
    answer = browser.ask("POST", f"/learn/{LAB.id}", data=fields)
    assert answer.status_code == 200
    return answer.text


def test_a_lab_in_the_browser(browser: Browser) -> None:
    assert f'href="/learn/{LAB.id}"' in browser.get("/learn").text
    text = browser.get(f"/learn/{LAB.id}").text
    assert SITE + "</strong>" not in text
    assert "&lt;a href=" in text  # the mail is shown as text
    assert "Hint: Read the address" in send(browser, question="1", hint="1")
    assert "Not yet." in send(browser, question="1", answer="paypal.com")
    text = send(browser, question="1", answer=SITE)
    assert "<strong>Right.</strong>" in text
    assert LAB.questions[0].why in text
    send(browser, question="2", answer="1")
    assert "7 of 9 points" in send(browser, question="3", answer="1")
    kept = browser.get(f"/learn/{LAB.id}/file")
    assert kept.text == LAB.message
    assert kept.headers["content-disposition"] == 'attachment; filename="parcel-message.eml"'


def test_what_is_no_answer(browser: Browser) -> None:
    assert browser.get("/learn/nothing").status_code == 404
    assert browser.ask("POST", f"/learn/{LAB.id}", data={"question": "1"}).status_code == 403
    page = browser.get(f"/learn/{LAB.id}").text
    proof = re.findall(r'name="proof" value="(\w+)"', page)[0]
    for number in ("0", "9", "x", "-1", "99999", ""):
        fields = {"proof": proof, "question": number, "answer": "1"}
        assert browser.ask("POST", f"/learn/{LAB.id}", data=fields).status_code == 404, number


def test_the_answers_stay_with_their_run(access: Access) -> None:
    assert access.form_proof() == access.form_proof()
