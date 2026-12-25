# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""``prohori help-me``: the plans, their words, and each situation from question to answer (step
61a). Everything runs on made-up records and ``FakeOS``."""

import importlib.util
import json
import re
import urllib.error
import zipfile
from datetime import date
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app, check_pc, checkup, help_me
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.checkup.model import Area, Result, Risk, Status
from prohori.endpoint.guard import Shell, Verdict, check_command
from prohori.endpoint.helpme import linux, words
from prohori.endpoint.helpme.plans import (
    ABROAD,
    CONTACTS,
    PLANS,
    REVIEWED,
    SOURCES,
    Phase,
    Question,
    Situation,
    steps_for,
)
from prohori.endpoint.helpme.render import plan_page, plan_text
from prohori.endpoint.lookback.places import Autostart, Place, Places
from prohori.endpoint.lookback.remote import protections_off, remote_access, remote_tool
from prohori.endpoint.lookback.words import Language
from prohori.endpoint.os import FakeOS
from tests.unit.endpoint.test_guard_network import ENV
from tests.unit.endpoint.test_lookback_logs import FakeHistory

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})
ANYDESK = "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe"


# ---------------------------------------------------------------------- the plans and their words


def test_nothing_is_missing_in_either_language() -> None:
    steps = {step.id for plan in PLANS.values() for step in plan.steps}
    for language in Language:
        assert set(words.STEPS[language]) == steps
        assert set(words.SITUATIONS[language]) == set(Situation) == set(PLANS)
        assert set(words.QUESTIONS[language]) == set(Question)
        assert set(words.CONTACTS[language]) == {c.id for c in CONTACTS}
        assert set(words.ABROAD[language]) == {c.id for c in ABROAD}
        assert all(what and how for what, how in words.STEPS[language].values())
    english, bangla = words.UI[Language.EN], words.UI[Language.BN]
    assert set(english) == set(bangla)
    assert "{day}" in english["reviewed"]
    assert "{day}" in bangla["reviewed"]


def test_every_step_names_public_guidance_and_every_source_is_used() -> None:
    named = set()
    for plan in PLANS.values():
        phases = [list(Phase).index(step.phase) for step in plan.steps]
        assert phases == sorted(phases), "steps are listed in the order they are done"
        assert len({step.id for step in plan.steps}) == len(plan.steps)
        for step in plan.steps:
            assert step.sources
            assert set(step.only_if) & set(plan.questions) or not step.only_if
            named |= set(step.sources)
    named |= {source for sources in linux.SOURCES.values() for source in sources}
    assert named == set(SOURCES)
    assert all(s.url.startswith("https://") for s in SOURCES.values())
    assert date.fromisoformat(REVIEWED)


def test_the_bangla_names_the_same_menus_and_commands() -> None:
    for step, (_what, english) in words.STEPS[Language.EN].items():
        bangla = " ".join(words.STEPS[Language.BN][step])
        for name in re.findall(r"`[^`]+`|\b[a-z.]+\.(?:com|org)[/a-z]*|Settings > \w+", english):
            assert name in bangla, (step, name)


def test_only_a_clear_no_leaves_a_step_out() -> None:
    everything = PLANS[Situation.SCAM].steps
    assert steps_for(Situation.SCAM, {}) == everything
    calm = dict.fromkeys(PLANS[Situation.SCAM].questions, False)
    shown = {step.id for step in steps_for(Situation.SCAM, calm)}
    assert "hang-up" in shown
    assert not shown & {"offline", "bank", "passwords", "remove-tool", "reset", "work"}
    # Passwords are changed when they had access, whatever was said about passwords.
    access = {step.id for step in steps_for(Situation.SCAM, calm | {Question.ACCESS: True})}
    assert {"offline", "passwords", "remove-tool", "reset"} <= access
    assert "bank" not in access


@pytest.mark.parametrize("language", list(Language))
@pytest.mark.parametrize("situation", list(Situation))
def test_each_plan_as_text_and_page(situation: Situation, language: Language) -> None:
    text = plan_text(situation, {}, language)
    page = plan_page(situation, {}, language)
    for step in PLANS[situation].steps:
        assert words.STEPS[language][step.id][0] in text
    for contact in (*CONTACTS, *ABROAD):
        assert contact.url in text
        assert contact.url in page
        assert contact.number in text
        assert contact.number in page
    assert words.UI[language]["doubt"] in text
    # The page stands alone: links to follow, but nothing that is loaded.
    assert f'lang="{language.value}"' in page
    assert not re.search(r"<script|<img|<link|\bsrc=|url\(", page)
    named = {int(n) for n in re.findall(r"\[(\d+)\]", text)}
    assert named == set(range(1, len(named) + 1))
    assert set(re.findall(r'href="#s(\d+)"', page)) == set(re.findall(r'id="s(\d+)"', page))


def test_what_must_never_go_wrong() -> None:
    first = {s: PLANS[s].steps[0].id for s in Situation}
    assert first[Situation.RANSOMWARE] == "offline-ransom"
    assert first[Situation.PROGRAM] == "offline-program"
    scam = [step.id for step in PLANS[Situation.SCAM].steps]
    assert scam.index("evidence") < scam.index("remove-tool") < scam.index("scan")
    ransom = [step.id for step in PLANS[Situation.RANSOMWARE].steps]
    # Wiping deletes the locked files, which a free key may still open.
    order = ["clean", "free-key", "ransom-wipe", "restore"]
    assert [step for step in ransom if step in order] == order
    before = {
        words.STEPS[Language.EN][step][1].lower() for step in ransom[: ransom.index("free-key")]
    }
    assert not [text for text in before if "install windows" in text]
    assert not PLANS[Situation.LOST].checks


# ---------------------------------------------------------------------- looking at the PC


@pytest.mark.parametrize(
    ("program", "product"),
    [
        (ANYDESK, "AnyDesk"),
        ("C:\\x\\ScreenConnect.ClientService.exe", "ScreenConnect"),
        ("TeamViewer_Service.exe", "TeamViewer"),
        ("C:\\Windows\\System32\\msra.exe", "Remote Assistance (Windows)"),
        ("C:\\AnyDesk\\notepad.exe", None),
        ("C:\\Windows\\explorer.exe", None),
        ("", None),
    ],
)
def test_remote_tools_by_name(program: str, product: str | None) -> None:
    assert remote_tool(program) == product


def test_remote_tools_that_run_or_start_by_themselves() -> None:
    machine = FakeOS()
    assert remote_access(machine.processes(), []) == []
    machine.start_process(ANYDESK)
    settled = [
        Autostart(Place.SERVICE, "TeamViewer", '"C:\\TeamViewer\\TeamViewer_Service.exe"'),
        Autostart(Place.SERVICE, "AnyDesk Service", f'"{ANYDESK}" --service'),
    ]
    (found,) = remote_access(machine.processes(), settled)
    assert found.kind == "remote-tool"
    assert found.examples == ("AnyDesk: running now", "TeamViewer: starts by itself")


def test_a_renamed_remote_tool_is_told_with_both_names() -> None:
    machine = FakeOS()
    machine.start_process("C:\\x\\update.exe")
    names = {"C:\\x\\update.exe": ("RustDesk", "rustdesk.exe")}
    (found,) = remote_access(machine.processes(), [], made_as=lambda p: names.get(p, ()))
    assert found.examples == ("RustDesk: running now, under the name update.exe",)
    assert remote_tool("a.exe", ("GoToMeeting",)) is None  # a meeting, not a stranger's hand
    assert remote_access(machine.processes(), []) == []


def _result(title: str, status: Status) -> Result:
    return Result(title, next(iter(Area)), title, status, "off", next(iter(Risk)), "why")


def test_only_what_is_off_is_told() -> None:
    assert protections_off([_result("Firewall", Status.OK), _result("x", Status.WEAK)]) == []
    (found,) = protections_off([_result("Firewall", Status.AT_RISK)])
    assert found.examples == ("Firewall: off",)


# ---------------------------------------------------------------------- the command


@pytest.fixture
def pc(monkeypatch: pytest.MonkeyPatch) -> FakeOS:
    machine = FakeOS()
    machine.start_process(ANYDESK)
    machine.calls.clear()
    monkeypatch.setattr(check_pc, "open_history", FakeHistory)
    monkeypatch.setattr(check_pc, "read_places", lambda: Places(remote_desktop=False))
    monkeypatch.setattr(help_me, "make_machine", lambda: machine)
    monkeypatch.setattr(checkup, "collect_facts", lambda: None)
    monkeypatch.setattr(help_me, "run_checks", lambda _f: [_result("Firewall", Status.AT_RISK)])
    return machine


def _ask(monkeypatch: pytest.MonkeyPatch, answers: list[str], *args: str) -> Any:
    monkeypatch.setattr(help_me, "at_terminal", lambda: True)
    return runner.invoke(app, ["help-me", *args], input="\n".join(answers) + "\n")


@pytest.mark.parametrize(
    ("choice", "answers", "shown", "left_out"),
    [
        ("1", ["y", "n", "n", "n"], "offline", "bank"),
        ("2", ["n"], "no-pay", "work"),
        ("3", ["y", "n"], "mail-rules", "work"),
        ("4", ["n", "y"], "offline-program", "passwords"),
        ("6", [""], "careful", None),
    ],
)
def test_each_situation_from_question_to_answer(
    pc: FakeOS,
    monkeypatch: pytest.MonkeyPatch,
    choice: str,
    answers: list[str],
    shown: str,
    left_out: str | None,
) -> None:
    done = _ask(monkeypatch, [choice, *answers, "y"])
    assert done.exit_code == 0, done.output
    steps = words.STEPS[Language.EN]
    assert steps[shown][0] in done.output
    if left_out:
        assert steps[left_out][0] not in done.output
    # The plan stands before what was found, and looking changed nothing.
    assert "AnyDesk: running now" in done.output
    assert "Firewall: off" in done.output
    assert done.output.index(steps[shown][0]) < done.output.index("AnyDesk: running now")
    assert {call.name for call in pc.calls} == {"processes"}


def test_a_lost_laptop_is_not_looked_at(pc: FakeOS, monkeypatch: pytest.MonkeyPatch) -> None:
    done = _ask(monkeypatch, ["5", "", ""])
    assert done.exit_code == 0, done.output
    assert "Find and lock it" in done.output
    assert words.UI[Language.EN]["here"] not in done.output
    assert pc.calls == []


def test_the_answers_in_bangla(pc: FakeOS, monkeypatch: pytest.MonkeyPatch) -> None:
    done = _ask(monkeypatch, ["", "9", "১", "হ্যাঁ", "না", "what", "না", "n", "না"], "-l", "bn")
    assert done.exit_code == 0, done.output
    bangla = words.STEPS[Language.BN]
    assert bangla["remove-tool"][0] in done.output
    assert bangla["bank"][0] not in done.output
    assert "১. " + bangla["hang-up"][0] in done.output
    assert pc.calls == []


def test_without_a_terminal_nothing_is_asked(pc: FakeOS) -> None:
    unsaid = runner.invoke(app, ["help-me"])
    assert unsaid.exit_code == ExitCode.USAGE
    assert "ransomware" in unsaid.output
    done = runner.invoke(app, ["help-me", "scam"])
    assert done.exit_code == 0, done.output
    assert words.STEPS[Language.EN]["reset"][0] in done.output
    assert pc.calls == []


def test_as_json(pc: FakeOS) -> None:
    data = json.loads(runner.invoke(app, ["help-me", "scam", "-f", "json"]).stdout)
    assert [s["id"] for s in data["steps"]] == [s.id for s in PLANS[Situation.SCAM].steps]
    assert data["this_pc"] is None
    looked = runner.invoke(app, ["help-me", "scam", "-f", "json", "--look", "-l", "bn"])
    data = json.loads(looked.stdout)
    assert {f["kind"] for f in data["this_pc"]["findings"]} == {"remote-tool", "protection-off"}
    assert data["steps"][0]["what"] == words.STEPS[Language.BN]["hang-up"][0]


def test_the_page_and_the_bundle(pc: FakeOS, tmp_path: Path) -> None:
    page, bundle = tmp_path / "plan.html", tmp_path / "proof.zip"
    done = runner.invoke(app, ["help-me", "scam", "-o", str(page), "--bundle", str(bundle)])
    assert done.exit_code == 0, done.output
    assert "Whom to call" in page.read_text(encoding="utf-8")
    with zipfile.ZipFile(bundle) as made:
        assert {"plan-en.html", "plan-bn.html", "what-happened.txt", "report.json"} <= set(
            made.namelist()
        )
        assert "remote-tool" in made.read("report.json").decode()
    again = runner.invoke(app, ["help-me", "scam", "-o", str(page)])
    assert again.exit_code == ExitCode.USAGE
    for args in (["lost"], ["scam", "--no-look"]):
        no = runner.invoke(app, ["help-me", *args, "--bundle", str(tmp_path / "x.zip")])
        assert no.exit_code == ExitCode.USAGE
        assert not (tmp_path / "x.zip").exists()


def test_the_plan_is_saved_even_when_looking_fails(
    pc: FakeOS, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def broken() -> FakeHistory:
        raise OSError

    monkeypatch.setattr(check_pc, "open_history", broken)
    page = tmp_path / "plan.html"
    done = runner.invoke(app, ["help-me", "scam", "--look", "-o", str(page)])
    assert done.exit_code != 0
    assert "End the call" in done.output
    assert page.exists()


@pytest.mark.parametrize("flag", ["-o", "--bundle"])
def test_an_agent_cannot_write_it_over_a_protected_file(flag: str) -> None:
    decision = check_command(f"prohori help-me scam {flag} C:/Windows/x.html", Shell.BASH, ENV)
    assert decision.verdict is Verdict.DENY


# ---------------------------------------------------------------------- the links


def _checker() -> ModuleType:
    path = Path(__file__).parents[3] / "scripts" / "check_links.py"
    spec = importlib.util.spec_from_file_location("check_links", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_page_that_is_gone_fails_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    checker = _checker()
    url = "https://www.example.org/x"
    waited: list[float] = []
    monkeypatch.setattr(checker.time, "sleep", waited.append)

    def answer(error: Exception) -> str:
        def asked(*_args: object, **_more: object) -> None:
            raise error

        monkeypatch.setattr(checker.urllib.request, "urlopen", asked)
        return str(checker.look(url)[0])

    def status(code: int) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(url, code, "x", {}, None)  # type: ignore[arg-type]

    assert answer(status(404)) == "gone"
    assert answer(status(403)) == "warn"
    assert answer(TimeoutError()) == "warn"
    assert waited == []
    assert answer(urllib.error.URLError(checker.socket.gaierror())) == "gone"
    assert len(waited) == checker.TRIES - 1
    assert checker.look("http://www.example.org")[0] == "gone"
    monkeypatch.setattr(checker, "look", lambda _url: ("warn", "403"))
    assert checker.main() == 0
    monkeypatch.setattr(checker, "look", lambda _url: ("gone", "404"))
    assert checker.main() == 1


@pytest.fixture(autouse=True)
def _on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """These are about Windows, wherever the tests run; Linux has its own."""
    monkeypatch.setattr("prohori.cli.check_pc.on_linux", lambda: False)
