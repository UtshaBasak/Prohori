# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The answer of ``check-pc`` in English and Bangla, as a page and as a bundle (step 60c), from
made-up records and entries."""

import ast
import io
import json
import string
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app, check_pc
from prohori.cli.exit_codes import ExitCode
from prohori.endpoint.guard import Shell, Verdict, check_command
from prohori.endpoint.lookback import logs, places, remote
from prohori.endpoint.lookback.logs import Finding, Report, look_back
from prohori.endpoint.lookback.logs import Verdict as Answer
from prohori.endpoint.lookback.places import Places
from prohori.endpoint.lookback.render import as_bundle, as_page, as_text
from prohori.endpoint.lookback.words import BANGLA, WORDS, Language, day, finding_words
from prohori.endpoint.sensors.hub import ChannelState
from prohori.parsers.windows import DEFENDER_CHANNEL, SERVICE_PROVIDER, SYSTEM_CHANNEL
from tests.unit.endpoint.test_guard_dlp import GITHUB
from tests.unit.endpoint.test_guard_network import ENV
from tests.unit.endpoint.test_lookback_logs import NOW, RULES, FakeHistory, guessing, sign_in

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def made() -> Report:
    history = FakeHistory()
    guessing(history, NOW - timedelta(days=3), worked=True)
    sign_in(history, NOW - timedelta(days=1), worked=True)
    image = f"C:\\Users\\rahim\\Temp\\<b>x.exe --token {GITHUB}"
    data = {"ServiceName": "Odd", "ImagePath": image}
    history.add(SYSTEM_CHANNEL, SERVICE_PROVIDER, 7045, NOW - timedelta(days=2), data)
    history.states[DEFENDER_CHANNEL] = ChannelState.DENIED
    report = look_back(history, RULES, NOW)
    report.findings.append(Finding(Answer.LOOK, "remote-desktop", "Remote Desktop is on", "x", 1))
    report.places = ("Services", "Defender's exclusions")
    report.not_read = {"Defender's exclusions": "needs administrator rights"}
    return report


def _kinds() -> set[str]:
    """Every kind of finding the code can make."""
    found = set(logs._RULES)
    for module in (logs, places, remote):
        assert module.__file__ is not None
        tree = ast.parse(Path(module.__file__).read_text(encoding="utf-8"))
        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
            name = getattr(call.func, "id", "")
            position = {"_finding": 0, "grouped": 1}.get(name)
            if position is not None and isinstance(call.args[position], ast.Constant):
                found.add(str(call.args[position].value))  # type: ignore[attr-defined]
    return found


def test_nothing_is_missing_in_either_language() -> None:
    assert {kind for kind in _kinds() if not kind.startswith("linux-")} == set(BANGLA)
    english, bangla = WORDS[Language.EN], WORDS[Language.BN]
    assert set(english) == set(bangla)

    def gaps(text: str) -> set[str | None]:
        return {name for _t, name, _s, _c in string.Formatter().parse(text) if name}

    for key, text in english.items():
        assert gaps(text) == gaps(bangla[key]), key
    for what, advice in BANGLA.values():
        assert any("\u0980" <= c <= "\u09ff" for c in what)
        assert any("\u0980" <= c <= "\u09ff" for c in advice)


def test_days_and_numbers() -> None:
    assert day(NOW, Language.EN).endswith("December 2026")
    assert day(NOW, Language.BN).endswith("ডিসেম্বর ২০২৬")
    unknown = Finding(Answer.LOOK, "new-kind", "What", "Advice", 1)
    assert finding_words(unknown, Language.BN) == ("What", "Advice")


def test_the_text_in_bangla() -> None:
    text = as_text(made(), 30, Language.BN)
    assert text.startswith("আক্রমণের লক্ষণ পাওয়া গেছে।")
    assert "Remote Desktop চালু আছে" in text
    assert "(চাওয়া হয়েছিল ৩০ দিন)" in text
    assert "অ্যাডমিনিস্ট্রেটরের অনুমতি লাগবে" in text


@pytest.mark.parametrize("language", Language)
def test_the_page_stands_alone_and_is_safe(language: Language) -> None:
    page = as_page(made(), 30, language)
    assert f'<html lang="{language.value}">' in page
    assert "<b>x.exe" not in page
    assert "&lt;b&gt;x.exe" in page
    assert GITHUB not in page
    for loaded in ("<script", "src=", "href=", "url("):
        assert loaded not in page


def test_the_bundle_holds_only_what_is_behind_the_findings() -> None:
    report = made()
    with zipfile.ZipFile(io.BytesIO(as_bundle(report, 30))) as bundle:
        files = {name: bundle.read(name).decode("utf-8") for name in bundle.namelist()}
    assert set(files) == {
        "READ-ME.txt",
        "report-en.html",
        "report-bn.html",
        "report.json",
        "records/PRH-WIN-001.xml",
        "records/PRH-WIN-003.xml",
        "records/odd-service.xml",
    }
    assert json.loads(files["report.json"])["verdict"] == "signs"
    assert "ServiceName" in files["records/odd-service.xml"]
    assert all(GITHUB not in text for text in files.values())
    records = "".join(text for name, text in files.items() if name.startswith("records/"))
    later = (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
    assert later not in records  # an ordinary sign-in, which no finding is about


def test_the_command_saves_and_never_overwrites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(check_pc, "open_history", FakeHistory)
    monkeypatch.setattr(check_pc, "read_places", lambda: Places(remote_desktop=True))
    page, bundle = tmp_path / "answer.html", tmp_path / "helper.zip"
    both = ["-o", str(page), "--bundle", str(bundle)]
    done = runner.invoke(app, ["check-pc", "-l", "bn", *both])
    assert done.exit_code == ExitCode.ALERTS_FOUND, done.output
    assert "একবার দেখে নিন" in done.output
    assert 'lang="bn"' in page.read_text(encoding="utf-8")
    assert zipfile.is_zipfile(bundle)
    page.write_text("mine", encoding="utf-8")
    again = runner.invoke(app, ["check-pc", *both])
    assert again.exit_code == ExitCode.USAGE
    assert "choose another name" in again.output
    assert page.read_text(encoding="utf-8") == "mine"
    nowhere = runner.invoke(app, ["check-pc", "-o", str(tmp_path / "no" / "x.html")])
    assert nowhere.exit_code == ExitCode.USAGE
    assert "cannot be written" in nowhere.output


@pytest.mark.parametrize("flag", ["-o", "--output", "--bundle"])
def test_an_agent_cannot_write_it_over_a_protected_file(flag: str) -> None:
    decision = check_command(f"prohori check-pc {flag} C:/Windows/x.html", Shell.BASH, ENV)
    assert decision.verdict is Verdict.DENY
    assert check_command("prohori check-pc --days 7", Shell.BASH, ENV).verdict is Verdict.ALLOW


@pytest.fixture(autouse=True)
def _on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """These are about Windows, wherever the tests run; Linux has its own."""
    monkeypatch.setattr("prohori.cli.check_pc.on_linux", lambda: False)
