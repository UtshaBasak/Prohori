# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The other commands in the app: every tool fits its command, and nothing typed becomes another."""

import re
import subprocess
import time
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from prohori.desktop import running
from prohori.desktop.checks import Checks
from prohori.desktop.desk import Desk
from prohori.desktop.plans import ActError
from prohori.desktop.running import Given, Runner
from prohori.desktop.services import NAMES, Services
from prohori.desktop.tools import TOOLS, Group, Kind, Tool, of_group
from prohori.desktop.updates import Updates
from prohori.ui.access import Access
from prohori.ui.data import Source, open_source
from prohori.ui.pages import build_app
from prohori.ui.pc import ThisPc
from tests.unit.cli.test_cli_documented import COMMANDS
from tests.unit.ui.conftest import SCRIPT, Browser, access, make_incident, tokens, write_folder
from tests.unit.ui.test_pages import Page

__all__ = ["access", "tokens"]  # fixtures
ID = "INC-0000000000000001"
WORDS: dict[Kind, str] = {
    Kind.TEXT: "word",
    Kind.LONG: "two\nlines",
    Kind.SECRET: "hunter two",
    Kind.CHECK: "on",
    Kind.INCIDENT: ID,
}


class Fake:
    """Takes the words instead of a program."""

    def __init__(self) -> None:
        self.calls: list[tuple[list[str], str]] = []
        self.answer: tuple[int, str] | Exception = (0, "all is well")
        self.held: dict[str, bytes] = {}

    def __call__(self, words: Sequence[str], typed: str, folder: Path, _s: int) -> tuple[int, str]:
        self.calls.append((list(words), typed))
        self.held = {p.name: p.read_bytes() for p in folder.iterdir()}
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.fixture
def fake() -> Fake:
    return Fake()


@pytest.fixture
def source(tmp_path: Path) -> Source:
    return open_source(write_folder(tmp_path / "logs", [make_incident(1)]))


@pytest.fixture
def runner(tmp_path: Path, fake: Fake) -> Runner:
    return Runner(
        tmp_path / "reports",
        tmp_path / "services.env",
        tmp_path / "audit",
        run=fake,
        now=lambda: datetime(2026, 12, 26, 9, 5),  # noqa: DTZ001
    )


@pytest.fixture
def browser(runner: Runner, source: Source, access: Access, tokens: Any, tmp_path: Path) -> Browser:
    from prohori.learn.progress import Progress
    from prohori.ui.lookup import Lookups

    services = Services(tmp_path / "services.env")
    updates = Updates(tmp_path / "app.json")
    desk = Desk(Checks(tmp_path / "reports"), updates, runner=runner, services=services)
    lookups = Lookups(lambda: pytest.fail("nothing is looked up"))
    pc = ThisPc(lambda: None, tmp_path / "none")
    progress = Progress(tmp_path / "learn.json")
    browser = Browser(build_app(source, access, lookups, tokens, pc, progress, desk))
    browser.get(f"/open?key={access.key}")
    return browser


def filled(tool: Tool, tmp_path: Path) -> dict[str, str]:
    """Something that makes sense in every field."""
    (tmp_path / "one.prohori").write_bytes(b"x")
    values = {}
    for one in tool.fields:
        if one.kind is Kind.CHOICE:
            values[one.name] = one.choices[-1][0]
        elif one.kind in (Kind.FOLDER, Kind.PATH):
            values[one.name] = str(tmp_path)
        elif one.kind is not Kind.FILE:
            values[one.name] = WORDS[one.kind]
    return values


def wait(runner: Runner, tool: str) -> None:
    until = time.monotonic() + 20
    while runner.jobs[tool].running and time.monotonic() < until:
        time.sleep(0.01)
    assert not runner.jobs[tool].running


# ---------------------------------------------------------------------- every tool


@pytest.mark.parametrize("tool", TOOLS.values(), ids=TOOLS)
def test_a_tool_fits_its_command(tool: Tool, runner: Runner, tmp_path: Path) -> None:
    """With every field filled in and with only what is needed, the command understands it."""
    runner.incident = lambda _id: "{}"
    values = filled(tool, tmp_path)
    needed = {f.name: values[f.name] for f in tool.fields if f.needed and f.name in values}
    for number, given in enumerate((values, needed)):
        folder = tmp_path / str(number)
        folder.mkdir()
        handed = folder / "handed"
        handed.write_bytes(b"x")
        words, _typed = runner.words(tool, Given(given, handed, "a file.txt"), folder)
        name = tool.command.split()
        assert words[: len(name)] == name
        command = COMMANDS[tool.command]
        context = command.make_context(tool.command, words[len(name) :])
        assert not context.args


def test_a_tool_says_what_it_changes_and_sends() -> None:
    for tool in TOOLS.values():
        assert tool.title
        assert tool.about.endswith(".")
        # what does not ask by itself has been asked here
        assert ("--yes" in tool.always) <= bool(tool.changes), tool.id
        if any(f.option in ("--online", "--update") for f in tool.fields):
            hints = [f.hint for f in tool.fields if f.option in ("--online", "--update")]
            assert all(hints), tool.id
    for name in ("mcp wrap", "service test-message", "startup restore", "learn reset"):
        assert all(t.changes for t in TOOLS.values() if t.command == name)


@pytest.mark.parametrize(
    "text", ["--online", "-h", "--dir=/etc", "; rm -rf x", "$(id)", "`id`", "a b"]
)
def test_nothing_typed_becomes_an_option_or_a_command(
    runner: Runner, tmp_path: Path, text: str
) -> None:
    words, _ = runner.words(TOOLS["link"], Given({"link": text}), tmp_path)
    assert words == ["url", "check", "--", text]
    words, _ = runner.words(
        TOOLS["team-collect"],
        Given({"key": str(tmp_path), "name": text, "folder": str(tmp_path)}),
        tmp_path,
    )
    assert f"--name={text}" in words
    assert "--" not in words


@pytest.mark.parametrize(
    ("tool", "values", "said"),
    [
        ("link", {}, "Something is missing"),
        ("link", {"link": "  "}, "Something is missing"),
        ("link", {"link": "a\nb"}, "Only one line"),
        ("link", {"link": "a" * 5000}, "too long"),
        ("link", {"link": "a\0b"}, "too long"),
        ("package", {"name": "x", "where": "elsewhere"}, "Choose one of the list"),
        ("open-secrets", {"folder": "relative"}, "Give the whole path"),
        ("open-secrets", {"folder": "/not/there/at/all"}, "Give the whole path"),
        ("explain", {"incident": "INC-9"}, "not there any more"),
        ("file", {}, "Choose a file"),
    ],
)
def test_what_cannot_be_used(
    runner: Runner, fake: Fake, tool: str, values: dict[str, str], said: str
) -> None:
    with pytest.raises(ActError, match=said):
        runner.begin(TOOLS[tool], Given(values))
    assert fake.calls == []


def test_a_folder_without_files_of_pcs(runner: Runner, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    values = {"key": str(tmp_path), "folder": str(empty)}
    with pytest.raises(ActError, match="no file of a PC"):
        runner.words(TOOLS["team-report"], Given(values), tmp_path)


def test_an_address_stays_here_unless_it_is_ticked(runner: Runner, tmp_path: Path) -> None:
    here, _ = runner.words(TOOLS["address"], Given({"ip": "192.0.2.1"}), tmp_path)
    assert "--offline" in here
    away, _ = runner.words(TOOLS["address"], Given({"ip": "192.0.2.1", "online": "on"}), tmp_path)
    assert "--offline" not in away


def test_only_tools_of_this_system() -> None:
    assert "outdated" in [t.id for t in of_group(Group.CHECKS, windows=True)]
    assert "outdated" not in [t.id for t in of_group(Group.CHECKS, windows=False)]


# ---------------------------------------------------------------------- the pages


def _proof(browser: Browser, path: str) -> str:
    return str(re.findall(r'name="proof" value="(\w+)"', browser.get(path).text)[0])


@pytest.mark.parametrize("path", [*(f"/tools/{g.value}" for g in Group), "/settings/services"])
def test_a_group_can_be_used_by_everybody(browser: Browser, path: str) -> None:
    answer = browser.get(path)
    assert answer.status_code == 200
    assert Page(answer.text).problems == []


@pytest.mark.parametrize("tool", TOOLS)
def test_the_page_of_every_tool(browser: Browser, tool: str) -> None:
    answer = browser.get(f"/tool/{tool}")
    assert answer.status_code == 200
    page = Page(answer.text)
    assert page.problems == []
    assert page.headings.count(1) == 1
    assert set(page.fields) <= set(page.labels)


def test_a_check_from_the_field_to_the_answer(browser: Browser, runner: Runner, fake: Fake) -> None:
    fake.answer = (3, f"goes to evil {SCRIPT}\x1b[31m\n  second line")
    fields = {"proof": _proof(browser, "/tool/link"), "link": "http://a.example/"}
    answer = browser.ask("POST", "/tool/link", data=fields)
    assert (answer.status_code, answer.headers["location"]) == (303, "/tool/link")
    wait(runner, "link")
    text = browser.get("/tool/link").text
    assert "Something needs a closer look" in text
    assert "&lt;script&gt;" in text
    assert "\x1b" not in text
    assert "\n  second line" in text
    assert fake.calls == [(["url", "check", "--", "http://a.example/"], "")]


def test_an_answer_leads_to_the_app_and_not_to_a_terminal(
    browser: Browser, runner: Runner, fake: Fake
) -> None:
    fake.answer = (3, f"note: `prohori intel update phishing-database` gets one {SCRIPT} `x`")
    runner.jobs["link"] = running.Job(False, 3, fake.answer[1])
    text = browser.get("/tool/link").text
    title = TOOLS["lists-fetch"].title
    assert f'<a href="/tool/lists-fetch">{title}</a> gets one' in text
    assert "intel update" not in text
    assert SCRIPT not in text
    assert "`x`" in text  # what is quoted from a file stays as it is


def test_a_file_is_handed_over_and_taken_away(browser: Browser, runner: Runner, fake: Fake) -> None:
    fake.answer = (0, "")
    fields = {"proof": _proof(browser, "/tool/file")}
    files = {"file": ("../my report.docx", b"inside")}
    assert browser.ask("POST", "/tool/file", data=fields, files=files).status_code == 303
    wait(runner, "file")
    assert fake.held == {"my report.docx": b"inside"}
    (words, _) = fake.calls[0]
    assert not Path(words[-1]).parent.exists()


def test_a_password_is_typed_and_shown_nowhere(
    browser: Browser, runner: Runner, fake: Fake
) -> None:
    fields = {"proof": _proof(browser, "/tool/password"), "password": "hunter two"}
    browser.ask("POST", "/tool/password", data=fields)
    wait(runner, "password")
    ((words, typed),) = fake.calls
    assert typed == "hunter two\n"
    assert "hunter" not in " ".join(words)
    assert "hunter" not in browser.get("/tool/password").text


def test_what_changes_has_to_be_read(browser: Browser, runner: Runner, fake: Fake) -> None:
    fields = {"proof": _proof(browser, "/tool/decoys")}
    answer = browser.ask("POST", "/tool/decoys", data=fields)
    assert answer.status_code == 400
    assert "tick that you did" in answer.text
    assert fake.calls == []
    browser.ask("POST", "/tool/decoys", data={**fields, "read": "on"})
    wait(runner, "decoys")
    assert fake.calls == [(["decoys", "place", "--yes"], "")]


def test_an_incident_is_handed_over(browser: Browser, runner: Runner, fake: Fake) -> None:
    fields = {"proof": _proof(browser, "/tool/explain"), "incident": ID}
    assert f'<option value="{ID}">' in browser.get("/tool/explain").text
    browser.ask("POST", "/tool/explain", data=fields)
    wait(runner, "explain")
    assert ID.encode() in fake.held["incident.json"]


def test_only_our_own_form_starts_anything(browser: Browser, access: Access, fake: Fake) -> None:
    assert browser.ask("POST", "/tool/link", data={"link": "x"}).status_code == 403
    files = {"file": ("a", b"x")}
    assert browser.ask("POST", "/tool/file", data={"proof": "x"}, files=files).status_code == 403
    assert browser.ask("POST", "/settings/services", data={}).status_code == 403
    assert browser.get("/tool/nothing").status_code == 404
    assert browser.get("/tools/nothing").status_code == 404
    far = Browser(browser.app, address="192.0.2.7")
    far.get(f"/open?key={access.key}")
    for path in ("/tools/checks", "/tool/link", "/settings/services"):
        assert far.get(path).status_code == 404
    assert fake.calls == []


@pytest.mark.parametrize(
    ("answer", "said"),
    [
        ((2, "error: no such thing"), "error: no such thing"),
        (subprocess.TimeoutExpired("x", 1), "It took too long"),
        (OSError(2, "gone"), "could not be started"),
    ],
)
def test_what_did_not_work(
    browser: Browser, runner: Runner, fake: Fake, answer: tuple[int, str] | Exception, said: str
) -> None:
    fake.answer = answer
    runner.begin(TOOLS["router"], Given({}))
    wait(runner, "router")
    text = browser.get("/tool/router").text
    assert "It did not work" in text
    assert said in text


def test_one_at_a_time(browser: Browser, runner: Runner) -> None:
    import threading

    go_on = threading.Event()
    runner.run = lambda *_: (int(not go_on.wait(10)), "")
    runner.begin(TOOLS["senses"], Given({}))
    assert 'http-equiv="refresh"' in browser.get("/tool/senses").text
    with pytest.raises(ActError, match="still going on"):
        runner.begin(TOOLS["senses"], Given({}))
    go_on.set()
    wait(runner, "senses")


# ---------------------------------------------------------------------- for real


@pytest.mark.parametrize(
    ("tool", "values", "code", "said"),
    [
        ("link", {"link": "http://paypal.com.secure-login.example/x"}, 3, "secure-login.example"),
        ("message", {"text": "Act now: http://paypal.com.x.example/ রহিম"}, 3, "link"),
        ("password", {"password": "password1"}, 3, "Not compared with known leaks"),
        ("package", {"name": "requets", "where": "pypi"}, 3, "requests"),
        ("ask", {"question": "What is password spraying?"}, 0, "T1110"),
    ],
)
def test_the_real_program_answers(
    runner: Runner, tool: str, values: dict[str, str], code: int, said: str
) -> None:
    runner.run = running.start
    runner.settings.write_text("PROHORI_LLM_PROVIDER=none\n", encoding="utf-8")
    runner.begin(TOOLS[tool], Given(values))
    until = time.monotonic() + 90
    while runner.jobs[tool].running and time.monotonic() < until:
        time.sleep(0.05)
    job = runner.jobs[tool]
    assert (job.code, job.problem) == (code, ""), job.text
    assert said in job.text


# ---------------------------------------------------------------------- keys


def test_keys_are_kept_and_never_shown(browser: Browser, tmp_path: Path) -> None:
    services = Services(tmp_path / "services.env")
    proof = _proof(browser, "/settings/services")
    key = "made-up-key-of-a-test"
    fields = {"proof": proof, "ABUSEIPDB_API_KEY": key, "PROHORI_LLM_PROVIDER": "ollama"}
    assert browser.ask("POST", "/settings/services", data=fields).status_code == 303
    assert services.values() == {"ABUSEIPDB_API_KEY": key, "PROHORI_LLM_PROVIDER": "ollama"}
    text = browser.get("/settings/services").text
    assert key not in text
    assert "there is one; empty keeps it" in text
    assert '<option value="ollama" selected>' in text
    browser.ask("POST", "/settings/services", data={"proof": proof})
    assert services.values() == {"ABUSEIPDB_API_KEY": key}
    browser.ask(
        "POST", "/settings/services", data={"proof": proof, "forget-ABUSEIPDB_API_KEY": "on"}
    )
    assert services.values() == {}


@pytest.mark.parametrize("value", ["a\nPROHORI_LLM_PROVIDER=gemini", "x" * 600, "a\0"])
def test_a_key_that_cannot_be_one(browser: Browser, tmp_path: Path, value: str) -> None:
    proof = _proof(browser, "/settings/services")
    fields = {"proof": proof, "GEMINI_API_KEY": value}
    answer = browser.ask("POST", "/settings/services", data=fields)
    assert answer.status_code == 400
    assert "Key of Gemini" in answer.text
    assert not (tmp_path / "services.env").exists()


def test_the_names_are_those_the_commands_read() -> None:
    from prohori.enrich import config
    from prohori.llm import settings as llm
    from prohori.notify import settings as notify

    assert set(NAMES) <= {*config.ENV_VARS, *llm.ENV_VARS, *notify.ENV_VARS}
