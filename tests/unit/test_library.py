# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Prohori as a library: the names that stay, and every example of the guide."""

import inspect
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import prohori
from prohori.schema import Severity

ROOT = Path(__file__).resolve().parents[2]
LOG = ROOT / "samples" / "logs" / "account-takeover.jsonl"

#: The promise (ADR-0209). A name or an argument may be added here; one may be taken away or
#: changed only with a new major version.
PROMISED = {
    "Alert": None,
    "Confidence": None,
    "EnrichmentReport": None,
    "Event": None,
    "Incident": None,
    "LogCheck": ["incidents", "events", "unread", "alerts"],
    "ProhoriError": None,
    "Severity": None,
    "__version__": None,
    "check_log": ["path", "rules", "parser", "timezone", "year", "online"],
    "find_alerts": ["events", "rules"],
    "load_rules": ["paths", "builtin"],
    "look_up": ["address", "online"],
    "make_report": ["incident", "format", "redact", "redact_ips"],
    "read_log": ["path", "parser", "timezone", "year"],
}


@pytest.fixture(autouse=True)
def _own_place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "own"))
    monkeypatch.chdir(ROOT)


def test_every_promised_name_is_there() -> None:
    assert sorted(prohori.__all__) == sorted(PROMISED)
    assert set(PROMISED) <= set(dir(prohori))
    for name, arguments in PROMISED.items():
        found = getattr(prohori, name)
        if arguments is not None:
            assert list(inspect.signature(found).parameters) == arguments, name
        if name != "__version__":
            assert inspect.getdoc(found), name
    with pytest.raises(AttributeError, match="no attribute 'nothing'"):
        prohori.nothing  # noqa: B018


def test_importing_it_costs_nothing() -> None:
    code = "import prohori, sys; sys.exit('pydantic' in sys.modules or 'typer' in sys.modules)"
    ran = subprocess.run([sys.executable, "-c", code], check=False)  # noqa: S603
    assert ran.returncode == 0


def test_a_log_is_checked(tmp_path: Path) -> None:
    found = prohori.check_log(LOG)
    assert found.incidents[0].severity is Severity.CRITICAL
    assert (found.events, found.unread, found.alerts) == (17, 0, 4)
    events = list(prohori.read_log(str(LOG)))
    assert len(events) == found.events
    alerts = list(prohori.find_alerts(events))
    assert {a.id for a in alerts} == {a.id for i in found.incidents for a in i.alerts}
    assert prohori.check_log(LOG, rules=[]).incidents == ()


def test_what_goes_wrong_is_one_kind_of_error(tmp_path: Path) -> None:
    text = tmp_path / "text.log"
    text.write_text("hello\n", encoding="utf-8")
    broken = tmp_path / "broken.yml"
    broken.write_text("id: [", encoding="utf-8")
    incident = prohori.check_log(LOG).incidents[0]
    for act, said in (
        (lambda: prohori.check_log(tmp_path / "none"), "file not found"),
        (lambda: prohori.check_log("-"), "file not found"),
        (lambda: prohori.check_log(text), "choose one with parser="),
        (lambda: prohori.check_log(LOG, parser="odd"), "unknown parser"),
        (lambda: next(prohori.read_log(text)), "log format"),
        (lambda: prohori.load_rules(tmp_path / "none"), "not found"),
        (lambda: prohori.load_rules(broken), "broken.yml"),
        (lambda: prohori.load_rules(builtin=False), "no rules"),
        (lambda: prohori.look_up("hello"), "not an IP address"),
        (lambda: prohori.make_report(incident, "exe"), "exe"),  # type: ignore[arg-type]
    ):
        with pytest.raises(prohori.ProhoriError, match=said):
            act()


def test_a_log_that_cannot_be_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    from prohori import library

    def refuse(*_: object, **__: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(library, "run_incidents", refuse)
    with pytest.raises(prohori.ProhoriError, match=r"cannot read .*Permission denied"):
        prohori.check_log(LOG)


def test_a_layout_of_ones_own_is_for_the_command_line() -> None:
    with pytest.raises(prohori.ProhoriError, match="prohori triage LOG --mapping"):
        prohori.check_log(LOG, parser="generic_json")


def test_a_redacted_report_names_nobody() -> None:
    incident = prohori.check_log(LOG).incidents[0]
    assert b"u-2001" in prohori.make_report(incident, "md")
    hidden = prohori.make_report(incident, "html", redact_ips=True)
    assert b"u-2001" not in hidden
    assert b"203.0.113.7" not in hidden


def test_an_address() -> None:
    known = prohori.look_up("203.0.113.7")
    assert known.indicator.enrichment[0].data["abuse_score"] == 97


GUIDE = (ROOT / "docs" / "LIBRARY.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("example", re.findall(r"```python\n(.*?)```", GUIDE, re.DOTALL))
def test_every_example_of_the_guide_runs(example: str, capsys: pytest.CaptureFixture[str]) -> None:
    exec(compile(example, "docs/LIBRARY.md", "exec"), {})  # noqa: S102 - our own document
    said = capsys.readouterr().out
    if "found.incidents:\n    print" in example:
        assert said == re.findall(r"```text\n(.*?)```", GUIDE, re.DOTALL)[0]


def test_the_notebook_runs_and_keeps_no_output(capsys: pytest.CaptureFixture[str]) -> None:
    path = ROOT / "notebooks" / "use-prohori-from-python.ipynb"
    names: dict[str, object] = {}
    for cell in json.loads(path.read_text(encoding="utf-8"))["cells"]:
        if cell["cell_type"] == "code":
            assert (cell["outputs"], cell["execution_count"]) == ([], None)
            exec(compile("".join(cell["source"]), path.name, "exec"), names)  # noqa: S102
    said = capsys.readouterr().out
    assert "account-takeover.jsonl: 17 entries, critical" in said
    assert "u-2001" not in said.partition("# ")[2]
