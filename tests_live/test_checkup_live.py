# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The security checkup reading a disposable GitHub Windows runner (R8), never anyone's PC.
It only reads. Run by the ``Live containment`` job, as the runner's administrator.

What was read is printed (the facts and the table), so the docs can state what each check says
on Windows Server 2025; the asserts check that every reading works and no check crashes.
"""

import json
import sys
import time

import pytest
from typer.testing import CliRunner

from tests_live.conftest import LIVE

if not LIVE:  # a second guard, should the collection rule ever change
    pytest.skip("live Windows tests run only on GitHub Windows runners", allow_module_level=True)

assert sys.platform == "win32"  # mypy: the rest of this module is Windows only

from prohori.cli import app
from prohori.endpoint.checkup import Facts, Status, Unreadable, run_checks
from prohori.endpoint.checkup import windows as reader

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


@pytest.fixture(scope="module")
def facts() -> Facts:
    started = time.monotonic()
    found = reader.collect()
    seconds = time.monotonic() - started
    print(f"collected in {seconds:.1f} s on {found.windows.describe()}, elevated={found.elevated}")
    shown = {
        name: (repr(value) if isinstance(value, Unreadable) else value)
        for name, value in sorted(found.values.items())
    }
    print(json.dumps(shown, indent=1, default=str))
    assert seconds < 90
    return found


def test_the_runner_is_read_as_an_administrator(facts: Facts) -> None:
    assert facts.elevated
    assert facts.windows.build > 0
    assert facts.windows.server  # windows-latest is Windows Server


def test_every_powershell_section_answers(facts: Facts) -> None:
    for name in ("defender.status", "defender.prefs", "firewall", "deviceguard", "update"):
        assert not isinstance(facts.get(name), Unreadable), (name, facts.get(name))
    profiles = facts.get("firewall")
    assert {p["Name"] for p in profiles} == {"Domain", "Private", "Public"}
    assert isinstance(facts.get("defender.status")["AntivirusSignatureAge"], int)
    assert "feature.SMB1Protocol" in facts.values  # read as administrator


def test_the_windows_calls_answer(facts: Facts) -> None:
    assert isinstance(facts.get("dma"), bool | Unreadable)
    assert facts.get("user.is_admin") is True
    assert isinstance(facts.get("doh.interfaces"), int)


def test_no_check_crashes_or_needs_an_administrator(facts: Facts) -> None:
    results = run_checks(facts)
    for r in results:
        print(f"{r.id:26} {r.status.value:15} {r.state}")
    assert not [r for r in results if r.state.startswith("not understood")]
    assert not [r for r in results if r.status is Status.NEEDS_ADMIN]


def test_the_command(facts: Facts) -> None:
    done = runner.invoke(app, ["checkup"])
    print(done.output)
    assert done.exit_code == 0
    assert "Prohori changed nothing" in done.output
    data = json.loads(runner.invoke(app, ["checkup", "-f", "json"]).output)
    assert data["elevated"] is True
    assert len(data["results"]) >= 30
