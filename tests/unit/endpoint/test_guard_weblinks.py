# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Sites an agent wants to reach that imitate a known one (step 59b)."""

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.guard import network, weblinks
from prohori.endpoint.guard.hook import Context
from prohori.endpoint.guard.hook import judge as hook_judge
from prohori.endpoint.guard.model import Check, Finding, Verdict
from prohori.endpoint.guard.settings import DEFAULT_SETTINGS, GuardSettings
from prohori.endpoint.policy.loader import load_policy
from prohori.endpoint.policy.model import Policy
from tests.unit.endpoint.test_guard_network import ENV


def judge(
    tool: str, given: dict[str, Any], settings: GuardSettings = DEFAULT_SETTINGS
) -> list[Finding]:
    hosts = network.check(tool, given, settings).hosts
    return weblinks.check(tool, given, hosts, settings)


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("WebFetch", {"url": "https://paypa1.com/x"}),
        ("WebFetch", {"url": "https://p\u0430ypal.com/x"}),
        ("WebFetch", {"url": "https://github.com@other.example/x"}),
        ("Fetch", {"urls": ["https://example.com", "https://gogle.com"]}),
        ("Bash", {"command": "curl -O https://githbu.com/o/r/archive.zip"}),
        ("Bash", {"command": "git clone https://github.com.other.example/o/r"}),
    ],
)
def test_an_imitated_site_is_asked_about(tool: str, given: dict[str, Any]) -> None:
    finding = judge(tool, given)[0]
    assert (finding.check, finding.verdict) == (Check.LINK, Verdict.ASK)
    assert "it reaches" in finding.reason


@pytest.mark.parametrize(
    ("tool", "given"),
    [
        ("WebFetch", {"url": "https://docs.python.org/3/"}),
        ("WebFetch", {"url": "https://example.top/setup.exe"}),
        ("WebFetch", {"url": 5}),
        ("WebFetch", {}),
        ("WebFetch", {"url": "https://"}),
        ("Fetch", {"urls": "x"}),
        ("Bash", {"command": "curl http://192.0.2.7/x"}),
        ("Bash", {"command": "curl http://localhost:8000 http://[::1]/"}),
        ("Bash", {"command": "curl $URL"}),
        ("Bash", {"command": "ls"}),
        ("Read", {"file_path": "https://paypa1.com"}),
    ],
)
def test_ordinary_calls_are_not(tool: str, given: dict[str, Any]) -> None:
    assert judge(tool, given) == []


def test_the_hook_asks_and_reports_it() -> None:
    sent: list[dict[str, Any]] = []

    def report(data: Mapping[str, Any]) -> bool:
        sent.append(dict(data))
        return True

    payload = {
        "hook_event_name": "PreToolUse",
        "session_id": "s",
        "cwd": "C:\\Users\\me\\proj",
        "tool_name": "WebFetch",
        "tool_input": {"url": "https://paypa1.com/x"},
    }
    ctx = Context(ENV, report=report, agent="claude-code")
    judged = hook_judge(payload, ctx)
    assert judged is not None
    assert judged.verdict is Verdict.ASK
    assert "imitated-site" in judged.reason
    assert "the name looks the same as paypal.com and is not it" in judged.reason
    assert sent[-1]["verdict"] == "ask"
    payload["tool_input"] = {"url": "https://docs.python.org/3/"}
    assert hook_judge(payload, ctx) is None


def test_the_policy(tmp_path: Path) -> None:
    fetch = {"url": "https://www.paypa1.com/x"}
    for change, asked in (
        ({"links_mode": "off"}, False),
        ({"links_allow": ("*.paypa1.com",)}, False),
        ({"network_allow": ("www.paypa1.com",)}, False),
        ({"network_mode": "open"}, True),
    ):
        assert bool(judge("WebFetch", fetch, replace(DEFAULT_SETTINGS, **change))) is asked
    file = tmp_path / "policy.yml"
    text = "version: 1\nguard:\n  links:\n    mode: off\n    allow: ['a.example']\n"
    file.write_text(text, encoding="utf-8")
    policy = load_policy(file)
    assert (policy.guard_links_mode, policy.guard_links_allow) == ("off", ("a.example",))
    assert Policy().guard_links_mode == "ask"
