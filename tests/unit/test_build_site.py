# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The website: where links lead, and that the recording is what the demo says."""

import json
from pathlib import Path

import pytest

from prohori.ui.glossary import GLOSSARY
from scripts import build_site


@pytest.mark.parametrize(
    ("link", "wanted"),
    [
        ("[a](CLI.md#x)", "[a](CLI.md#x)"),
        ("[a](https://example.com/b)", "[a](https://example.com/b)"),
        ("[a](#here)", "[a](#here)"),
        ("[a](../LICENSE)", f"[a]({build_site.REPOSITORY}/blob/main/LICENSE)"),
        ("[a](../samples)", f"[a]({build_site.REPOSITORY}/tree/main/samples)"),
        ("[a](../README.md#install)", f"[a]({build_site.REPOSITORY}/blob/main/README.md#install)"),
        ("[a](examples/)", f"[a]({build_site.REPOSITORY}/tree/main/docs/examples)"),
    ],
)
def test_links_that_leave_the_documents_go_to_the_repository(link: str, wanted: str) -> None:
    assert build_site.outside(link, "UI.md") == wanted


def test_a_page_in_a_folder_keeps_its_links() -> None:
    assert build_site.outside("[a](../RULES.md)", "case-studies/x.md") == "[a](../RULES.md)"


def test_the_recording_is_what_the_demo_says_and_always_the_same(tmp_path: Path) -> None:
    made = []
    for name in ("one", "two"):
        build_site.demo(tmp_path / name)
        lines = build_site.record(tmp_path / name, tmp_path / f"{name}-site")
        assert sum("<iframe" in line and 'sandbox=""' in line for line in lines) == 3
        files = sorted(p for p in (tmp_path / f"{name}-site").rglob("*") if p.is_file())
        made.append([(p.name, p.read_bytes()) for p in files])
    assert made[0] == made[1]
    shown = json.loads((tmp_path / "one-site/data/incidents.json").read_text(encoding="utf-8"))
    first = (tmp_path / "one/account-takeover/incidents.jsonl").read_text(encoding="utf-8")
    top = max((json.loads(line) for line in first.splitlines()), key=lambda i: i["score"])
    assert (shown[0]["title"], shown[0]["score"]) == (top["title"], top["score"])
    assert all(i["timeline"] and i["recommended_actions"] for i in shown)


def test_every_word_is_explained() -> None:
    text = build_site.words()
    assert "**Incident**" in text
    assert text.count("\n:   ") == len(GLOSSARY)


def test_a_page_allows_its_own_scripts_and_no_others() -> None:
    page = (
        "<meta content=\"script-src 'self' INLINE-SCRIPTS; style-src 'self' INLINE-STYLES;\">"
        '<script src="a.js"></script><script>one()</script><td style="text-align: right;">1</td>'
    )
    made = build_site.allow_only_what_is_there(page)
    one = build_site.hashes(["one()"])
    assert f"script-src 'self'{one};" in made
    right = build_site.hashes(["text-align: right;"])
    assert f"style-src 'self' 'unsafe-hashes'{right};" in made
    plain = "<meta content=\"script-src 'self' INLINE-SCRIPTS; style-src 'self' INLINE-STYLES;\">"
    assert "script-src 'self'; style-src 'self';" in build_site.allow_only_what_is_there(plain)
    theme = (build_site.WEBSITE / "theme" / "main.html").read_text(encoding="utf-8")
    assert "unsafe-inline" not in theme
