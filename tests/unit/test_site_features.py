# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The website names everything Prohori does, and says what is not out yet."""

import re
from pathlib import Path

import pytest

from prohori.version import __version__
from scripts import site_features, site_pages
from scripts.site_features import GROUPS, INSIDE
from tests.unit.cli.test_cli_documented import COMMANDS

ROOT = Path(__file__).resolve().parents[2]
FEATURES = [(g, f) for g in GROUPS for f in g.features]


@pytest.fixture(autouse=True)
def _no_theme(monkeypatch: pytest.MonkeyPatch) -> None:
    """Its icons are there only where the website is built."""
    monkeypatch.setattr(site_pages, "icon", lambda name: f"<svg>{name}</svg>")


def test_no_command_is_missing_on_the_website() -> None:
    known = [c for _, f in FEATURES for c in f.commands] + list(INSIDE)
    assert len(known) == len(set(known))
    assert set(known) == set(COMMANDS) | {"checkup"}


def test_what_to_type_is_a_command_of_that_feature() -> None:
    for _, feature in FEATURES:
        if feature.type and not feature.type.startswith("--"):
            own = feature.commands or ("respond release",)
            assert any(f"{feature.type} ".startswith(f"{c} ") for c in own), feature.name


def test_every_feature_leads_to_a_document() -> None:
    for _, feature in FEATURES:
        own = feature.more.startswith("/")
        place = f"website/pages{feature.more}index.md" if own else f"docs/{feature.more}"
        assert (ROOT / place.partition("#")[0]).is_file(), feature.name
        assert feature.type or feature.more
    assert site_pages.address("ENDPOINT.md#links", "../") == "../reference/ENDPOINT/#links"
    assert site_pages.address("examples/README.md", "") == "reference/examples/"


def test_names_lead_to_one_place_each() -> None:
    made = [site_pages.slug(g, f) for g, f in FEATURES]
    assert len(made) == len(set(made))
    assert all(re.fullmatch(r"[a-z0-9-]+", one) for one in made)
    page, first = site_pages.all_features(), site_pages.index_of_features()
    assert all(f'id="{one}"' in page and f'features/#{one}"' in first for one in made)


@pytest.mark.parametrize(
    ("version", "said"), [("1.12.0", "Comes with version"), ("2.0.0", "Works")]
)
def test_what_is_not_out_yet_says_so(
    monkeypatch: pytest.MonkeyPatch, version: str, said: str
) -> None:
    monkeypatch.setattr(site_pages, "__version__", version)
    assert said in site_pages.app_state()
    assert bool(site_pages.app_note()) is (version == "1.12.0")
    assert "Works today" in site_pages.when("")


def test_no_version_is_waited_for_in_vain() -> None:
    """After a release everything it brought counts as there."""
    waited = {f.since for _, f in FEATURES if f.since}
    assert waited <= {site_features.V2}
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_numbers_come_from_the_program_and_the_results() -> None:
    page = site_pages.all_features()
    assert "RULES rules" not in page
    assert "LABS" not in page
    assert re.search(r"\d{3} rules, each tested", page)
    bars = site_pages.trials()
    assert bars.count("<li>") == len(site_pages.TRIALS)
    assert "width:100%" in bars


def test_the_pages_have_no_mark_left() -> None:
    for path in (ROOT / "website" / "pages").rglob("*.md"):
        text = site_pages.fill(path.read_text(encoding="utf-8"))
        left = [part.partition("-->")[0].strip() for part in text.split("<!--")[1:]]
        others = [m for m in left if not m.startswith("markdownlint") and m != "reports"]
        assert others == [], path.name


def test_the_pictures_are_there_in_both_themes() -> None:
    folder = ROOT / "website" / "pages" / site_pages.PICTURES
    for group in GROUPS:
        for scheme in ("light", "dark") if group.picture else ():
            assert (folder / f"{group.picture}-{scheme}.webp").is_file()
            assert group.picture_says
            assert group.picture in site_pages.HEIGHTS
