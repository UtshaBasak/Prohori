# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Package names: popular ones pass, look-alikes are found, honest neighbours mostly are not."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from prohori.supply.findings import Level
from prohori.supply.names import Ecosystem, check_name, closest, distance, popular, skeleton

PYPI, NPM, CRATES, GO = Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.CRATES, Ecosystem.GO


@pytest.mark.parametrize(
    ("name", "ecosystem"),
    [
        ("requests", PYPI),
        ("Python_Dateutil", PYPI),
        ("ruamel.yaml", PYPI),
        ("httpx2", PYPI),  # honest, and one letter from httpx
        ("my-own-little-tool", PYPI),
        ("toml", PYPI),
        ("abc", PYPI),  # too short to compare
        ("react", NPM),
        ("@types/node", NPM),
        ("@babel/something-new", NPM),  # the scope belongs to Babel
        ("@my-team/button", NPM),
        ("serde-json", CRATES),  # crates.io takes both separators for the same
        ("my_own_tool", CRATES),
        ("github.com/spf13/something-new", GO),  # the owner is Cobra's
        ("github.com/spf13/viper/v2", GO),
        ("golang.org/x/anything", GO),
        ("github.com/somebody/cobra", GO),  # an ordinary fork
        ("example.com/team/tool", GO),
    ],
)
def test_nothing_odd(name: str, ecosystem: Ecosystem) -> None:
    assert check_name(name, ecosystem) == []


@pytest.mark.parametrize(
    ("name", "ecosystem", "kind", "level", "like"),
    [
        ("requets", PYPI, "look-alike", Level.MEDIUM, "requests"),
        ("reqeusts", PYPI, "look-alike", Level.MEDIUM, "requests"),
        ("tensorfolw", PYPI, "look-alike", Level.MEDIUM, "tensorflow"),
        ("beautifulsoop44", PYPI, "look-alike", Level.MEDIUM, "beautifulsoup4"),
        ("0penai", PYPI, "confusable", Level.HIGH, "openai"),
        ("1odash", NPM, "confusable", Level.HIGH, "lodash"),
        ("scikitlearn", PYPI, "confusable", Level.MEDIUM, "scikit-learn"),
        ("types-node", NPM, "confusable", Level.MEDIUM, "@types/node"),
        ("@bable/core", NPM, "look-alike", Level.MEDIUM, "@babel"),
        ("requ\u0435sts", PYPI, "confusable", Level.HIGH, "not plain Latin"),
        ("serde_yml", CRATES, "look-alike", Level.MEDIUM, "serde-yaml"),
        ("rustdecimal", CRATES, "confusable", Level.MEDIUM, "rust-decimal"),
        ("a.b", CRATES, "invalid-name", Level.HIGH, "crates.io"),
        ("github.com/spf14/cobra", GO, "look-alike", Level.MEDIUM, "github.com/spf13/cobra"),
        ("github.com/logrus-sirupsen/logrus", GO, "look-alike", Level.MEDIUM, "sirupsen/logrus"),
        ("golang.com/x/net", GO, "look-alike", Level.MEDIUM, "golang.org/x/net"),
        ("fmt", GO, "invalid-name", Level.HIGH, "Go"),
        ("a b", PYPI, "invalid-name", Level.HIGH, "PyPI"),
        ("x" * 300, NPM, "invalid-name", Level.HIGH, "npm"),
    ],
)
def test_look_alikes(name: str, ecosystem: Ecosystem, kind: str, level: Level, like: str) -> None:
    (found,) = check_name(name, ecosystem)
    assert (found.kind, found.level, found.serious) == (kind, level, True)
    assert like in found.reason


def test_your_own_private_names() -> None:
    (found,) = check_name("Acme_auth", PYPI, ["acme-"])
    assert found.kind == "internal-name"
    assert check_name("acme-auth", PYPI, ["", "other-"]) == []


def test_the_lists_are_whole_and_clean() -> None:
    assert len(popular(NPM)) == 5000
    assert len(popular(PYPI)) > 600
    for ecosystem in Ecosystem:
        assert not [n for n in popular(ecosystem) if check_name(n, ecosystem)]


@given(st.text("abc", max_size=6), st.text("abc", max_size=6))
def test_distance_is_symmetric_and_cut_short(one: str, two: str) -> None:
    assert distance(one, two, 2) == distance(two, one, 2) <= 3
    assert (distance(one, two, 2) == 0) == (one == two)


def test_the_nearest_name_wins() -> None:
    assert distance("ab", "ba", 1) == 1  # two neighbours swapped are one slip
    assert closest("panda", PYPI) == "pandas"
    assert skeleton("Py-Torch_Lightn1ng") == skeleton("pytorch.lightnlng")
