# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Registry answers are remembered for a day, "no such package" for an hour."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from prohori.supply import remembered
from prohori.supply.names import Ecosystem
from prohori.supply.registry import PackageInfo, judge, make_client
from prohori.supply.remembered import Remembered, ask

NOW = datetime(2026, 12, 24, tzinfo=UTC)
PYPI = Ecosystem.PYPI
FOUND = PackageInfo(True, NOW - timedelta(days=9), None, "1.0", 3, "runs", "warns")


def test_answers_come_back_whole_and_grow_old(tmp_path: Path) -> None:
    known = Remembered(tmp_path)
    assert known.get("tool", PYPI, NOW) is None
    known.put("My.Tool", PYPI, FOUND, NOW)
    known.put("gone", PYPI, PackageInfo(False), NOW)
    assert known.get("my-tool", PYPI, NOW + timedelta(hours=23)) == FOUND
    assert known.get("my-tool", PYPI, NOW + timedelta(hours=25)) is None
    assert known.get("my-tool", PYPI, NOW - timedelta(hours=1)) is None  # the clock went back
    assert known.get("my-tool", Ecosystem.NPM, NOW) is None
    assert known.get("gone", PYPI, NOW + timedelta(minutes=59)) == PackageInfo(False)
    assert known.get("gone", PYPI, NOW + timedelta(minutes=61)) is None


def test_the_registry_is_asked_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def look_up(name: str, _ecosystem: Ecosystem, _client: httpx.Client) -> PackageInfo:
        calls.append(name)
        return FOUND

    monkeypatch.setattr(remembered, "look_up", look_up)
    with make_client(timeout=1.0) as client:
        for _ in range(3):
            assert ask("tool", PYPI, client, NOW, Remembered(tmp_path)) == FOUND
    assert calls == ["tool"]


def test_a_broken_file_only_costs_the_memory(tmp_path: Path) -> None:
    known = Remembered(tmp_path)
    known.file.write_bytes(b"not a database, and long enough to be taken for one" * 30)
    known.put("tool", PYPI, FOUND, NOW)
    assert known.get("tool", PYPI, NOW) is None


def test_somebody_new_may_publish_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    owners = [("ann",), ("ann", "eve"), ("ann", "eve")]
    monkeypatch.setattr(remembered, "look_up", lambda *_: PackageInfo(True, owners=owners.pop(0)))
    known = Remembered(tmp_path)
    with make_client(timeout=1.0) as client:
        told = [
            ask("tool", PYPI, client, NOW + timedelta(hours=h), known).new_owners
            for h in (0, 1, 48, 50, 96)
        ]
    # The first time nobody is new; then for the whole day, from memory as well.
    assert told == [(), (), ("eve",), ("eve",), ()]
    (found,) = judge("tool", PYPI, PackageInfo(True, new_owners=("eve",)), NOW)
    assert (found.kind, found.serious) == ("new-owner", True)
    assert known.new_owners("tool", PYPI, ()) == ()
