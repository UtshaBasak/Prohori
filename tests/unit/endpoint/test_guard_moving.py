# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Renames that wait out a moment's refusal on Windows (step 54b)."""

import os
from collections.abc import Callable
from pathlib import Path

import pytest

from prohori.endpoint.guard import moving


def _refusing(times: int, code: int | None) -> tuple[Callable[..., None], list[int]]:
    """A rename refused ``times`` times, with Windows' error ``code``."""
    calls: list[int] = []
    real = os.replace

    def move(source: object, target: object) -> None:
        calls.append(1)
        if len(calls) <= times:
            error = PermissionError(13, "Access is denied")
            error.winerror = code  # type: ignore[assignment,attr-defined,unused-ignore]
            raise error
        real(str(source), str(target))

    return move, calls


@pytest.mark.parametrize("name", ["replace", "rename"])
def test_a_refusal_that_passes_is_waited_out(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "a").write_text("x", encoding="utf-8")
    move, calls = _refusing(2, 5)
    monkeypatch.setattr(os, name, move)
    getattr(moving, name)(tmp_path / "a", tmp_path / "b")
    assert (len(calls), (tmp_path / "b").read_text(encoding="utf-8")) == (3, "x")


@pytest.mark.parametrize(("code", "least"), [(5, 2), (None, 1)])
def test_a_lasting_refusal_still_fails(
    code: int | None, least: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    move, calls = _refusing(10_000, code)
    monkeypatch.setattr(os, "replace", move)
    monkeypatch.setattr(moving, "WAIT_SECONDS", 0.05)
    with pytest.raises(PermissionError):
        moving.replace(tmp_path / "a", tmp_path / "b")
    assert len(calls) >= least
    assert (len(calls) == 1) == (code is None)  # not Windows' passing kind: no second try
