# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""A file of the user's own folder is replaced as a whole, also while a scanner looks at it."""

import os
from pathlib import Path
from typing import Any

import pytest

from prohori.ownfolder import write_private


def test_a_moment_of_access_denied_is_waited_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "deep" / "app.json"
    write_private(path, "one")
    move = os.replace
    refused: list[str] = []

    def scanned(source: str, target: str) -> None:
        if len(refused) < 3:
            refused.append(target)
            error: Any = PermissionError(13, "Access is denied")
            error.winerror = 5
            raise error
        move(source, target)

    monkeypatch.setattr(os, "replace", scanned)
    write_private(path, "two")
    assert path.read_text(encoding="utf-8") == "two"
    assert len(refused) == 3
    assert [p.name for p in path.parent.iterdir()] == ["app.json"]
