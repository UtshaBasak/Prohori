# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the extensions share with the rest of the repository. Their own tests run in Node."""

import json
from pathlib import Path

from prohori.version import __version__

ROOT = Path(__file__).resolve().parents[2]
EXTENSIONS = ROOT / "extensions"


def test_they_are_of_the_same_version_and_licence() -> None:
    for name in ("vscode", "browser"):
        folder = EXTENSIONS / name
        manifest = json.loads((folder / "package.json").read_text(encoding="utf-8"))
        assert manifest["version"] == __version__
        locked = json.loads((folder / "package-lock.json").read_text(encoding="utf-8"))
        assert locked["version"] == __version__
        licence = (ROOT / "LICENSE").read_text(encoding="utf-8")
        assert (folder / "LICENSE").read_text(encoding="utf-8") == licence


def test_the_sample_is_the_one_everybody_uses() -> None:
    sample = (EXTENSIONS / "vscode" / "samples" / "break-in.jsonl").read_bytes()
    ours = (ROOT / "samples" / "logs" / "account-takeover.jsonl").read_bytes()
    assert sample.splitlines() == ours.splitlines()
