# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Settings every test shares."""

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _no_stored_blocklists(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Point the blocklist store at an empty directory.

    Blocklists a developer downloaded with ``prohori intel update`` would otherwise reach every
    test that enriches, and change its results.
    """
    directory = tmp_path_factory.mktemp("intel")
    monkeypatch.setenv("PROHORI_INTEL_DIR", str(directory))
    return directory
