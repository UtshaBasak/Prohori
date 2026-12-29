# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""CircleCI names the tests one by one, so it has to know which are for Windows only."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_circleci_leaves_out_what_is_for_windows_only() -> None:
    shared = (ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
    ignored = shared.partition("collect_ignore = (")[2].partition("\n)")[0]
    windows_only = set(re.findall(r"test_\w+\.py", ignored))
    suites = (ROOT / ".circleci" / "test-suites.yml").read_text(encoding="utf-8")
    assert windows_only
    assert set(re.findall(r"-not -name '(test_\w+\.py)'", suites)) == windows_only
