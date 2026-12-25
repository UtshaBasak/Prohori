# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live tests of the service on a Mac. They install it on the machine they run on, as root, so they
run only on a disposable GitHub Mac (R8). All must hold, or nothing here is even collected."""

import os
import sys

LIVE = (
    sys.platform == "darwin"
    and os.environ.get("GITHUB_ACTIONS") == "true"
    and os.environ.get("RUNNER_OS") == "macOS"
    and os.environ.get("PROHORI_LIVE_OS_TESTS") == "1"
    and os.geteuid() == 0
)

collect_ignore_glob = [] if LIVE else ["test_*.py"]
