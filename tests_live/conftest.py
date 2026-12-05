# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live tests of the Windows backend: they suspend processes, add firewall rules and move files
on the machine they run on, so they run only on a disposable GitHub Windows runner (R8).

All four must hold, or nothing here is even collected: Windows, ``GITHUB_ACTIONS=true``,
``RUNNER_OS=Windows`` and ``PROHORI_LIVE_OS_TESTS=1``. This folder is outside ``testpaths``, so a
plain ``pytest`` never looks at it.
"""

import os
import sys

LIVE = (
    sys.platform == "win32"
    and os.environ.get("GITHUB_ACTIONS") == "true"
    and os.environ.get("RUNNER_OS") == "Windows"
    and os.environ.get("PROHORI_LIVE_OS_TESTS") == "1"
)

collect_ignore_glob = [] if LIVE else ["test_*.py"]
