# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Live tests of the Linux backend. They freeze processes, add firewall rules and make a network
namespace on the machine they run on, as root, so they run only on a disposable GitHub Ubuntu
machine (R8). All must hold, or nothing here is even collected."""

import os
import sys

LIVE = (
    sys.platform == "linux"
    and os.environ.get("GITHUB_ACTIONS") == "true"
    and os.environ.get("RUNNER_OS") == "Linux"
    and os.environ.get("PROHORI_LIVE_OS_TESTS") == "1"
    and os.geteuid() == 0
)

collect_ignore_glob = [] if LIVE else ["test_*.py"]
