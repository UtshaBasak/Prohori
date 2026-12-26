# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Entry point of the standalone ``prohori-shell`` (built by ``scripts/build_app.py``)."""

from prohori.endpoint.guard.gshell import main

if __name__ == "__main__":
    raise SystemExit(main())
