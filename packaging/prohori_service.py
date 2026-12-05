# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Entry point of the frozen ``prohori-service.exe`` (built by ``scripts/build_service.py``)."""

from prohori.endpoint.service.winservice import main

if __name__ == "__main__":
    raise SystemExit(main())
