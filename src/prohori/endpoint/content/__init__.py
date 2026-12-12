# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Checks on content an AI agent reads or writes: hidden instructions (step 49c's first part
of the prompt-injection scanner, which step 50 extends)."""

from prohori.endpoint.content.injection import Sign, scan

__all__ = ["Sign", "scan"]
