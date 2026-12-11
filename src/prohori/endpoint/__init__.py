# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Endpoint defense for the owner's own PC (steps 41-77; see ``docs/ENDPOINT.md``).

The policy file and its pure decision function, the low-latency event path, the audit log, the
response engine with its undo journal, the Windows service and its live sensors, the security
checkup, and the AI-agent guard (:mod:`prohori.endpoint.guard`), which checks what a coding
agent proposes before it runs.
"""
