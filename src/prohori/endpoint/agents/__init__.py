# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The AI setup checkup (step 51a): which AI agents and AI apps are on the PC, what each may do
without asking, which MCP servers they start, and what in that setup is risky. Read-only.

:mod:`.inventory` looks for each supported tool and runs the checks, :mod:`.read` reads their
files without trusting them, :mod:`.launch` reads how an MCP server is started,
:mod:`.secrets` finds keys in settings, and :mod:`.exposure` decides who else can reach a file
or a model server. See ADR-0084.
"""
