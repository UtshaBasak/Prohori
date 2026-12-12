# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The MCP guard proxy (step 50b): Prohori between an AI agent and each MCP server it runs.

- :mod:`~prohori.endpoint.mcp.pins`: each server's approved tools, pinned by hash.
- :mod:`~prohori.endpoint.mcp.allow`: the per-tool allow-lists from the installed policy.
- :mod:`~prohori.endpoint.mcp.proxy`: what the proxy does with each message (no input or
  output of its own, so it is tested message by message).
- :mod:`~prohori.endpoint.mcp.run`: the process around it, ``prohori mcp run``.
- :mod:`~prohori.endpoint.mcp.config`: wrapping existing server entries in the proxy.
"""
