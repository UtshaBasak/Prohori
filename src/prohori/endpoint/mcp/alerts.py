# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The alert the proxy sends when it suspends an MCP server (step 50b), as the service checks
and raises it (PRH-WIN-012)."""

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from prohori.schema import Event

LOG_SOURCE = "prohori-mcp-proxy"
SUSPENDED = "prohori.mcp.server_suspended"
_LISTS = ("changed", "new", "tools")


def problem(args: Mapping[str, Any]) -> str | None:
    """Why ``args`` is not a well-formed alert, or ``None``."""
    if not set(args) <= {"server", "why", *_LISTS} or not {"server", "why"} <= set(args):
        return "the alert's fields are server, why and optional lists of tools"
    if not isinstance(args["server"], str) or not 0 < len(args["server"]) <= 200:
        return "server must be a name of at most 200 characters"
    if not isinstance(args["why"], str) or not 0 < len(args["why"]) <= 300:
        return "why must be a reason of at most 300 characters"
    for name in _LISTS:
        values = args.get(name, [])
        if not isinstance(values, list) or len(values) > 50:
            return f"{name} must be a list of at most 50 tool names"
        if not all(isinstance(v, str) and len(v) <= 200 for v in values):
            return f"{name} must hold tool names of at most 200 characters"
    return None


def event(args: Mapping[str, Any], user: str | None, at: datetime) -> Event:
    """The event a suspension is alerted from."""
    tools = list(args.get("changed") or args.get("tools") or [])
    data: dict[str, Any] = {
        "timestamp": at,
        "log_source": LOG_SOURCE,
        "event": {"action": SUSPENDED, "category": "admin", "outcome": "success"},
        "raw": f"{at.isoformat()} MCP server {args['server']} suspended: {args['why']}"[:4000],
        "extra": {
            "server": args["server"],
            "why": args["why"],
            "tools": ",".join(tools)[:400],
        },
    }
    if user:
        data["user"] = {"id": user[:200]}
    return Event.model_validate(data)
