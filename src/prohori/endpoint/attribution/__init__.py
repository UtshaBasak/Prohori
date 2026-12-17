# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Process attribution: which processes belong to an AI agent (step 52c, ADR-0089).

:class:`Attribution` follows each recognised agent's process tree from process events and tags
the events its processes cause; :class:`FolderSnapshots` copies an agent's working folder when
it starts, so the files its processes delete can be put back; :class:`TreeWatch` tags what a
tree does outside its project folder and new hosts it reaches (step 53c).
"""

from prohori.endpoint.attribution.folders import (
    DEFAULT_DIRECTORY,
    Copied,
    FolderSnapshots,
    Snapshot,
    snapshot_id,
)
from prohori.endpoint.attribution.known import KNOWN_AGENTS, KnownAgent, identify
from prohori.endpoint.attribution.tracker import (
    AGENT_FIELD,
    MAX_TREE,
    ROOT_FIELD,
    Attribution,
    Member,
    Root,
    root_key,
)
from prohori.endpoint.attribution.watch import (
    DESTINATION_FIELD,
    OUTSIDE_FIELD,
    TreeState,
    TreeWatch,
)

__all__ = [
    "AGENT_FIELD",
    "DEFAULT_DIRECTORY",
    "DESTINATION_FIELD",
    "KNOWN_AGENTS",
    "MAX_TREE",
    "OUTSIDE_FIELD",
    "ROOT_FIELD",
    "Attribution",
    "Copied",
    "FolderSnapshots",
    "KnownAgent",
    "Member",
    "Root",
    "Snapshot",
    "TreeState",
    "TreeWatch",
    "identify",
    "root_key",
    "snapshot_id",
]
