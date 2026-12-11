# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The guard's settings: built-in defaults, or the installed policy's ``guard`` section.

Plain data with no imports, so the hook can use the defaults without loading the policy model.
"""

from dataclasses import dataclass

#: A recursive delete of more files than this is asked about (and staged). Folders that tools
#: rebuild (``node_modules``, ``.venv``, caches) are not counted.
DEFAULT_BULK_DELETE_FILES = 100
#: More changing calls than this in one window pause the session. Real coding-agent sessions
#: (8 sessions, 8,345 changing calls, measured 2026-12-12) peaked at 16 in a minute, so the
#: default leaves 2.5 times that.
DEFAULT_VELOCITY_ACTIONS = 40
DEFAULT_VELOCITY_WINDOW_SECONDS = 60.0


@dataclass(frozen=True)
class GuardSettings:
    #: The policy's ``protected_paths``, as written there.
    extra_protected: tuple[str, ...] = ()
    bulk_delete_files: int = DEFAULT_BULK_DELETE_FILES
    velocity_actions: int = DEFAULT_VELOCITY_ACTIONS
    velocity_window_seconds: float = DEFAULT_VELOCITY_WINDOW_SECONDS


DEFAULT_SETTINGS = GuardSettings()
