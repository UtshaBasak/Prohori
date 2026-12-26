# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The user's own folder for Prohori's settings, and files in it that only they can read."""

import os
import secrets
import sys
from pathlib import Path

from prohori.endpoint import moving


def config_folder() -> Path:
    """Prohori's folder for settings of this user."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "prohori"


def write_private(path: Path, text: str) -> None:
    """Put ``text`` in the place of ``path`` at once, readable by this user only."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Made with the narrow rights, so it is never open to others, not for a moment.
        made = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(made, "w", encoding="utf-8") as handle:
            handle.write(text)
        moving.replace(temporary, path)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise
