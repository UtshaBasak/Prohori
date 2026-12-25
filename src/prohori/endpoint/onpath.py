# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Finding a program by its name without looking into the current folder.

Windows, and :func:`shutil.which` with it, looks in the current folder first. The guard and the
MCP proxy are started by an agent in the project folder, where that agent may write: a ``git.exe``
put there would run instead of git.
"""

import os
import shutil
from pathlib import Path


def on_path(name: str) -> str | None:
    """The program ``name`` in one of the folders of ``PATH``; relative folders do not count."""
    if os.path.dirname(name):  # noqa: PTH120 - somebody wrote a path: it is meant so
        return shutil.which(name)
    for folder in os.environ.get("PATH", os.defpath).split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):  # noqa: PTH117 - text from the environment
            continue
        found = shutil.which(str(Path(folder) / name))
        if found is not None:
            return found
    return None
