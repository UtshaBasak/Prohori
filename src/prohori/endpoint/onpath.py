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
    names = [name]
    if os.name == "nt":  # shutil.which() adds the ending to a full path from Python 3.12 on only
        endings = os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";")
        if not name.lower().endswith(tuple(e.lower() for e in endings if e)):
            names = [name + ending for ending in endings if ending]
    for folder in os.environ.get("PATH", os.defpath).split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):  # noqa: PTH117 - text from the environment
            continue
        for candidate in names:
            path = Path(folder) / candidate
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
    return None
