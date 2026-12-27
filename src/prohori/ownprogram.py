# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which program answers to ``-P -m prohori.…``, to be written into settings of others.

With a Python that is the Python itself. A standalone build has none: there it is the program
``prohori`` (``packaging/prohori_cli.py``), never the app beside it, which knows no such words.
"""

import os
import sys
from pathlib import Path


def own_interpreter() -> str:
    """The program to name in the settings of an AI agent or an MCP client. It has to be there
    after this program has ended, too."""
    if not getattr(sys, "frozen", False):
        return sys.executable
    # An AppImage is unpacked to another place at each start; only the image itself stays.
    image, unpacked = os.environ.get("APPIMAGE"), os.environ.get("APPDIR")
    own = Path(sys.executable)
    if image and unpacked and own.is_relative_to(unpacked):
        return image
    return str(own.with_name("prohori.exe" if sys.platform == "win32" else "prohori"))
