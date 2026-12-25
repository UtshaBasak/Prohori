# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""One word of a PowerShell command, whatever is in it.

PowerShell takes the typographic quotes of a word processor for the plain ones. A file or folder may
have one in its name, so doubling only the plain quote ends the word there, and what follows in the
name is run. Where it can be, a value goes to PowerShell as data instead (``os/windows.py``).
"""

import re

#: What PowerShell reads as a single and as a double quote.
SINGLE = "'\u2018\u2019\u201a\u201b"
DOUBLE = '"\u201c\u201d\u201e'
#: What it reads as the dash before a parameter.
DASHES = "-\u2013\u2014\u2015"
_SINGLE = re.compile(f"[{SINGLE}]")


def quoted(word: str) -> str:
    """``word`` in single quotes: PowerShell reads exactly this text."""
    return "'" + _SINGLE.sub(lambda found: found.group() * 2, word) + "'"
