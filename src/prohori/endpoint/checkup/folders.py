# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""One more folder that Windows itself keeps closed (step 83b, ADR-0161).

Controlled folder access lets only programs it knows write into Documents, Pictures and a few more.
Any other folder can be added, and that is the one protection that works *before* the first file is
lost. It is one undoable :class:`~.fixes.Fix` for each folder.
"""

import re

from prohori.endpoint.checkup.fixes import Fix, Kind, Setting

PREFIX = "protect-folder:"
#: A whole path below a drive, not the drive itself, without what a shell reads otherwise.
_FOLDER = re.compile(r"[A-Za-z]:(?:\\[^\\/:*?\"<>|%\x00-\x1f`$;\u2018-\u201f]{1,200}){1,20}")
_SYSTEM = frozenset({"windows", "program files", "program files (x86)", "programdata"})


def valid_folder(folder: str) -> bool:
    if len(folder) > 260 or _FOLDER.fullmatch(folder) is None:
        return False
    parts = folder.split("\\")[1:]
    return parts[0].casefold() not in _SYSTEM and not {".", ".."} & set(parts)


def protect_fix(folder: str) -> Fix:
    return Fix(
        f"{PREFIX}{folder}",
        f"Let Windows allow only programs it knows to write into {folder}.",
        (Setting(Kind.PROTECTED_FOLDER, folder, True, "Controlled folder access: its folders"),),
        warning=(
            "It works while Controlled folder access is on (`prohori checkup`). A program that is "
            "refused there has to be allowed in Windows Security > Ransomware protection."
        ),
        recheck=False,
    )


def parse(fix_id: str) -> Fix | None:
    """The fix with this id, if it names a folder that can be protected."""
    folder = fix_id.removeprefix(PREFIX)
    return protect_fix(folder) if folder != fix_id and valid_folder(folder) else None
