# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Blocking a browser extension, and taking the block back (step 58b, ADR-0106).

Chrome, Edge and Brave read a list of blocked extensions from a policy under ``HKLM``. They switch
a listed extension off, keep its data, and switch it on again by themselves once it is off the
list. So a block is one more undoable :class:`~prohori.endpoint.checkup.fixes.Fix`: the service
makes it, records it first, and undoes exactly that entry, whatever else is on the list.

Firefox has such a policy too, but it **removes** the extension with its data, which Prohori could
not undo, so it is not offered.
"""

import re

from prohori.endpoint import credentials, decoys, neighbours
from prohori.endpoint.checkup import folders
from prohori.endpoint.checkup.fixes import FIXES, Fix, Kind, Setting

PREFIX = "extension"
#: Browsers that can block an extension reversibly, and where each reads its policies.
POLICY_KEYS = {
    "Chrome": r"HKLM\SOFTWARE\Policies\Google\Chrome",
    "Edge": r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
    "Brave": r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
}
_ID = re.compile(r"[a-p]{32}")


def valid_id(extension_id: str) -> bool:
    """Whether this is an extension ID of Chrome, Edge or Brave."""
    return _ID.fullmatch(extension_id) is not None


def block_id(browser: str, extension_id: str) -> str:
    return f"{PREFIX}:{browser.lower()}:{extension_id}"


def parse_block_id(fix_id: str) -> tuple[str, str] | None:
    """The browser and extension ID of a block's fix ID, or ``None`` when it is not one."""
    prefix, _, rest = fix_id.partition(":")
    name, _, extension_id = rest.partition(":")
    browser = next((b for b in POLICY_KEYS if b.lower() == name), None)
    if prefix != PREFIX or browser is None or not valid_id(extension_id):
        return None
    return browser, extension_id


def _block(browser: str, extension_id: str) -> Fix:
    key = POLICY_KEYS[browser]

    def listed(policy: str) -> Setting:
        return Setting(Kind.LISTED, rf"{key}\{policy}\{extension_id}", True, policy)

    return Fix(
        block_id(browser, extension_id),
        f"Block the extension {extension_id} in {browser}, for everyone who uses this PC.",
        (
            Setting(
                Kind.LISTED,
                rf"{key}\ExtensionInstallBlocklist\{extension_id}",
                True,
                f"{browser}'s list of blocked extensions",
            ),
        ),
        warning=(
            f"{browser} switches the extension off and keeps its data. While anything is on the "
            f'list, {browser} may say it is "managed by your organization".'
        ),
        policies=(rf"{key}\ExtensionSettings",),
        # Each of these wins over the block, which would be recorded and do nothing.
        exempt=(
            listed("ExtensionInstallAllowlist"),
            listed("ExtensionInstallForcelist"),
            # The same policy as ``policies`` above, written as a key instead of JSON text.
            Setting(Kind.KEY, rf"{key}\ExtensionSettings", True, "ExtensionSettings"),
        ),
        recheck=False,
    )


def find_fix(fix_id: str) -> Fix | None:
    """The fix with this ID: one of the checkup's, the block of a browser extension, or the
    watch over saved passwords and keys."""
    if fix_id in FIXES:
        return FIXES[fix_id]
    if fix_id == neighbours.FIX_ID:
        return neighbours.refuse_fix()
    if fix_id == credentials.FIX_ID:
        return credentials.watch_fix()
    if fix_id == decoys.FIX_ID:
        return decoys.watch_fix()
    if (folder := folders.parse(fix_id)) is not None:
        return folder
    block = parse_block_id(fix_id)
    return _block(*block) if block is not None else None
