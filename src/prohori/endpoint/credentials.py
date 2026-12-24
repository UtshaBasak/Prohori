# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Watching who reads saved passwords, browser sign-ins and key files (step 69a, ADR-0130).

Windows writes an event (Security 4663) when a program reads a file that is marked for auditing.
Prohori marks the few files and folders that password thieves go for, as one more undoable
:class:`~prohori.endpoint.checkup.fixes.Fix`: the service makes the change behind the
administrator prompt, records what was there first, and the undo takes exactly that mark away.

Nothing in the files is read or changed, only their audit list. What does not exist on the PC is
skipped. Rules PRH-SPY-001 and PRH-SPY-002 read the events.
"""

from prohori.endpoint.checkup.fixes import Fix, Kind, Setting

FIX_ID = "credential-watch"
#: The audit subcategory "File System" (the same in every language of Windows).
FILE_SYSTEM_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"
#: Stands for the installing user's profile folder; the service knows which that is.
PROFILE = "%PROFILE%"
_LOCAL = rf"{PROFILE}\AppData\Local"
_ROAMING = rf"{PROFILE}\AppData\Roaming"

#: What is watched, with a name for people. Only a browser's first profile: more would need a look
#: at the profile at every start of the browser.
STORES: tuple[tuple[str, str], ...] = (
    (rf"{_LOCAL}\Google\Chrome\User Data\Default\Login Data", "Chrome's saved passwords"),
    (rf"{_LOCAL}\Google\Chrome\User Data\Default\Network\Cookies", "Chrome's sign-ins"),
    (rf"{_LOCAL}\Microsoft\Edge\User Data\Default\Login Data", "Edge's saved passwords"),
    (rf"{_LOCAL}\Microsoft\Edge\User Data\Default\Network\Cookies", "Edge's sign-ins"),
    (
        rf"{_LOCAL}\BraveSoftware\Brave-Browser\User Data\Default\Login Data",
        "Brave's saved passwords",
    ),
    (
        rf"{_LOCAL}\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies",
        "Brave's sign-ins",
    ),
    (rf"{_ROAMING}\Mozilla\Firefox\Profiles", "Firefox's profiles"),
    (rf"{PROFILE}\.ssh", "SSH keys"),
    (rf"{PROFILE}\.aws", "AWS keys"),
    (rf"{PROFILE}\.azure", "Azure sign-ins"),
    (rf"{PROFILE}\.kube", "Kubernetes keys"),
    (rf"{PROFILE}\.config\gcloud", "Google Cloud sign-ins"),
    (rf"{PROFILE}\.docker\config.json", "Docker sign-ins"),
    (rf"{_ROAMING}\Microsoft\Credentials", "Windows' saved credentials"),
)


def watch_fix() -> Fix:
    return Fix(
        FIX_ID,
        "Have Windows record which programs read your saved passwords, sign-ins and key files.",
        (
            Setting(Kind.AUDIT, FILE_SYSTEM_GUID, None, "Audit File System"),
            *(Setting(Kind.WATCHED, path, True, name) for path, name in STORES),
        ),
        warning=(
            "The browsers read their own files often, so the Security log fills faster. Files that "
            "appear later, such as those of a new browser, are watched after you run this again."
        ),
        recheck=False,
    )
