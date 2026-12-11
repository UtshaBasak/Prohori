# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The folders Prohori protects whatever the policy says.

A plain module with no imports, so the AI-agent guard's hook (a new process for every tool call)
can read the list without loading the policy model. The policy's ``protected_paths`` add to it.
"""

#: Windows itself, installed programs and Prohori's own data.
SYSTEM_PROTECTED_PATHS = (
    "%SystemRoot%",
    "%ProgramFiles%",
    "%ProgramFiles(x86)%",
    "%ProgramData%\\Prohori",
)

#: Sign-in keys and cloud credentials in the user's profile, and every git repository's history.
KEY_PROTECTED_PATHS = (
    "%USERPROFILE%\\.ssh",
    "%USERPROFILE%\\.aws",
    "%USERPROFILE%\\.azure",
    "%USERPROFILE%\\.config\\gcloud",
    "%USERPROFILE%\\.kube",
    "%USERPROFILE%\\.gnupg",
    "%USERPROFILE%\\.docker",
)

#: Any folder named ``.git``, wherever it is.
GIT_PROTECTED_PATH = "*\\.git"

BUILTIN_PROTECTED_PATHS = (*SYSTEM_PROTECTED_PATHS, *KEY_PROTECTED_PATHS, GIT_PROTECTED_PATH)
