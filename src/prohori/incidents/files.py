# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The incidents in a file: one as JSON, a list of them, or JSON Lines as ``triage`` writes them."""

import json


def documents(data: bytes) -> list[str]:
    """Each incident of the file as JSON text, not yet checked.

    Raises:
        RecursionError: if the JSON is nested too deeply.
    """
    text = data.decode("utf-8", errors="replace").lstrip("\ufeff")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:  # JSON Lines: one incident per line
        return [line for line in text.splitlines() if line.strip()]
    items = document if isinstance(document, list) else [document]
    return [json.dumps(item) for item in items]
