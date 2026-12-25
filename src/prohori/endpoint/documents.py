# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which files are somebody's documents, told by the ending of the name."""

#: Documents, pictures and the like, as PRH-RANSOM-003 counts them.
DOCUMENTS = frozenset({
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "odt", "ods", "odp", "rtf", "txt",
    "csv", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "raw", "mp3", "mp4",
    "mov", "avi", "mkv", "psd", "ai", "svg", "zip", "7z", "rar", "db", "sqlite", "mdb", "accdb",
    "pst", "eml", "md",
})  # fmt: skip


def ending(name: str) -> str:
    """The last ending of a file name, without the dot and in lower case; empty without one."""
    return name.rpartition(".")[2].casefold() if "." in name else ""
