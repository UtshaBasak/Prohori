# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What the app has beyond the pages of ``prohori ui``: checking a file, and its settings."""

import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

from prohori.desktop.acts import Acts
from prohori.desktop.checks import MAX_LOG_BYTES, CheckError, Checks
from prohori.desktop.look import Looks
from prohori.desktop.updates import PAGE, Updates
from prohori.desktop.upload import UploadError, receive

SAMPLE = "sample-sign-ins.log"


def _new_file() -> "tempfile._TemporaryFileWrapper[bytes]":
    """A file of ours for what comes; whoever asked for it takes it away again."""
    return tempfile.NamedTemporaryFile(prefix="prohori-upload-", delete=False)


@dataclass
class Desk:
    checks: Checks
    updates: Updates
    #: What can be done about this PC; nothing where there is no such service.
    acts: Acts | None = None
    looks: Looks = field(default_factory=Looks)

    async def take(self, request: Request) -> tuple[dict[str, str], str, Path]:
        """The file of the form, on the disk under a name of ours; the caller removes it.

        Raises:
            CheckError: if it is too large or the form is not complete.
        """
        handle = await run_in_threadpool(_new_file)
        place = Path(handle.name)
        try:
            with handle:
                kind = request.headers.get("content-type", "")
                limit = MAX_LOG_BYTES + 64 * 1024
                fields, name = await receive(request.stream(), kind, handle, limit=limit)
        except UploadError as error:
            place.unlink(missing_ok=True)
            raise CheckError(f"The file did not arrive: {error}.") from None
        except BaseException:
            place.unlink(missing_ok=True)
            raise
        return fields, name, place

    async def check(self, place: Path, name: str) -> None:
        if not name:
            raise CheckError("Choose a file first.")
        await run_in_threadpool(self.checks.check, place, name)

    def check_sample(self) -> None:
        """A made-up log, for whoever has none: the one of the first lab."""
        from prohori.learn.evidence import gather
        from prohori.learn.model import find_lab

        with tempfile.TemporaryDirectory(prefix="prohori-sample-") as folder:
            file = Path(folder) / SAMPLE
            file.write_text(gather(find_lab("ssh-guessing")).text, encoding="utf-8")
            self.checks.check(file, SAMPLE)

    @property
    def update_page(self) -> str:
        return PAGE
