# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Registry answers, remembered for a day (step 57c).

An agent often installs the same package again within minutes, and each hook is a new process. What
the registry said is kept in a small SQLite file next to the list of malicious packages, so that it
is asked once a day at most about each name. "No such package" is kept for an hour only: a new
package may just have been published.
"""

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path

import httpx

from prohori.supply.malicious import default_root
from prohori.supply.names import Ecosystem, normalise
from prohori.supply.registry import PackageInfo, look_up

FILE_NAME = "registry.db"
KEEP = timedelta(days=1)
KEEP_MISSING = timedelta(hours=1)
_SCHEMA = """
CREATE TABLE IF NOT EXISTS answers (
    ecosystem TEXT NOT NULL, name TEXT NOT NULL, asked TEXT NOT NULL, answer TEXT NOT NULL,
    PRIMARY KEY (ecosystem, name)
) WITHOUT ROWID
"""


class Remembered:
    def __init__(self, root: Path | None = None) -> None:
        self.file = (root or default_root()) / FILE_NAME

    def _connect(self) -> sqlite3.Connection:
        self.file.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.file, timeout=0.5)
        try:
            db.execute(_SCHEMA)
        except sqlite3.Error:
            db.close()
            raise
        return db

    def get(self, name: str, ecosystem: Ecosystem, now: datetime) -> PackageInfo | None:
        query = "SELECT asked, answer FROM answers WHERE ecosystem = ? AND name = ?"
        try:
            with closing(self._connect()) as db:
                row = db.execute(query, (ecosystem.value, normalise(name, ecosystem))).fetchone()
            if row is None:
                return None
            info = _read(row[1])
            keep = KEEP if info.exists else KEEP_MISSING
            age = now - datetime.fromisoformat(row[0])
        except (sqlite3.Error, OSError, ValueError, TypeError):
            return None
        return info if timedelta(0) <= age < keep else None

    def put(self, name: str, ecosystem: Ecosystem, info: PackageInfo, now: datetime) -> None:
        text = json.dumps(asdict(info), default=lambda moment: moment.isoformat())
        row = (ecosystem.value, normalise(name, ecosystem), now.isoformat(), text)
        try:
            with closing(self._connect()) as db, db:
                old = (now - KEEP).isoformat()
                db.execute("DELETE FROM answers WHERE asked < ?", (old,))
                db.execute("INSERT OR REPLACE INTO answers VALUES (?, ?, ?, ?)", row)
        except (sqlite3.Error, OSError):
            return  # asked again next time


def _read(text: str) -> PackageInfo:
    data = json.loads(text)
    for key in ("first_release", "latest_release"):
        if data[key] is not None:
            data[key] = datetime.fromisoformat(data[key])
    return PackageInfo(**data)


def ask(
    name: str, ecosystem: Ecosystem, client: httpx.Client, now: datetime, known: Remembered
) -> PackageInfo:
    """What the registry says about ``name``, now or earlier today.

    Raises:
        RegistryError: when it has to be asked and does not answer.
    """
    info = known.get(name, ecosystem, now)
    if info is None:
        info = look_up(name, ecosystem, client)
        known.put(name, ecosystem, info, now)
    return info
