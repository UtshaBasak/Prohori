# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Check that the public guidance ``prohori help-me`` cites is still where it says (step 61a).

Fails when a page is gone (404, 410) or its host does not exist. Other trouble is only told: public
offices block programs, and a site that is down for an hour is no reason for a red build. Needs
the network, so it is not part of the tests.
"""

import socket
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from prohori.endpoint.helpme.plans import CONTACTS, SOURCES

TIMEOUT = 20
GONE = {404, 410}
#: A name server has bad moments: a host is only called missing when it stays so.
TRIES = 3
WAIT = 10
#: A name for a browser: some of the sites refuse everything else. It says nothing about the caller.
AGENT = "Mozilla/5.0 (compatible; link-check)"


def look(url: str) -> tuple[str, str]:
    """``ok``, ``warn`` or ``gone``, and why."""
    for _ in range(TRIES - 1):
        found, missing_host = _once(url)
        if not missing_host:
            return found
        time.sleep(WAIT)
    return _once(url)[0]


def _once(url: str) -> tuple[tuple[str, str], bool]:
    """What was found, and whether the host was not."""
    if not url.startswith("https://"):
        return ("gone", "not https"), False
    asked = urllib.request.Request(url, headers={"User-Agent": AGENT})  # noqa: S310 - https only
    try:
        with urllib.request.urlopen(asked, timeout=TIMEOUT) as answer:  # noqa: S310
            return ("ok", str(answer.status)), False
    except urllib.error.HTTPError as error:
        error.close()
        return ("gone" if error.code in GONE else "warn", str(error.code)), False
    except urllib.error.URLError as error:
        missing = isinstance(error.reason, socket.gaierror)
        return ("gone" if missing else "warn", str(error.reason)), missing
    except OSError as error:
        return ("warn", str(error)), False


def main() -> int:
    urls = sorted({s.url for s in SOURCES.values()} | {c.url for c in CONTACTS})
    with ThreadPoolExecutor(max_workers=8) as pool:
        found = list(zip(urls, pool.map(look, urls), strict=True))
    for url, (state, why) in found:
        print(f"{state:5} {why:4} {url}")
    return int(any(state == "gone" for _url, (state, _why) in found))


if __name__ == "__main__":
    sys.exit(main())
