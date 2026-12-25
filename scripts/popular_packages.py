# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Popular package names for the look-alike check (``src/prohori/supply/data``).

- **npm:** the first names of ``npm-high-impact`` (MIT, by Titus Wormer), most downloaded first,
  with its licence notice, written to ``popular-npm.txt``.
- **PyPI:** ``popular-pypi.txt`` is Prohori's own choice. ``--check-pypi`` compares it with a public
  list of the most downloaded packages and prints names that are not in it. That list has no
  licence, so nothing from it is kept.
- **crates.io and Go:** our own choice as well; ``--check-crates`` and ``--check-go`` ask the
  registry whether each name exists, and crates.io how often it was downloaded.

Needs the network; not run in CI.

    uv run python scripts/popular_packages.py [--check-pypi | --check-crates | --check-go]
"""

import argparse
import io
import json
import re
import tarfile
import time
from pathlib import Path

import httpx

DATA = Path(__file__).resolve().parents[1] / "src" / "prohori" / "supply" / "data"
VERSION = "1.14.0"
NPM = f"https://registry.npmjs.org/npm-high-impact/-/npm-high-impact-{VERSION}.tgz"
PYPI = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"
KEEP = 5000
RARE = 100_000


def _get(url: str) -> bytes:
    answer = httpx.get(url, timeout=60, headers={"User-Agent": "prohori-scripts"})
    answer.raise_for_status()
    return answer.content


def _member(archive: tarfile.TarFile, name: str) -> str:
    found = archive.extractfile(name)
    if found is None:
        raise SystemExit(f"{name} is not in the archive")
    return found.read().decode("utf-8")


def write_npm() -> None:
    with tarfile.open(fileobj=io.BytesIO(_get(NPM))) as archive:
        source = _member(archive, "package/lib/top-download.js")
        licence = _member(archive, "package/license").strip().splitlines()
    names = re.findall(r"^  '([^']+)',?$", source, re.MULTILINE)[:KEEP]
    head = [
        f"The {len(names)} most downloaded names of npm-high-impact {VERSION}",
        "(https://github.com/wooorm/npm-high-impact), under its licence:",
        "",
        *licence,
    ]
    text = "\n".join([*(f"# {line}".rstrip() for line in head), *names]) + "\n"
    (DATA / "popular-npm.txt").write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(names)} names")


def check_pypi() -> int:
    rows = json.loads(_get(PYPI))["rows"]
    known = {re.sub(r"[-_.]+", "-", r["project"]).lower() for r in rows}
    lines = (DATA / "popular-pypi.txt").read_text(encoding="utf-8").splitlines()
    names = [n for line in lines if not line.startswith("#") for n in line.split()]
    unknown = [n for n in names if n not in known]
    print(f"{len(names)} names, {len(unknown)} not among the {len(known)} most downloaded")
    print("\n".join(unknown))
    return 1 if unknown else 0


def _own(ecosystem: str) -> list[str]:
    lines = (DATA / f"popular-{ecosystem}.txt").read_text(encoding="utf-8").splitlines()
    return [n for line in lines if not line.startswith("#") for n in line.split()]


def check_crates() -> int:
    rare = []
    for name in _own("crates"):
        crate = json.loads(_get(f"https://crates.io/api/v1/crates/{name}"))["crate"]
        if crate["downloads"] < RARE:
            rare.append(f"{name}: {crate['downloads']:,}")
        time.sleep(1)  # crates.io asks for one request a second at most
    print(f"{len(rare)} with fewer than {RARE:,} downloads", *rare, sep="\n")
    return 1 if rare else 0


def check_go() -> int:
    from prohori.supply.names import Ecosystem
    from prohori.supply.registry import look_up, make_client

    names, missing = _own("go"), []
    with make_client() as client:
        for name in names:
            paths = (name, *(f"{name}/v{n}" for n in (2, 3, 4, 5, 8, 11)))
            if not any(look_up(p, Ecosystem.GO, client).exists for p in paths):
                missing.append(name)
    print(f"{len(names)} paths, {len(missing)} not found", *missing, sep="\n")
    return 1 if missing else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check-pypi", action="store_true", help="check our own PyPI list")
    parser.add_argument("--check-crates", action="store_true", help="check our own Rust list")
    parser.add_argument("--check-go", action="store_true", help="check our own Go list")
    args = parser.parse_args()
    if args.check_pypi:
        return check_pypi()
    if args.check_crates:
        return check_crates()
    if args.check_go:
        return check_go()
    write_npm()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
