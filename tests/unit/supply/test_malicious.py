# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The offline list of malicious packages: read from a made-up OSV archive, renewed safely, and told
apart from honest packages with one bad version."""

import io
import json
import zipfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from prohori.supply import malicious
from prohori.supply.lockfiles import check_lockfile
from prohori.supply.malicious import ListError, MaliciousList, age_note, check, read_archive, update
from prohori.supply.names import Ecosystem

NOW = datetime(2026, 12, 24, tzinfo=UTC)
PYPI, NPM = Ecosystem.PYPI, Ecosystem.NPM
FROM_START = [{"type": "SEMVER", "events": [{"introduced": "0"}]}]


def _report(name: str, ecosystem: str = "npm", **affected: Any) -> dict[str, Any]:
    package = {"name": name, "ecosystem": ecosystem}
    return {"id": f"MAL-2026-{len(name)}", "affected": [{"package": package, **affected}]}


def _archive(*reports: object, **others: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for number, report in enumerate(reports):
            archive.writestr(f"MAL-2026-{number}.json", json.dumps(report))
        for name, data in others.items():
            archive.writestr(name.replace("_", "-") + ".json", data)
    return out.getvalue()


NPM_ARCHIVE = _archive(
    _report("evil-tool", ranges=FROM_START),
    _report("chalk", versions=["5.6.1", "with space"]),
    _report("half-bad", versions=["1.0.0"]),
    _report("was-fixed", ranges=[{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]),
    _report("git-only", ranges=[{"type": "GIT", "events": [{"introduced": "0"}]}]),
    _report("elsewhere", "PyPI", ranges=FROM_START),
    {**_report("taken-back", ranges=FROM_START), "withdrawn": "2026-01-01T00:00:00Z"},
    {"id": "MAL-1", "affected": [{}]},
    [],
    MAL_broken=b"{",
    GHSA_1=json.dumps(_report("only-vulnerable", ranges=FROM_START)).encode(),
)


def _client(answer: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(answer))


def _serves(data: bytes) -> httpx.Client:
    return _client(lambda _request: httpx.Response(200, content=data))


@pytest.fixture
def known(tmp_path: Path) -> MaliciousList:
    found = MaliciousList(tmp_path / "supply")
    assert update(found, _serves(NPM_ARCHIVE), NPM, NOW) == 5
    return found


def _kinds(known: MaliciousList, name: str, version: str = "", eco: Ecosystem = NPM) -> list[str]:
    return [f"{f.level}:{f.kind}" for f in check(known, name, eco, version)]


def test_bad_packages_and_bad_versions_are_told_apart(known: MaliciousList) -> None:
    assert _kinds(known, "Evil-Tool") == ["high:malicious"]
    assert _kinds(known, "evil-tool", "9.9.9") == ["high:malicious"]
    assert _kinds(known, "chalk") == []  # popular, and only one version was bad
    assert _kinds(known, "chalk", "5.6.1") == ["high:malicious"]
    assert _kinds(known, "chalk", "5.6.2") == []
    assert _kinds(known, "half-bad") == ["medium:was-malicious"]
    assert _kinds(known, "was-fixed") == ["medium:was-malicious"]
    for name in ("react", "elsewhere", "taken-back", "only-vulnerable"):
        assert _kinds(known, name) == [], name
    assert _kinds(known, "evil-tool", eco=PYPI) == []


def test_each_registry_is_renewed_on_its_own(known: MaliciousList) -> None:
    assert _kinds(known, "evil-tool") == ["high:malicious"]
    data = _archive(_report("Evil.Py", "PyPI", ranges=FROM_START))
    assert update(known, _serves(data), PYPI, NOW) == 1
    assert _kinds(known, "evil_py", eco=PYPI) == ["high:malicious"]
    assert _kinds(known, "evil-tool") == ["high:malicious"]
    assert update(known, _serves(_archive(_report("other", ranges=FROM_START))), NPM, NOW) == 1
    assert _kinds(known, "evil-tool") == []
    assert set(known.retrieved()) == {PYPI, NPM}


def test_a_failed_renewal_keeps_the_list(
    known: MaliciousList, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no", request=request)

    monkeypatch.setattr(malicious, "MAX_DOWNLOAD", 5000)
    for client, message in (
        (_client(refused), "ConnectError"),
        (_client(lambda _r: httpx.Response(302)), "HTTP 302"),
        (_serves(b"x" * 6000), "more than"),
        (_serves(b"not a zip"), "cannot be read"),
        (_serves(_archive()), "no malicious packages"),
    ):
        with pytest.raises(ListError, match=message):
            update(known, client, NPM, NOW)
        assert _kinds(known, "evil-tool") == ["high:malicious"]


def test_a_missing_or_broken_list_says_nothing(tmp_path: Path) -> None:
    known = MaliciousList(tmp_path)
    assert (_kinds(known, "evil-tool"), known.retrieved()) == ([], {})
    known.file.write_bytes(b"this is not a database at all, but it is long enough" * 20)
    assert (_kinds(known, "evil-tool"), known.retrieved()) == ([], {})
    with pytest.raises(ListError, match="could not be stored"):
        update(known, _serves(NPM_ARCHIVE), NPM, NOW)


def test_the_age_of_the_list(known: MaliciousList) -> None:
    assert age_note(known, NPM, NOW + timedelta(days=7)) == ""
    assert "8 days old" in age_note(known, NPM, NOW + timedelta(days=8))
    assert "no list" in age_note(known, PYPI, NOW)


def test_lockfiles_are_compared_with_the_list(known: MaliciousList, tmp_path: Path) -> None:
    entry = {"resolved": "https://registry.npmjs.org/a.tgz", "integrity": "x"}
    packages = {
        "node_modules/evil-tool": {**entry, "version": "1.0.0"},
        "node_modules/chalk": {**entry, "version": "5.6.1"},
        "node_modules/half-bad": {**entry, "version": "1.0.1"},
    }
    lock = tmp_path / "package-lock.json"
    lock.write_text(json.dumps({"packages": packages}), encoding="utf-8")
    found = check_lockfile(lock, known=known)
    assert [(f.subject, f.kind) for f in found] == [
        ("chalk", "malicious"),
        ("evil-tool", "malicious"),
    ]


def test_reading_stops_at_what_is_not_an_archive() -> None:
    with pytest.raises(ListError):
        list(read_archive(io.BytesIO(b"?"), NPM))


def test_a_go_path_inside_a_bad_module(tmp_path: Path) -> None:
    found = MaliciousList(tmp_path)
    bad = "github.com/boltdb-go/bolt"
    archive = _archive(
        _report(bad, "Go", ranges=FROM_START), _report("a.b/c", "Go", versions=["1.2.3"])
    )
    assert update(found, _serves(archive), Ecosystem.GO, NOW) == 2
    for name in (bad, f"{bad}/cmd/bolt", f"{bad}/v2"):
        assert _kinds(found, name, eco=Ecosystem.GO) == ["high:malicious"]
    assert _kinds(found, "github.com/boltdb-go/other", eco=Ecosystem.GO) == []
    assert _kinds(found, "a.b/c", "v1.2.3", Ecosystem.GO) == ["high:malicious"]
