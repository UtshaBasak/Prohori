# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Registry answers (recorded shapes, no network): missing, new, risky and odd packages."""

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from prohori.supply import registry
from prohori.supply.names import Ecosystem
from prohori.supply.registry import PackageInfo, RegistryError, judge, look_up

NOW = datetime(2026, 12, 24, tzinfo=UTC)
PYPI, NPM = Ecosystem.PYPI, Ecosystem.NPM


def _client(answer: Callable[[httpx.Request], httpx.Response]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(answer), follow_redirects=False)


def _json(data: object, seen: list[httpx.Request] | None = None) -> httpx.Client:
    def answer(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(200, content=json.dumps(data).encode())

    return _client(answer)


def _file(name: str, days: int) -> dict[str, str]:
    return {"filename": name, "upload-time": (NOW - timedelta(days=days)).isoformat()}


def _kinds(name: str, ecosystem: Ecosystem, info: PackageInfo) -> set[str]:
    return {f.kind for f in judge(name, ecosystem, info, NOW)}


def test_pypi_answers() -> None:
    seen: list[httpx.Request] = []
    data: dict[str, Any] = {
        "versions": ["1.0", "1.1"],
        "files": [
            _file("demo-1.0-py3-none-any.whl", 900),
            _file("demo-1.1.tar.gz", 1),
            {"filename": "no-date"},
            "odd",
        ],
        "project-status": {"status": "archived"},
    }
    info = look_up("De_mo", PYPI, _json(data, seen))
    assert str(seen[0].url) == "https://pypi.org/simple/de-mo/"
    assert (info.exists, info.latest, info.releases) == (True, "1.1", 2)
    assert _kinds("demo", PYPI, info) == {"registry-warning", "new-release", "runs-code"}
    data["files"].append(_file("demo-1.1-py3-none-any.whl", 1))
    data["project-status"] = {"status": "quarantined"}
    info = look_up("demo", PYPI, _json(data))
    assert info.runs_code == ""
    assert judge("demo", PYPI, info, NOW)[0].level == "high"
    assert look_up("demo", PYPI, _json({})).first_release is None


def test_npm_answers() -> None:
    seen: list[httpx.Request] = []
    new = (NOW - timedelta(days=4)).isoformat().replace("+00:00", "Z")
    data = {
        "time": {"created": new, "modified": new, "0.1.0": new, "bad": "never"},
        "dist-tags": {"latest": "0.1.0"},
        "versions": {
            "0.1.0": {"scripts": {"postinstall": "node x", "test": "y"}, "deprecated": "z"}
        },
    }
    info = look_up("@team/tool", NPM, _json(data, seen))
    assert str(seen[0].url) == "https://registry.npmjs.org/@team%2Ftool"
    assert _kinds("x", NPM, info) == {"new-package", "runs-code", "registry-warning"}
    assert "postinstall" in info.runs_code
    assert not look_up("x", NPM, _json({"time": []})).exists


def test_a_name_nobody_registered() -> None:
    info = look_up("made-up", PYPI, _client(lambda _r: httpx.Response(404)))
    (found,) = judge("made-up", PYPI, info, NOW)
    assert (found.kind, found.serious) == ("not-found", True)
    old = PackageInfo(True, NOW - timedelta(days=900), NOW - timedelta(days=200), "1", 9)
    assert judge("x", PYPI, old, NOW) == []
    today = PackageInfo(True, NOW, NOW, "1", 1)
    assert "today" in judge("x", PYPI, today, NOW)[0].reason


def test_answers_that_cannot_be_used(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no", request=request)

    monkeypatch.setattr(registry, "MAX_ANSWER", 50)
    cases = (
        (_client(refused), "ConnectError"),
        (_client(lambda _r: httpx.Response(302, headers={"Location": "/"})), "HTTP 302"),
        (_client(lambda _r: httpx.Response(200, content=b"<html>")), "cannot be read"),
        (_client(lambda _r: httpx.Response(200, content=b"[]")), "cannot be read"),
        (_client(lambda _r: httpx.Response(200, content=b"x" * 60)), "more than 50 bytes"),
    )
    for client, message in cases:
        with pytest.raises(RegistryError, match=message):
            look_up("demo", PYPI, client)
    with registry.make_client() as client:
        assert not client.follow_redirects


def _releases(*rows: tuple[str, int, str, bool], ecosystem: Ecosystem) -> dict[str, Any]:
    """Versions with their age in days, who published them, and whether a public build did."""
    when = {v: (NOW - timedelta(days=d)).isoformat() for v, d, _, _ in rows}
    if ecosystem is NPM:
        return {
            "time": when,
            "dist-tags": {"latest": rows[-1][0]},
            "versions": {
                v: {
                    "_npmUser": {"name": by},
                    "dist": {"attestations": {"url": "x"}} if built else {},
                }
                for v, _, by, built in rows
            },
        }
    return {
        "crate": {"max_stable_version": rows[-1][0], "created_at": when[rows[0][0]]},
        "versions": [
            {
                "num": v,
                "created_at": when[v],
                "published_by": None if built else {"login": by},
                "trustpub_data": {"provider": "github"} if built else None,
                "notable_files": {"build": {"path": "build.rs"}},
            }
            for v, _, by, built in rows
        ],
    }


@pytest.mark.parametrize("ecosystem", [NPM, Ecosystem.CRATES])
@pytest.mark.parametrize(
    ("newest", "kinds"),
    [
        (("1.3", 2, "ann", False), {"by-hand"}),
        (("1.3", 2, "eve", False), {"by-hand", "new-publisher"}),
        (("1.3", 2, "eve", True), set()),
        (("1.3", 45, "eve", False), set()),  # somebody would have noticed by now
    ],
)
def test_who_published_the_newest_version(
    ecosystem: Ecosystem, newest: tuple[str, int, str, bool], kinds: set[str]
) -> None:
    first = [(f"0.{n}", 900 - n, "Ann", False) for n in range(4)]
    built = [(f"1.{n}", 90 - n, "", True) for n in range(3)]
    data = _releases(*first, *built, newest, ecosystem=ecosystem)
    info = look_up("demo", ecosystem, _json(data))
    assert _kinds("demo", ecosystem, info) - {"runs-code", "new-release"} == kinds
    assert info.latest == "1.3"


def test_a_young_or_always_handmade_package_has_no_usual_way() -> None:
    few = _releases(("1", 9, "a", False), ("2", 8, "b", False), ("3", 1, "c", False), ecosystem=NPM)
    assert look_up("x", NPM, _json(few)).newcomer == ""
    same = [(f"1.{n}", 90 - n, "ann", False) for n in range(5)]
    info = look_up("x", NPM, _json(_releases(*same, ecosystem=NPM)))
    assert (info.newcomer, info.by_hand) == ("", False)


def test_pypi_by_hand_and_owners() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/pypi/"):
            roles = [{"role": "Owner", "user": "Ann"}, {"role": "Maintainer", "user": "bo"}, 3]
            return httpx.Response(200, json={"ownership": {"organization": "team", "roles": roles}})
        files = [{**_file(f"demo-1.{n}.tar.gz", 90 - n), "provenance": "p"} for n in range(3)]
        files.append(_file("demo-1.3-py3-none-any.whl", 1))
        return httpx.Response(200, json={"versions": ["1.3"], "files": files})

    info = look_up("demo", PYPI, _client(answer))
    assert info.owners == ("ann", "bo", "team")
    assert _kinds("demo", PYPI, info) == {"by-hand", "new-release"}


def test_crates_answers() -> None:
    seen: list[httpx.Request] = []
    data = _releases(("0.1.0", 3, "a", False), ecosystem=Ecosystem.CRATES)
    data["versions"][0]["yanked"] = True
    info = look_up("My_Crate", Ecosystem.CRATES, _json(data, seen))
    assert str(seen[0].url) == "https://crates.io/api/v1/crates/my-crate"
    assert _kinds("x", Ecosystem.CRATES, info) == {"new-package", "registry-warning", "runs-code"}


def test_go_answers() -> None:
    asked = []

    def answer(request: httpx.Request) -> httpx.Response:
        path = str(request.url).removeprefix("https://proxy.golang.org/")
        asked.append(path)
        day = {"v0.2.0": 40, "v0.10.0": 2}
        if path == "github.com/!some/tool/@latest":
            return httpx.Response(200, json={"Version": "v0.10.0", "Time": _ago(2)})
        if path == "github.com/!some/tool/@v/list":
            return httpx.Response(200, text="v0.10.0\nv0.2.0\nodd\n")
        found = [d for v, d in day.items() if path == f"github.com/!some/tool/@v/{v}.info"]
        return httpx.Response(200, json={"Time": _ago(found[0])}) if found else httpx.Response(410)

    info = look_up("github.com/Some/tool/cmd/run", Ecosystem.GO, _client(answer))
    assert asked[0] == "github.com/!some/tool/cmd/run/@latest"
    assert (info.latest, info.releases) == ("v0.10.0", 2)
    assert info.first_release == NOW - timedelta(days=40)
    assert _kinds("x", Ecosystem.GO, info) == {"new-release"}
    gone = look_up("github.com/a/b/c/d/e/f", Ecosystem.GO, _client(lambda _: httpx.Response(404)))
    assert not gone.exists


def _ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat()
