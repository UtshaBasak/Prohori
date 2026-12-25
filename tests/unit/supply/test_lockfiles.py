# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Lockfiles: whole ones pass, tampered and risky ones are told apart."""

import json
from pathlib import Path
from typing import Any

import pytest

from prohori.supply import lockfiles
from prohori.supply.lockfiles import LockfileError, check_lockfile

ROOT = Path(__file__).parents[3]
HASH = "sha256:" + "a" * 64
UV = f"""
version = 1
[[package]]
name = "shop"
source = {{ editable = "." }}
[[package]]
name = "requests"
source = {{ registry = "https://pypi.org/simple" }}
sdist = {{ url = "https://files.pythonhosted.org/r.tar.gz", hash = "{HASH}" }}
wheels = [{{ url = "https://files.pythonhosted.org/r.whl", hash = "{HASH}" }}]
"""


def _check(tmp_path: Path, name: str, text: str, **more: Any) -> dict[str, str]:
    file = tmp_path / name
    file.write_text(text, encoding="utf-8")
    return {f.kind: f.subject for f in check_lockfile(file, **more)}


def test_this_projects_own_lockfile_is_sound() -> None:
    assert [f for f in check_lockfile(ROOT / "uv.lock") if f.serious] == []


def test_uv(tmp_path: Path) -> None:
    assert _check(tmp_path, "uv.lock", UV) == {}
    # Someone took one hash out.
    tampered = UV.replace(f', hash = "{HASH}" }}]', " }]")
    assert _check(tmp_path, "uv.lock", tampered) == {"no-hash": "requests"}
    other = UV.replace("https://pypi.org/simple", "https://pypi.example.net/simple")
    assert _check(tmp_path, "uv.lock", other) == {"other-registry": "requests"}
    plain = UV.replace("https://pypi.org/simple", "http://pypi.org/simple")
    assert _check(tmp_path, "uv.lock", plain) == {"plain-http": "requests"}
    for url, kind in (
        ("http://files.pythonhosted.org/r.whl", "plain-http"),
        ("https://files.example.net/r.whl", "other-registry"),
    ):
        moved = UV.replace("https://files.pythonhosted.org/r.whl", url)
        assert _check(tmp_path, "uv.lock", moved) == {kind: "requests"}
    direct = UV.replace('registry = "https://pypi.org/simple"', 'url = "http://example.net/r.whl"')
    assert _check(tmp_path, "uv.lock", direct)["plain-http"] == "requests"
    source_only = "\n".join(line for line in UV.split("\n") if not line.startswith("wheels"))
    assert _check(tmp_path, "uv.lock", source_only) == {"runs-code": "requests"}
    git = UV.replace('registry = "https://pypi.org/simple"', 'git = "https://github.com/x/y?rev=1"')
    assert _check(tmp_path, "uv.lock", git) == {"from-git": "requests"}


def test_requirements(tmp_path: Path) -> None:
    good = f"# pinned\nrequests==2.32.0 \\\n    --hash={HASH}\n-r other.txt\n\n???\n"
    assert _check(tmp_path, "requirements.txt", good) == {"other-file": "other.txt"}
    bad = (
        "--extra-index-url https://pypi.example.net/simple\n"
        "--index-url=http://pypi.example.org/simple\n"
        f"requets[socks]==1.0 --hash={HASH}\n"
        "flask==3.0  # no hash\n"
        f"tool @ https://files.example.net/t.whl --hash={HASH}\n"
    )
    assert _check(tmp_path, "requirements-dev.txt", bad) == {
        "mixed-registries": "pypi.example.net",
        "plain-http": "pypi.example.org",
        "look-alike": "requets",
        "no-hash": "flask",
        "other-registry": "tool",
    }
    assert _check(tmp_path, "r.txt", f"acme-x==1 --hash={HASH}", internal=["acme-"]) == {
        "internal-name": "acme-x"
    }


def test_npm(tmp_path: Path) -> None:
    good = {"resolved": "https://registry.npmjs.org/a.tgz", "integrity": "sha512-x"}
    packages: dict[str, Any] = {
        "": {"name": "shop"},
        "packages/ui": {"name": "@shop/ui"},
        "node_modules/ui": {"link": True, "resolved": "packages/ui"},
        "node_modules/react": good,
        "node_modules/a/node_modules/@types/node": good,
        "node_modules/in-bundle": {"inBundle": True},
    }
    text = json.dumps({"lockfileVersion": 3, "packages": packages})
    assert _check(tmp_path, "package-lock.json", text) == {}
    packages["node_modules/lodash"] = {"resolved": "https://registry.npmjs.org/l.tgz"}
    packages["node_modules/esbuild"] = {**good, "hasInstallScript": True}
    packages["node_modules/alias"] = {**good, "name": "expresss"}
    packages["node_modules/our-own-fork"] = {"resolved": "git+ssh://git@github.com/x/y.git#abc"}
    found = _check(tmp_path, "npm-shrinkwrap.json", json.dumps({"packages": packages}))
    assert found == {
        "no-hash": "lodash",
        "runs-code": "esbuild",
        "look-alike": "expresss",
        "from-git": "our-own-fork",
    }


def test_files_that_are_not_lockfiles(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, text, message in (
        ("uv.lock", "not = = toml", "is broken"),
        ("uv.lock", "package = [1]", "is broken"),
        ("package-lock.json", '{"lockfileVersion": 1}', "is broken"),
        ("poetry.lock", "", "not a lockfile Prohori reads"),
    ):
        with pytest.raises(LockfileError, match=message):
            _check(tmp_path, name, text)
    with pytest.raises(LockfileError, match="cannot read"):
        check_lockfile(tmp_path / "none.txt")
    monkeypatch.setattr(lockfiles, "MAX_BYTES", 1)
    with pytest.raises(LockfileError, match="larger than"):
        _check(tmp_path, "uv.lock", UV)


def test_cargo(tmp_path: Path) -> None:
    text = """
version = 4
[[package]]
name = "shop"
version = "0.1.0"
[[package]]
name = "serde"
version = "1.0.230"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ab"
"""
    assert _check(tmp_path, "Cargo.lock", text) == {}
    assert _check(tmp_path, "Cargo.lock", text.replace('checksum = "ab"', "")) == {
        "no-hash": "serde"
    }
    other = text.replace("https://github.com/rust-lang/crates.io-index", "http://x.example/index")
    assert _check(tmp_path, "Cargo.lock", other) == {"plain-http": "serde"}
    git = text.replace(
        "registry+https://github.com/rust-lang/crates.io-index", "git+https://github.com/a/b#1"
    )
    assert _check(tmp_path, "Cargo.lock", git) == {"from-git": "serde"}
    slip = text.replace('"serde"', '"tokoi"')
    assert _check(tmp_path, "Cargo.lock", slip) == {"look-alike": "tokoi"}


def test_go_sum(tmp_path: Path) -> None:
    text = (
        "github.com/spf13/cobra v1.10.2 h1:abc=\ngithub.com/spf13/cobra v1.10.2/go.mod h1:def=\n"
        "github.com/boltdb-go/bolt v1.3.1/go.mod h1:x=\n\n"
    )
    assert _check(tmp_path, "go.sum", text) == {}  # of the last one only the list was read
    used = text + "github.com/boltdb-go/bolt v1.3.1 h1:x=\n"
    assert _check(tmp_path, "go.sum", used) == {"look-alike": "github.com/boltdb-go/bolt"}
    assert _check(tmp_path, "go.sum", "a.example/b v1.0.0 md5:x\n") == {"no-hash": "a.example/b"}
    with pytest.raises(LockfileError):
        _check(tmp_path, "go.sum", "broken\n")
