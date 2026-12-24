# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The log of a measured start and the hash of a boot program (step 72a), on made-up bytes."""

import hashlib
import random
import struct
from pathlib import Path

import pytest

from prohori.endpoint import bootstate
from prohori.endpoint.bootlog import MAX_LOG, BootLogError, parse
from prohori.endpoint.bootstate import hash_programs, program_hash

SHA1, SHA256 = (4, 20), (11, 32)
VARIABLE, APPLICATION, DRIVER = 0x80000001, 0x80000003, 0x80000004


def sha(text: str, size: int = 32) -> bytes:
    return hashlib.sha256(text.encode()).digest()[:size]


def header(*kinds: tuple[int, int]) -> bytes:
    data = b"Spec ID Event03\0" + struct.pack("<LBBBBL", 0, 0, 2, 0, 2, len(kinds))
    data += b"".join(struct.pack("<HH", *kind) for kind in kinds) + b"\0"
    return struct.pack("<LL", 0, 3) + bytes(20) + struct.pack("<L", len(data)) + data


def entry(register: int, kind: int, what: str, data: bytes = b"", kinds: object = None) -> bytes:
    used = kinds if isinstance(kinds, tuple) else (SHA1, SHA256)
    digests = b"".join(struct.pack("<H", n) + sha(what, size) for n, size in used)
    start = struct.pack("<LLL", register, kind, len(used))
    return start + digests + struct.pack("<L", len(data)) + data


def variable(name: str) -> bytes:
    return bytes(16) + struct.pack("<QQ", len(name), 1) + name.encode("utf-16-le") + b"\1"


PARTS = (
    entry(0, 8, "version"),
    entry(0, 0x80000008, "firmware"),
    entry(7, VARIABLE, "on", variable("SecureBoot")),
    entry(7, VARIABLE, "maker", variable("PK")),
    entry(2, DRIVER, "card"),
    entry(4, 4, "separator"),
    entry(4, APPLICATION, "bootmgr"),
    entry(11, 5, "windows"),
)
LOG = header(SHA1, SHA256) + b"".join(PARTS)


def test_a_log_becomes_a_summary() -> None:
    seen = parse(LOG)
    assert seen.firmware == hashlib.sha256(sha("version") + sha("firmware")).hexdigest()
    assert seen.loaders == (sha("bootmgr").hex(),)
    assert seen.cards == (sha("card").hex(),)
    assert seen.variables == {"SecureBoot": sha("on").hex(), "PK": sha("maker").hex()}


@pytest.mark.parametrize("end", [bytes(64), b"\xff" * 64, struct.pack("<LL", 99, 1) + bytes(40)])
def test_what_stands_after_the_end_is_left_out(end: bytes) -> None:
    assert parse(LOG + end) == parse(LOG)


def test_an_old_log_has_one_short_hash_for_each_entry() -> None:
    def old(register: int, kind: int, what: str) -> bytes:
        return struct.pack("<LL", register, kind) + sha(what, 20) + struct.pack("<L", 0)

    seen = parse(old(0, 8, "version") + old(4, APPLICATION, "bootmgr"))
    assert seen.loaders == (sha("bootmgr", 20).hex(),)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"no log at all, only some words that somebody wrote",
        header(SHA1, SHA256),
        header(),
        LOG[:-3],
        header(SHA1) + PARTS[0],
        header(SHA256) + struct.pack("<LLL", 4, APPLICATION, 0xFFFFFFFF),
        header(SHA256) + entry(7, VARIABLE, "x", b"short", (SHA256,)),
        bytes(MAX_LOG + 1),
    ],
)
def test_anything_else_is_refused(raw: bytes) -> None:
    with pytest.raises(BootLogError):
        parse(raw)


def test_damaged_logs_never_do_more_than_fail() -> None:
    chance = random.Random(72)  # noqa: S311 - made-up damage, no secret
    for _ in range(3000):
        raw = bytearray(LOG)
        for _ in range(chance.randint(1, 6)):
            raw[chance.randrange(len(raw))] = chance.randrange(256)
        try:
            parse(bytes(raw[: chance.randint(1, len(raw))]))
        except BootLogError:
            continue


def program(*, checksum: int = 0, signature: bytes = b"", body: bytes = b"code", wide: bool = True):  # type: ignore[no-untyped-def]
    """The smallest thing that has the header of a program."""
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, 0x20B if wide else 0x10B)
    struct.pack_into("<L", optional, 64, checksum)
    before = b"MZ" + bytes(58) + struct.pack("<L", 64) + b"PE\0\0" + bytes(20)
    length = len(before) + len(optional) + len(body)
    if signature:
        struct.pack_into("<LL", optional, (112 if wide else 96) + 32, length, len(signature))
    return before + bytes(optional) + body + signature


@pytest.mark.parametrize("wide", [True, False])
def test_a_signature_does_not_change_the_hash_of_a_program(wide: bool) -> None:
    plain = program_hash(program(wide=wide))
    assert program_hash(program(wide=wide, checksum=7, signature=b"signed")) == plain
    assert program_hash(program(wide=wide, body=b"evil")) != plain


@pytest.mark.parametrize("raw", [b"", b"MZ", b"text" * 40, program()[:100]])
def test_a_file_that_is_no_program_is_hashed_whole(raw: bytes) -> None:
    assert program_hash(raw) == hashlib.sha256(raw).hexdigest()


def test_only_boot_programs_are_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "Microsoft" / "Boot").mkdir(parents=True)
    (tmp_path / "Microsoft" / "Boot" / "bootmgfw.EFI").write_bytes(b"a")
    (tmp_path / "Microsoft" / "Boot" / "BCD").write_bytes(b"settings")
    deep = tmp_path.joinpath(*"abcdefgh")
    deep.mkdir(parents=True)
    (deep / "far.efi").write_bytes(b"b")
    found = hash_programs(tmp_path)
    assert [name.replace("\\", "/") for name in found] == ["microsoft/boot/bootmgfw.efi"]
    monkeypatch.setattr(bootstate, "MAX_FILES", 0)
    assert hash_programs(tmp_path) == {}


def test_tests_cannot_read_the_pc() -> None:
    with pytest.raises(AssertionError, match="made-up"):
        bootstate.read()
