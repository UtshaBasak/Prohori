# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Check an audit folder: the chain, the signed checkpoints, the head and its copy.

A problem is reported where the chain stops following: the last record that still checks out
and the first one that does not. Records are linked by the hash of the line before, so a
changed record shows at the record after it ("between seq 7 and 8: one of them was changed");
a removed or moved record shows where the numbering jumps; records removed from the end show
against the signed head, and a head rolled back to an older one shows against the checkpoint
copy. Only the first broken link is a finding: everything after it can no longer be trusted.

An unfinished last line in the current file is the sign of a crash during a write, not of
tampering: it is reported as a warning (the writer removes it, recorded, when it next opens).
"""

import hmac
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from prohori.endpoint.audit.keys import key_id
from prohori.endpoint.audit.log import (
    CURRENT,
    GENESIS,
    HEAD,
    HEAD_FORMAT,
    KINDS,
    checkpoint_mac,
    head_mac,
    line_hash,
    log_files,
)

#: How often a log that may be written to is read before its end counts as missing.
LOOKS = 3
PAUSE_SECONDS = 0.2


@dataclass(frozen=True)
class Problem:
    """Where the log stops checking out."""

    message: str
    file: str | None = None
    line: int | None = None
    #: The seq of the first record that does not follow.
    seq: int | None = None
    #: The seq of the last record that still checks out (0: none).
    last_good: int | None = None


@dataclass
class Report:
    records: int = 0
    files: list[str] = field(default_factory=list)
    last_seq: int = 0
    checkpoints: int = 0
    checkpoints_verified: int = 0
    #: The last record a checkpoint covers.
    signed_to: int = 0
    #: The log and its head do not end at the same place.
    behind: bool = False
    problems: list[Problem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "records": self.records,
            "files": self.files,
            "last_seq": self.last_seq,
            "checkpoints": self.checkpoints,
            "checkpoints_verified": self.checkpoints_verified,
            "problems": [p.__dict__ for p in self.problems],
            "warnings": self.warnings,
        }


@dataclass(frozen=True)
class _Line:
    file: str
    number: int
    raw: bytes


def _read(path: Path, *, current: bool, report: Report) -> list[_Line] | None:
    data = path.read_bytes()
    parts = data.split(b"\n")
    tail = parts.pop()  # empty when the file ends with a newline
    if tail:
        if current:
            report.warnings.append(
                f"{path.name}: the last line is unfinished ({len(tail)} bytes): a write was "
                "cut short, for example by a crash; the writer removes it, recorded, on its "
                "next start"
            )
        else:
            report.problems.append(
                Problem(f"{path.name} ends in an unfinished line", path.name, len(parts) + 1)
            )
            return None
    return [_Line(path.name, index + 1, raw) for index, raw in enumerate(parts)]


def _at(line: _Line, message: str, seq: int, *, last_good: int | None = None) -> Problem:
    """A problem at ``line``; by default the record before ``seq`` is the last good one."""
    return Problem(
        message, line.file, line.number, seq, seq - 1 if last_good is None else last_good
    )


def _first_seq(lines: list[_Line]) -> int:
    for line in lines:
        try:
            return int(json.loads(line.raw)["seq"])
        except (ValueError, KeyError, TypeError):
            break
    return 0


def _parse(raw: bytes) -> dict[str, Any] | None:
    try:
        record = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(record, dict) or set(record) != {"seq", "time", "kind", "data", "prev"}:
        return None
    if not isinstance(record["seq"], int) or not isinstance(record["data"], dict):
        return None
    if record["kind"] not in KINDS or not isinstance(record["prev"], str):
        return None
    return record


def _check_mac(expected: str, given: object) -> bool:
    return isinstance(given, str) and hmac.compare_digest(expected, given)


def verify(directory: Path, *, key: bytes | None = None, copy_dir: Path | None = None) -> Report:
    """Check every file in ``directory``; with ``key``, also every signature.

    The service may write while its log is read: then the head, read last, is ahead of what was
    read before. So where the two do not meet, everything is read again; what was really removed is
    missing every time.
    """
    for _ in range(LOOKS - 1):
        try:
            report = _verify(directory, key, copy_dir)
        except FileNotFoundError:
            pass  # rotated at this moment
        else:
            if not report.behind:
                return report
        time.sleep(PAUSE_SECONDS)
    return _verify(directory, key, copy_dir)


def _verify(directory: Path, key: bytes | None, copy_dir: Path | None) -> Report:
    report = Report()
    files = log_files(directory)
    if not files:
        report.problems.append(Problem(f"no audit log in {directory}"))
        return report
    read: list[list[_Line]] = []
    for path in files:
        lines = _read(path, current=path.name == CURRENT, report=report)
        if lines is None:
            return report
        read.append(lines)
    read.sort(key=_first_seq)  # by content, not by name
    report.files = [lines[0].file for lines in read if lines] or [p.name for p in files]
    hashes: dict[int, str] = {}
    expected_seq = 1
    prev = GENESIS
    wanted_id = key_id(key) if key is not None else None
    for lines in read:
        for line in lines:
            record = _parse(line.raw)
            if record is None:
                report.problems.append(_at(line, "this line is not an audit record", expected_seq))
                return _finish(report, directory, key, copy_dir, hashes)
            seq = record["seq"]
            if seq != expected_seq:
                if seq > expected_seq:
                    gone = (
                        f"seq {expected_seq}"
                        if seq == expected_seq + 1
                        else f"seq {expected_seq} to {seq - 1}"
                    )
                    message = f"{gone} missing: removed, or a file is missing"
                else:
                    message = f"seq {seq} out of place: records were moved or copied"
                report.problems.append(_at(line, message, expected_seq))
                return _finish(report, directory, key, copy_dir, hashes)
            if record["prev"] != prev:
                previous = expected_seq - 1
                message = (
                    "the first record does not start the chain: earlier records are missing"
                    if previous == 0
                    else f"seq {seq} does not follow seq {previous}: one of them was changed"
                )
                report.problems.append(_at(line, message, seq, last_good=expected_seq - 1))
                return _finish(report, directory, key, copy_dir, hashes)
            if record["kind"] == "checkpoint":
                report.checkpoints += 1
                if key is not None:
                    data = record["data"]
                    mac = checkpoint_mac(key, seq, record["prev"], str(record["time"]))
                    if data.get("mac") is None:
                        report.problems.append(_at(line, "this checkpoint is not signed", seq))
                        return _finish(report, directory, key, copy_dir, hashes)
                    if data.get("key_id") != wanted_id:
                        report.warnings.append(
                            f"checkpoint at seq {seq} was signed with another key "
                            f"({data.get('key_id')})"
                        )
                    elif not _check_mac(mac, data.get("mac")):
                        report.problems.append(
                            _at(line, "checkpoint signature does not match", seq)
                        )
                        return _finish(report, directory, key, copy_dir, hashes)
                    else:
                        report.checkpoints_verified += 1
                        report.signed_to = seq
                else:
                    report.signed_to = seq
            prev = line_hash(line.raw)
            hashes[seq] = prev
            report.records += 1
            report.last_seq = seq
            expected_seq += 1
    return _finish(report, directory, key, copy_dir, hashes)


def _load_head(path: Path) -> dict[str, Any] | None:
    try:
        head = json.loads(path.read_bytes())
    except (OSError, ValueError):
        return None
    if not isinstance(head, dict) or head.get("format") != HEAD_FORMAT:
        return None
    if not isinstance(head.get("seq"), int) or not isinstance(head.get("hash"), str):
        return None
    return head


def _head_signed(head: dict[str, Any], key: bytes | None, report: Report, name: str) -> bool:
    """False if the head's signature is wrong (a problem has been added)."""
    if key is None:
        return True
    if head.get("mac") is None:
        report.problems.append(Problem(f"{name} is not signed", file=name))
        return False
    if head.get("key_id") != key_id(key):
        # The writer signs it anew with every record, so its key is the one of today.
        words = f"{name} was signed with another key ({head.get('key_id')})"
        report.problems.append(Problem(words, file=name))
        return False
    expected = head_mac(key, head["seq"], head["hash"], str(head.get("file")), str(head["time"]))
    if not _check_mac(expected, head.get("mac")):
        report.problems.append(Problem(f"{name}: the signature does not match", file=name))
        return False
    return True


def _finish(
    report: Report,
    directory: Path,
    key: bytes | None,
    copy_dir: Path | None,
    hashes: dict[int, str],
) -> Report:
    if report.problems:
        return report
    if key is None:
        report.warnings.append("no key: signatures were not checked, only the chain")
    head_path = directory / HEAD
    head = _load_head(head_path) if head_path.exists() else None
    last = report.last_seq
    if head is None:
        report.behind = True  # it may just be replaced
        report.problems.append(
            Problem(
                f"{HEAD} is missing or unreadable: without it, records removed from the end "
                "cannot be detected",
                file=HEAD,
                last_good=last,
            )
        )
    elif _head_signed(head, key, report, HEAD):
        _compare(report, head, hashes, last, HEAD)
    if copy_dir is not None and not report.problems:
        copy = _load_head(copy_dir / HEAD)
        if copy is None:
            report.warnings.append(f"no checkpoint copy in {copy_dir}")
        elif _head_signed(copy, key, report, f"copy {HEAD}"):
            if copy["seq"] > last:
                report.behind = True
                report.problems.append(
                    Problem(
                        f"the checkpoint copy covers seq {copy['seq']}, but the log ends at seq "
                        f"{last}: records were removed and the head rolled back",
                        seq=last + 1,
                        last_good=last,
                    )
                )
            elif hashes.get(copy["seq"]) != copy["hash"]:
                report.problems.append(
                    Problem(
                        f"seq {copy['seq']} differs from the checkpoint copy: it was changed",
                        seq=copy["seq"],
                        last_good=copy["seq"] - 1,
                    )
                )
    return report


def _compare(
    report: Report, head: dict[str, Any], hashes: dict[int, str], last: int, name: str
) -> None:
    seq = head["seq"]
    report.behind = seq != last
    if seq > last:
        report.problems.append(
            Problem(
                f"the log ends at seq {last}, but {name} says seq {seq}: records were removed "
                "from the end",
                seq=last + 1,
                last_good=last,
            )
        )
    elif hashes.get(seq) != head["hash"]:
        report.problems.append(
            Problem(
                f"seq {seq} differs from {name}: it was changed",
                seq=seq,
                last_good=seq - 1,
            )
        )
    elif last > seq + 1 and report.signed_to > seq:
        report.warnings.append(
            f"{name} stops at seq {seq}, a checkpoint covers seq {report.signed_to}, and the log "
            f"goes on to seq {last}: {name} could not be replaced, as when a program holds it open"
        )
    elif last > seq + 1:
        report.problems.append(
            Problem(
                f"{last - seq} records after the head (seq {seq}); only one can be there after "
                "a crash",
                seq=seq + 2,
                last_good=seq + 1,
            )
        )
    elif last == seq + 1:
        report.warnings.append(
            f"the last record (seq {last}) is not in the head yet: a crash right after writing it"
        )
