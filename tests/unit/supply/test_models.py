# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Model files are read, never loaded. Every risky example is built in memory and stays there."""

import bz2
import gzip
import io
import json
import lzma
import pickle
import zipfile
import zlib
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from prohori.supply import models
from prohori.supply.findings import Level
from prohori.supply.models import ModelFileError, scan_model, scan_stream
from prohori.supply.pickles import risk, scan_pickle


class Call:
    """Pickled as a call: loading it would call ``function``. It is never loaded here."""

    def __init__(self, function: Callable[..., Any], *args: object) -> None:
        self.function, self.args = function, args

    def __reduce__(self) -> tuple[Callable[..., Any], tuple[object, ...]]:
        return self.function, self.args


def _kinds(data: bytes) -> tuple[str, set[str]]:
    kind, found = scan_stream(io.BytesIO(data), "m")
    return kind, {f.kind for f in found}


def _zip(**files: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in files.items():
            archive.writestr(name.replace("__", "/").replace("_dot_", "."), data)
    return out.getvalue()


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_every_protocol_is_read(protocol: int) -> None:
    good = pickle.dumps({"a": [1, 2.5, "x", (1, 2), None, b"y"], "b": OrderedDict(c=1)}, protocol)
    assert _kinds(good) == ("pickle", set())
    bad = pickle.dumps([good, Call(getattr, "x", "upper")], protocol)
    assert _kinds(bad)[1] == {"runs-code"}
    assert _kinds(pickle.dumps(Call(json.loads, "1"), protocol))[1] == {"unknown-code"}


def test_a_name_put_together_from_the_memo_is_found() -> None:
    # Both words are stored, dropped, and taken back out of the memo.
    hidden = b"\x80\x04\x8c\x08builtins\x94\x8c\x04eval\x940" + b"0h\x00h\x01\x93\x8c\x011\x85R."
    assert scan_pickle(io.BytesIO(hidden)).names == ["builtins.eval"]
    unreadable = b"\x80\x04]]\x93."  # two lists where the names should be
    assert _kinds(unreadable)[1] == {"hidden-name"}
    assert _kinds(b"\x80\x02\x82\x01.")[1] == {"hidden-name"}  # a registered number


def test_old_instructions() -> None:
    assert scan_pickle(io.BytesIO(b"(I1\nibuiltins\neval\n.")).names == ["builtins.eval"]
    assert scan_pickle(io.BytesIO(b"I1\n2\x86.")).complete  # DUP, then a pair


def test_a_broken_pickle_is_searched() -> None:
    call = pickle.dumps(Call(eval, "1"), 4)
    scan = scan_pickle(io.BytesIO(b"\x80\x04\xff" + call))
    assert (scan.complete, scan.names) == (False, ["builtins.eval"])
    old = scan_pickle(io.BytesIO(b"\x80\x04\xffcbuiltins\neval\n"))
    assert old.names == ["builtins.eval"]
    lost = b"\x80\x04\x8c\x08builtins\x94\xff" + b"h\x00\x8c\x04eval\x93" + b"h\x07h\x08\x93"
    scan = scan_pickle(io.BytesIO(lost))
    assert (scan.names, scan.unresolved) == (["builtins.eval"], 1)
    reasons = [f.reason for f in scan_stream(io.BytesIO(lost), "m")[1] if f.kind == "partly-read"]
    assert "could not be read" in reasons[0]


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("posix.system", "dangerous"),
        ("nt.system", "dangerous"),
        ("numpy.testing.utils.Popen", "dangerous"),
        ("sklearn.utils._x.Popen", "dangerous"),
        ("builtins.getattr", "dangerous"),
        ("numpy._core.multiarray._reconstruct", "harmless"),
        ("torch.FloatStorage", "harmless"),
        ("sklearn.tree._classes.DecisionTreeClassifier", "harmless"),
        ("sklearn.datasets._base.load_files", "unknown"),
        ("my_project.models.Net", "unknown"),
    ],
)
def test_names(name: str, expected: str) -> None:
    assert risk(name) == expected


def test_joblib_files_are_followed_past_their_arrays() -> None:
    joblib = pytest.importorskip("joblib")
    np = pytest.importorskip("numpy")
    parts = np.zeros(3, dtype=[("a", "f8"), ("b", "i4")])
    ordinary = {
        "x": np.arange(1000.0),
        "t": np.array(["ab", "c"]),
        "p": parts,
        "e": np.zeros((0, 3)),
    }
    for compress in (0, 3):
        out = io.BytesIO()
        joblib.dump(ordinary, out, compress=compress)
        assert _kinds(out.getvalue())[1] == set()
        out = io.BytesIO()  # the call hides in an array of objects, behind other data
        objects = np.array([Call(eval, "1"), 2], dtype=object)
        joblib.dump([np.arange(500.0), objects, "end"], out, compress=compress)
        assert _kinds(out.getvalue())[1] == {"runs-code"}


def test_an_array_that_is_not_described_plainly() -> None:
    wrapper = b"cjoblib.numpy_pickle\nNumpyArrayWrapper\n)\x81"
    dtype = b"cnumpy\ndtype\n(X\x02\x00\x00\x00%s\x89\x88tR"
    shape = b"X\x05\x00\x00\x00shape%s"
    for state in (
        b"N",
        b"}(" + shape % b"(K\x02t" + b"u",
        b"}(" + shape % b"N" + b"X\x05\x00\x00\x00dtype" + dtype % b"f8" + b"u",
        b"}(" + shape % b"(K\x02t" + b"X\x05\x00\x00\x00dtype" + dtype % b"V8" + b"u",
        b"}(" + shape % b"(K\x63t" + b"X\x05\x00\x00\x00dtype" + dtype % b"f8" + b"u",
    ):
        scan = scan_pickle(io.BytesIO(b"\x80\x02" + wrapper + state + b"b."))
        assert not scan.complete, state


def test_compressed_pickles(monkeypatch: pytest.MonkeyPatch) -> None:
    data = pickle.dumps([Call(eval, "1"), "x" * 100])
    for pack in (gzip.compress, bz2.compress, lzma.compress, zlib.compress):
        assert _kinds(pack(data)) == ("compressed pickle", {"runs-code"})
        assert _kinds(pack(data)[:20])[0] in ("unknown", "compressed unknown", "compressed pickle")
    monkeypatch.setattr(models, "MAX_UNPACKED", 50)
    assert "not-checked" in _kinds(gzip.compress(data))[1]


def test_numpy_files() -> None:
    np = pytest.importorskip("numpy")

    def saved(array: Any) -> bytes:
        out = io.BytesIO()
        np.save(out, array, allow_pickle=True)
        return out.getvalue()

    assert _kinds(saved(np.arange(5))) == ("NumPy array", set())
    objects = saved(np.array([Call(eval, "1")], dtype=object))
    assert _kinds(objects)[1] == {"runs-code"}
    assert _kinds(_zip(a_dot_npy=objects)) == ("archive", {"runs-code"})
    second = b"\x93NUMPY\x02\x00" + (4).to_bytes(4, "little") + b"'O'\n" + pickle.dumps(1)
    assert _kinds(second)[1] == set()
    assert _kinds(b"\x93NUMPY\x02\x00\xff\xff\xff\xff")[1] == {"broken"}


def test_archives(monkeypatch: pytest.MonkeyPatch) -> None:
    good, bad = pickle.dumps(OrderedDict(a=1)), pickle.dumps(Call(eval, "1"))
    assert _kinds(_zip(model__data_dot_pkl=good, model__data__0=b"1")) == ("PyTorch archive", set())
    assert _kinds(_zip(model__data_dot_pkl=bad))[1] == {"runs-code"}
    script = _zip(m__data_dot_pkl=good, m__code__net_dot_py=b"def f(): ...")
    assert _kinds(script)[1] == {"unknown-code"}
    layer = json.dumps({"config": {"layers": [{"class_name": "Lambda"}]}}).encode()
    keras = _zip(config_dot_json=layer, metadata_dot_json=b"{}")
    assert _kinds(keras) == ("Keras archive", {"runs-code"})
    assert _kinds(_zip(config_dot_json=b"{}", metadata_dot_json=b"{}"))[1] == set()
    assert _kinds(_zip(config_dot_json=b"{", metadata_dot_json=b"{}"))[1] == {"broken"}
    schema = {"__module__": "os", "__class__": "system", "content": [{"x": 1}]}
    assert _kinds(_zip(schema_dot_json=json.dumps(schema).encode()))[1] == {"runs-code"}
    assert _kinds(_zip(schema_dot_json=b"?"))[1] == {"broken"}
    assert _kinds(_zip(a=b"1")[:30])[1] == {"broken"}
    monkeypatch.setattr(models, "MAX_UNPACKED", 10)
    assert "not-checked" in _kinds(_zip(m__data_dot_pkl=good))[1]
    monkeypatch.setattr(models, "MAX_MEMBERS", 0)
    assert _kinds(_zip(a=b"1"))[1] == {"broken"}


def _tensors(header: object, body: bytes = b"\0" * 12) -> bytes:
    text = json.dumps(header).encode()
    return len(text).to_bytes(8, "little") + text + body


def test_safetensors() -> None:
    one = {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}
    two = {"dtype": "U8", "shape": [2, 2], "data_offsets": [8, 12]}
    whole = {"__metadata__": {"format": "pt"}, "b": two, "a": one}
    assert _kinds(_tensors(whole)) == ("safetensors", set())
    for wrong in (
        {"a": one},  # four bytes nobody describes
        {"a": one, "b": {**two, "data_offsets": [4, 8]}},
        {"a": {**one, "dtype": "PY"}, "b": two},
        {"a": {**one, "shape": [-2]}, "b": two},
        {"a": 5},
    ):
        assert _kinds(_tensors(wrong))[1] == {"broken"}, wrong
    assert _kinds((2**40).to_bytes(8, "little") + b"{}")[1] == {"broken"}
    assert _kinds((3).to_bytes(8, "little") + b"{x}")[1] == {"broken"}


def test_kinds_that_are_not_read() -> None:
    assert _kinds(b"GGUF\3\0\0\0") == ("GGUF", {"not-checked"})
    assert _kinds(b"\x89HDF\r\n") == ("HDF5", {"not-checked"})
    assert _kinds(b"hello") == ("unknown", {"not-checked"})
    assert _kinds(b"") == ("unknown", {"not-checked"})


def test_a_long_list_of_names_is_cut() -> None:
    lines = b"".join(b"cmine\nThing%d\n" % n for n in range(15))
    (found,) = scan_stream(io.BytesIO(b"\x80\x02(" + lines + b"t."), "m")[1]
    assert (found.level, "and 5 more" in found.reason) == (Level.MEDIUM, True)


def test_a_file_on_disk(tmp_path: Path) -> None:
    file = tmp_path / "m.pkl"
    file.write_bytes(pickle.dumps([1, 2]))
    report = scan_model(file)
    assert (report.kind, report.unsafe, len(report.sha256)) == ("pickle", False, 64)
    with pytest.raises(ModelFileError, match=r"cannot read none\.pkl"):
        scan_model(tmp_path / "none.pkl")
