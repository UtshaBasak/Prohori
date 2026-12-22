# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What a pickle would do when it is loaded, read without loading it (step 56b).

A pickle is a small program: it can name any Python function and call it. Its instructions are
read here one by one with :mod:`pickletools`, which runs nothing, and a model of the stack is kept
to see which names it asks for (``os.system``), also when the name is put together from the memo.
A name that cannot be read that way is a finding of its own.

joblib puts raw array data between the instructions; its size is worked out from what the pickle
says about the array, and it is skipped. Where the instructions cannot be followed, the rest is
searched for the bytes that name a function, and the result says that it was not read to the end.
"""

import math
import pickletools
import re
from dataclasses import dataclass, field
from typing import IO, Any

#: Names that ordinary model files use to rebuild numbers, tensors and simple containers.
HARMLESS = frozenset(
    {
        "_codecs.encode",
        "builtins.bytearray",
        "builtins.complex",
        "builtins.dict",
        "builtins.float",
        "builtins.frozenset",
        "builtins.int",
        "builtins.list",
        "builtins.object",
        "builtins.range",
        "builtins.set",
        "builtins.slice",
        "builtins.str",
        "builtins.tuple",
        "collections.Counter",
        "collections.OrderedDict",
        "collections.defaultdict",
        "copyreg._reconstructor",
        "datetime.date",
        "datetime.datetime",
        "datetime.timedelta",
        "decimal.Decimal",
        "functools.partial",  # the function it wraps is named too
        "joblib.numpy_pickle.NumpyArrayWrapper",
        "numpy.dtype",
        "numpy.ndarray",
        "numpy.random._pickle.__bit_generator_ctor",
        "numpy.random._pickle.__generator_ctor",
        "numpy.random._pickle.__randomstate_ctor",
        "numpy.random._generator.Generator",
        "numpy.random.mtrand.RandomState",
        "sklearn.utils.validation.check_array",
        "torch.Size",
        "torch._utils._rebuild_parameter",
        "torch._utils._rebuild_tensor",
        "torch._utils._rebuild_tensor_v2",
        "torch.device",
        "torch.serialization._get_layout",
    }
)
_HARMLESS_SHAPES = re.compile(
    r"numpy\.(?:_core|core)\.(?:multiarray\.(?:_reconstruct|scalar)|numeric\._frombuffer)"
    r"|numpy\.(?:bool_?|str_|bytes_|object_|void|datetime64|timedelta64|(?:u?int|float|complex)\d+)"
    r"|numpy\.random\._\w+\.(?:PCG64(?:DXSM)?|MT19937|Philox|SFC64)"
    r"|numpy\.random\.bit_generator\.(?:SeedSequence|__pyx_unpickle_SeedSequence)"
    r"|torch\.(?:\w+Storage|(?:u?int|float|bfloat|complex|q?u?int)\d+\w*|bool|double|long|half|short)"
    r"|torch\.storage\.(?:Typed|Untyped)Storage"
    # Classes (never functions) of the libraries themselves.
    r"|sklearn\.(?:\w+\.)+_?[A-Z]\w*|torch\.nn\.(?:\w+\.)+[A-Z]\w*|scipy\.sparse\.(?:\w+\.)+\w+_(?:matrix|array)"
)
#: Modules whose functions run programs, load code, reach the network or change files.
DANGEROUS_MODULES = frozenset(
    {
        "_posixsubprocess", "asyncio", "bdb", "code", "codeop", "commands", "concurrent",
        "cProfile", "cloudpickle", "ctypes", "dill", "distutils", "doctest", "ensurepip", "ftplib",
        "http", "imaplib", "importlib", "inspect", "io", "marshal", "multiprocessing", "nt", "os",
        "pathlib", "pdb", "pickle", "pip", "pkgutil", "platform", "popen2", "posix", "profile",
        "pty", "pydoc", "requests", "runpy", "setuptools", "shutil", "signal", "smtplib", "socket",
        "subprocess", "sys", "telnetlib", "tempfile", "threading", "timeit", "trace", "types",
        "urllib", "urllib2", "urllib3", "httpx", "venv", "webbrowser", "xmlrpc", "zipimport",
    }
)  # fmt: skip
#: Built-in and helper functions that reach any other function or run text as code.
DANGEROUS_NAMES = frozenset(
    {
        *(
            f"{module}.{name}"
            for module in ("builtins", "__builtin__")
            for name in (
                "__import__", "apply", "breakpoint", "compile", "delattr", "eval", "exec",
                "execfile", "getattr", "globals", "input", "locals", "open", "print",
                "setattr", "vars",
            )
        ),
        "functools.reduce",
        "operator.attrgetter",
        "operator.itemgetter",
        "operator.methodcaller",
        "numpy.load",
        "pandas.read_pickle",
        "pandas.io.pickle.read_pickle",
        "joblib.load",
        "torch.load",
        "torch.hub.load",
    }
)  # fmt: skip

#: The same functions, taken out of a module that happens to import them.
_DANGEROUS_ENDINGS = frozenset(
    {"Popen", "call", "check_call", "check_output", "eval", "exec", "getoutput", "popen", "spawn"}
    | {"system", "__import__", "getattr", "import_module", "run_path", "run_module"}
)

_UNKNOWN: Any = object()
_MARK: Any = object()
_STRINGS = frozenset(
    {"STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE"}
    | {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8"}
)
_GETS = frozenset({"GET", "BINGET", "LONG_BINGET"})
_PUTS = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
#: Instructions that call or fill in what was named.
_CALLS = frozenset({"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"})
#: The bytes that name a function: protocol 0-3 in one instruction; later two strings, written out
#: or taken from the memo, and then the instruction that joins them.
_WRITTEN = re.compile(rb"c([A-Za-z_][\w.]{0,100})\n([A-Za-z_][\w.]{0,100})\n")
_PART = rb"(?:\x8c.([A-Za-z_][\w.]{0,100})|h(.)|j(.{4}))\x94?"
_JOINED = re.compile(_PART + _PART + rb"\x93", re.DOTALL)
_CHUNK = 1024 * 1024
_OVERLAP = 512


@dataclass
class PickleScan:
    #: Every ``module.name`` it asks for, in order of first use.
    names: list[str] = field(default_factory=list)
    #: Names asked for in a way that cannot be read.
    unreadable: int = 0
    calls: int = 0
    #: Names in the part only searched that point to something unknown.
    unresolved: int = 0
    #: Read to the end (not the case for joblib files with arrays, or broken ones).
    complete: bool = True

    def add(self, module: object, name: object) -> None:
        if isinstance(module, str) and isinstance(name, str):
            full = f"{module}.{name}"
            if full not in self.names:
                self.names.append(full)
        else:
            self.unreadable += 1


def risk(name: str) -> str:
    """``harmless``, ``dangerous`` or ``unknown``."""
    parts = name.split(".")
    if name in DANGEROUS_NAMES or parts[0] in DANGEROUS_MODULES or parts[-1] in _DANGEROUS_ENDINGS:
        return "dangerous"
    # A name with dots in it reaches through a class or module to something else.
    if name in HARMLESS or _HARMLESS_SHAPES.fullmatch(name):
        return "harmless"
    return "unknown"


def scan_pickle(stream: IO[bytes]) -> PickleScan:
    """Read the pickle (or several, one after the other) in ``stream``."""
    found = PickleScan()
    while True:
        start = stream.tell()
        if not stream.read(1):
            return found
        stream.seek(start)
        memo: dict[int, Any] = {}
        try:
            _follow(stream, found, memo)
        except (ValueError, IndexError, KeyError, TypeError, OverflowError, RecursionError):
            found.complete = False
            stream.seek(start)
            _search(stream, found, memo)
            return found


def _follow(stream: IO[bytes], found: PickleScan, memo: dict[int, Any]) -> None:
    """One pickle, up to its STOP."""
    stack: list[Any] = []
    for opcode, value, _position in pickletools.genops(stream):
        name = opcode.name
        arg: Any = value
        found.calls += name in _CALLS
        if name in _PUTS:
            memo[int(arg)] = stack[-1]
        elif name == "MEMOIZE":
            memo[len(memo)] = stack[-1]
        elif name in _GETS:
            stack.append(memo.get(int(arg), _UNKNOWN))
        elif name == "MARK":
            stack.append(_MARK)
        elif name == "DUP":
            stack.append(stack[-1])
        elif name in ("GLOBAL", "INST"):
            module, _, attribute = str(arg).partition(" ")
            found.add(module, attribute)
            if name == "INST":
                _pop_mark(stack)
            stack.append(_Object(f"{module}.{attribute}"))
        elif name == "STACK_GLOBAL":
            attribute, module = stack.pop(), stack.pop()
            found.add(module, attribute)
            stack.append(_Object(f"{module}.{attribute}"))
        elif name in ("EXT1", "EXT2", "EXT4"):  # a number that stands for a registered name
            found.unreadable += 1
            stack.append(_UNKNOWN)
        elif name in ("REDUCE", "NEWOBJ"):
            args, function = stack.pop(), stack.pop()
            known = isinstance(function, _Object)
            stack.append(_Object(function.name, args) if known else _UNKNOWN)
        elif name == "BUILD":
            state = stack.pop()
            made = stack[-1]
            if isinstance(made, _Object):
                made.state = state
                if made.name == _ARRAY:
                    _skip_array(stream, state, found)
        elif not _plain(name, arg, stack):
            _generic(opcode, stack)


@dataclass
class _Object:
    """A name the pickle asked for, or what calling it with ``args`` would make."""

    name: str
    args: object = None
    state: object = None


_ARRAY = "joblib.numpy_pickle.NumpyArrayWrapper"
_NUMBERS = frozenset({"INT", "BININT", "BININT1", "BININT2", "LONG", "LONG1", "LONG4"})
_CONSTANTS = {"NONE": None, "NEWTRUE": True, "NEWFALSE": False, "EMPTY_TUPLE": ()}
_TUPLES = {"TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}


def _plain(name: str, arg: object, stack: list[Any]) -> bool:
    """Text, numbers, tuples and dictionaries, which describe an array; ``False`` for others."""
    if name in _STRINGS or name in _NUMBERS:
        stack.append(arg)
    elif name in _CONSTANTS:
        stack.append(_CONSTANTS[name])
    elif name in _TUPLES:
        size = _TUPLES[name]
        if len(stack) < size:
            raise IndexError(name)
        stack[-size:] = [tuple(stack[-size:])]
    elif name == "TUPLE":
        stack.append(tuple(_pop_mark(stack)))
    elif name == "EMPTY_DICT":
        stack.append({})
    elif name in ("SETITEM", "SETITEMS"):
        items = _pop_mark(stack) if name == "SETITEMS" else [stack.pop(-2), stack.pop()]
        if isinstance(stack[-1], dict):
            pairs = zip(items[::2], items[1::2], strict=True)
            stack[-1].update((k, v) for k, v in pairs if isinstance(k, str))
    else:
        return False
    return True


def _generic(opcode: Any, stack: list[Any]) -> None:  # noqa: ANN401 - pickletools
    needs = list(opcode.stack_before)
    if pickletools.markobject in needs:
        _pop_mark(stack)
        needs = needs[: needs.index(pickletools.markobject)]
    for _ in needs:
        stack.pop()
    stack.extend(_UNKNOWN for _ in opcode.stack_after)


def _skip_array(stream: IO[bytes], state: object, found: PickleScan) -> None:
    """Go past the array data that joblib writes after its description.

    Raises:
        ValueError: when its size is not clear.
    """
    if not isinstance(state, dict):
        raise ValueError("an array without a description")
    shape, dtype = state.get("shape"), state.get("dtype")
    kind, width = _kind(dtype)
    if not isinstance(shape, tuple) or not all(type(n) is int for n in shape):
        raise ValueError("an array without a shape")
    if kind == "O":  # an array of Python objects: a pickle of its own
        _follow(stream, found, {})
        return
    if state.get("numpy_array_alignment_bytes") is not None:
        padding = stream.read(1)
        stream.seek(padding[0], 1)
    size = math.prod(shape) * width
    if size < 0 or not _forward(stream, size):
        raise ValueError("an array longer than the file")


def _kind(dtype: object) -> tuple[str, int]:
    """A NumPy type's letter and its size in bytes; ``O`` when any part holds Python objects.

    Raises:
        ValueError: when the pickle does not say it plainly.
    """
    args = dtype.args if isinstance(dtype, _Object) and dtype.name == "numpy.dtype" else None
    match = (
        re.fullmatch(r"([?bBiufcmMSUOV])(\d*)", str(args[0])) if isinstance(args, tuple) else None
    )
    if match is None or not isinstance(dtype, _Object):
        raise ValueError("an array of an unknown kind")
    letter, size = match.group(1), int(match.group(2) or 1)
    if letter == "V":  # made of several named parts
        state = dtype.state
        parts = state[4] if isinstance(state, tuple) and len(state) > 4 else None
        if not isinstance(parts, dict) or not parts:
            raise ValueError("an array of an unknown kind")
        if any(_kind(part[0])[0] == "O" for part in parts.values()):
            return "O", size
    return letter, size * (4 if letter == "U" else 1)


def _forward(stream: IO[bytes], size: int) -> bool:
    here = stream.tell()
    end = stream.seek(0, 2)
    stream.seek(min(here + size, end))
    return here + size <= end


def _pop_mark(stack: list[Any]) -> list[Any]:
    """What was put on the stack since the last mark, which goes too."""
    items = []
    while (item := stack.pop()) is not _MARK:
        items.append(item)
    return items[::-1]


def _search(stream: IO[bytes], found: PickleScan, memo: dict[int, Any]) -> None:
    """Look for the bytes that name a function, without following the instructions."""
    before = b""
    while part := stream.read(_CHUNK):
        text = before + part
        for match in _WRITTEN.finditer(text):
            found.add(*(g.decode("ascii", "replace") for g in match.groups()))
        for match in _JOINED.finditer(text):
            words = match.groups()
            module, name = _word(words[:3], memo), _word(words[3:], memo)
            if isinstance(module, str) and isinstance(name, str):
                found.add(module, name)
            else:
                found.unresolved += 1
        before = text[-_OVERLAP:]


def _word(groups: tuple[bytes | None, ...], memo: dict[int, Any]) -> object:
    written, *places = groups
    if written is not None:
        return written.decode("ascii", "replace")
    place = next(p for p in places if p is not None)
    return memo.get(int.from_bytes(place, "little"))
