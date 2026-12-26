# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""One setting changed in a file's text (step 89b): everything else stays byte for byte."""

import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from prohori.endpoint.agents import read, textedit
from prohori.endpoint.agents.textedit import EditError, back, drop, insert, replace, set_line

JSONC = """// "approve": true is what I had before
{
  "approve": true, // for now
  /* "approve": true */
  "other": { "approve" : /* here */ true, "list": [
      "Bash", // any
      "Read",
      "Bash(*)"
  ], "flat": ["Bash", "Read"], "one": ["Bash"] },
}
"""
TOML = """approval_policy = "never" # approval_policy = "never"
[profiles.quick]
approval_policy = 'never'
[mcp_servers."my server"]
args = ["-y", "server"]
"""
YAML = "# yes-always: true\nyes-always: yes  # quick\nmodel: x\nmcpServers:\n  - args: [-y, tool]\n"


def lines_changed(before: str, after: str) -> list[int]:
    pairs = zip(before.split("\n"), after.split("\n"), strict=True)
    return [n for n, (a, b) in enumerate(pairs) if a != b]


@pytest.mark.parametrize(
    ("text", "fmt", "pointer", "old", "new", "line"),
    [
        (JSONC, "jsonc", ["approve"], True, False, 2),
        (JSONC, "jsonc", ["other", "approve"], True, False, 4),
        (TOML, "toml", ["approval_policy"], "never", "on-request", 0),
        (TOML, "toml", ["profiles", "quick", "approval_policy"], "never", "on-request", 2),
        (TOML, "toml", ["mcp_servers", "my server", "args", 1], "server", "server@1.2.3", 4),
        (YAML, "yaml", ["yes-always"], True, False, 1),
        (YAML, "yaml", ["mcpServers", 0, "args", 1], "tool", "tool==1.2", 4),
    ],
)
def test_only_the_one_value_changes(
    text: str, fmt: str, pointer: list[Any], old: object, new: object, line: int
) -> None:
    changed = replace(text, fmt, pointer, old, new)
    assert lines_changed(text, changed) == [line]
    assert textedit.value_at(changed, fmt, pointer) == new
    if text is not YAML:  # "yes" comes back as "true"
        assert replace(changed, fmt, pointer, new, old) == text


def test_entries_leave_a_list_and_come_back() -> None:
    lists = ["other", "list"], ["other", "flat"], ["other", "one"]
    text = JSONC
    for pointer in lists:
        text = drop(text, "jsonc", pointer, "Bash")
    text = drop(text, "jsonc", ["other", "list"], "Bash(*)")
    data = read.parse(text, "jsonc")["other"]
    assert (data["list"], data["flat"], data["one"]) == (["Read"], ["Read"], [])
    assert text.count("//") == JSONC.count("//")  # no comment is lost
    for pointer in lists:
        text = insert(text, "jsonc", pointer, "Bash")
        assert textedit.value_at(text, "jsonc", pointer)[0] == "Bash"


def test_what_is_not_there_or_changed_is_refused() -> None:
    with pytest.raises(EditError, match="changed since"):
        replace(JSONC, "jsonc", ["approve"], False, True)
    with pytest.raises(EditError, match="no longer there"):
        replace(JSONC, "jsonc", ["other", "gone"], True, False)
    with pytest.raises(EditError, match="no longer in"):
        drop(JSONC, "jsonc", ["other", "list"], "Write")
    with pytest.raises(EditError, match="no list"):
        insert(JSONC, "jsonc", ["approve"], "Bash")
    with pytest.raises(EditError, match="not valid"):
        replace("{", "jsonc", ["a"], 1, 2)
    odd = '{"\\u0061pprove": tru\\u0065}'.replace("tru\\u0065", "true")
    with pytest.raises(EditError, match="by hand"):  # the name is written in another way
        replace(odd, "jsonc", ["approve"], True, False)


_NAMES = st.sampled_from(["a", "b", "a.b", 'q"', "ü", "true"])
_VALUES = st.sampled_from([True, False, "x", "true", "a", 'say "x"', "ü"])
_DOCS = st.dictionaries(
    _NAMES,
    st.one_of(_VALUES, st.lists(_VALUES, max_size=3), st.dictionaries(_NAMES, _VALUES, max_size=3)),
    min_size=1,
    max_size=4,
)


@settings(max_examples=200, deadline=None)
@given(_DOCS, st.data(), st.sampled_from([None, 2]))
def test_any_value_in_any_document(doc: dict[str, Any], data: st.DataObject, indent: int) -> None:
    places: list[list[Any]] = []
    for key, value in doc.items():
        if isinstance(value, dict):
            places += [[key, k] for k in value]
        elif isinstance(value, list):
            places += [[key, n] for n in range(len(value))]
        else:
            places.append([key])
    if not places:
        return
    pointer = data.draw(st.sampled_from(places))
    text = json.dumps(doc, indent=indent)
    old = textedit.value_at(text, "jsonc", pointer)
    changed = replace(text, "jsonc", pointer, old, "new")
    assert textedit.value_at(changed, "jsonc", pointer) == "new"
    rest = json.loads(changed)
    node = rest
    for key in pointer[:-1]:
        node = node[key]
    node[pointer[-1]] = old
    assert rest == doc


@pytest.mark.parametrize("text", ["", "a=1", "a=1\n", "; note\r\na=1\r\n", "[x]\nname = 0\n"])
@pytest.mark.parametrize("section", ["", "global"])
def test_a_line_is_set_and_taken_back(text: str, section: str) -> None:
    after, taken, put = set_line(text, "name", "7", section)
    assert taken == ""
    assert back(after, taken, put) == text
    assert "name" in after
    with pytest.raises(EditError, match="changed after"):
        back(after.replace("7", "8"), taken, put)


def test_a_line_that_is_there_is_replaced() -> None:
    text = "[global]\r\nName: 1\r\nb = 2\r\n[install]\r\nname = 3\r\n"
    after, taken, put = set_line(text, "name", "7", "global")
    assert after == text.replace("Name: 1", "name = 7")
    assert back(after, taken, put) == text


def test_a_comment_that_reads_the_same_is_left_alone() -> None:
    text = "# audit=false\nmyaudit=false\naudit=false\n"
    after, taken, put = set_line(text, "audit", "true")
    assert after == "# audit=false\nmyaudit=false\naudit=true\n"
    assert (taken, put) == ("audit=false\n", "audit=true\n")
