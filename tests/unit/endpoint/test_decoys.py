# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Decoy files (step 64b); only in temporary folders."""

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import decoys as decoys_cli
from prohori.cli.app import app
from prohori.endpoint import decoys
from prohori.endpoint.decoys import FIRST, NAMES, State
from prohori.endpoint.extensions.block import find_fix
from prohori.endpoint.scenario import parse_scenario, run_scenario
from prohori.endpoint.sensors import sysmon

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def test_place_list_and_remove_leave_the_folder_as_it_was(tmp_path: Path) -> None:
    mine = tmp_path / "letter.docx"
    mine.write_text("mine", encoding="utf-8")
    placed = [p.name for p in decoys.place(tmp_path)]
    assert placed[0] in FIRST
    assert placed[1:] == list(NAMES)
    in_order = [placed[0], NAMES[0], "letter.docx", NAMES[1]]
    assert sorted(in_order) == in_order
    assert decoys.place(tmp_path) == []
    assert {d.state for d in decoys.look([tmp_path])} == {State.INTACT}
    removed, kept = decoys.remove(tmp_path)
    assert (len(removed), kept) == (3, [])
    assert [p.name for p in tmp_path.iterdir()] == ["letter.docx"]


def test_a_file_that_is_not_ours_is_never_replaced_or_removed(tmp_path: Path) -> None:
    taken = [tmp_path / name for name in (*NAMES, *FIRST)]
    for path in taken:
        path.write_text("somebody's own", encoding="utf-8")
    assert decoys.place(tmp_path) == []
    removed, kept = decoys.remove(tmp_path)
    assert removed == []
    assert kept == taken[:2]
    assert {p.read_text(encoding="utf-8") for p in taken} == {"somebody's own"}


def test_a_changed_decoy_of_the_same_size_is_told(tmp_path: Path) -> None:
    first, _marked, path = decoys.place(tmp_path)
    data = path.read_bytes()
    path.unlink()  # Windows does not open a hidden file for rewriting
    path.write_bytes(bytes(255 - b for b in data))
    states = {d.path.name: d.state for d in decoys.look([tmp_path])}
    assert states == {first.name: State.INTACT, NAMES[0]: State.INTACT, NAMES[1]: State.CHANGED}
    first.unlink()
    assert [d.state for d in decoys.look([tmp_path])] == [
        State.MISSING,
        State.INTACT,
        State.CHANGED,
    ]


def test_false_passwords_lie_only_where_their_folder_is(tmp_path: Path) -> None:
    documents = tmp_path / "OneDrive" / "Documents"
    documents.mkdir(parents=True)
    (tmp_path / ".ssh").mkdir()
    paths = decoys.lures(tmp_path, documents)
    assert [p.name for p in paths] == ["Passwords old.txt", "id_rsa_old"]
    assert decoys.place_lures(paths) == paths
    assert decoys.place_lures(paths) == []
    assert {decoys.lure_state(p) for p in paths} == {State.INTACT}
    paths[0].unlink()
    paths[0].write_text("mine", encoding="utf-8")
    removed, kept = decoys.remove_lures(paths)
    assert (removed, kept) == ([paths[1]], [paths[0]])
    assert decoys.lure_state(paths[1]) is State.MISSING


def test_every_lure_looks_like_what_it_is_not() -> None:
    texts = [decoys.lure_content(place.rpartition("\\")[2]) for place, _needs in decoys.LURES]
    assert b"aws_secret_access_key" in texts[2]
    assert texts[1].startswith(b"-----BEGIN")
    assert texts[0].count(b"\r\n") == 3
    assert all(b"rohori" not in text for text in texts)


def test_the_service_finds_them_by_name_and_content(tmp_path: Path) -> None:
    documents = tmp_path / "Documents"
    documents.mkdir()
    placed = decoys.place(documents)
    lure = decoys.place_lures(decoys.lures(tmp_path, documents))[0]
    found = decoys.find(tmp_path, [documents, tmp_path / "none"])
    assert found == {
        **{str(p).casefold(): decoys.Kind.DECOY for p in placed},
        str(lure).casefold(): decoys.Kind.LURE,
    }


def test_a_failed_placing_leaves_no_draft(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_source: Path, _target: Path) -> None:
        raise PermissionError(13, "refused")

    monkeypatch.setattr(os, "rename", refuse)
    with pytest.raises(PermissionError):
        decoys.place(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_the_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    option = ["--folder", str(tmp_path)]
    monkeypatch.setattr(decoys_cli, "watched_here", lambda: False)
    refused = runner.invoke(app, ["decoys", "place", *option])
    assert refused.exit_code == 2
    assert list(tmp_path.iterdir()) == []  # nobody would watch them there
    monkeypatch.setattr(decoys_cli, "watched_here", lambda: True)
    monkeypatch.setattr(decoys_cli, "on_windows", lambda: True)
    assert runner.invoke(app, ["decoys", "place", *option]).exit_code == 0
    listed = runner.invoke(app, ["decoys", "list", *option, "--output", "json"])
    assert listed.exit_code == 0, listed.output
    assert {d["state"] for d in json.loads(listed.stdout)["decoys"]} == {"intact"}
    (tmp_path / NAMES[1]).unlink()
    (tmp_path / NAMES[1]).write_text("x", encoding="utf-8")
    assert runner.invoke(app, ["decoys", "list", *option]).exit_code == 3
    done = runner.invoke(app, ["decoys", "remove", *option])
    assert done.exit_code == 0
    assert "kept, because it was changed" in done.output
    assert runner.invoke(app, ["decoys", "place", "--folder", str(tmp_path / "no")]).exit_code == 2


def test_sysmon_is_told_about_the_marker() -> None:
    text = Path(sysmon.__file__).with_name("sysmon-config.xml").read_text(encoding="utf-8")
    assert text.count(f">{decoys.MARKER}<") == 2  # created and deleted
    assert all(decoys.MARKER in name for name in NAMES)
    assert all(decoys.MARKER not in name for name in FIRST)


def test_an_encryptor_is_frozen_at_the_first_decoy_and_ordinary_work_is_not() -> None:
    home = "C:\\Users\\me\\Documents\\"
    zipped = [
        {"at": 1 + n / 100, "do": "write_file", "path": f"{home}photo{n}.jpg", "by": "zip"}
        for n in range(150)
    ]
    document = {
        "name": "encryptor",
        "description": "A program rewrites a folder; an archive program fills one.",
        "policy": {
            "version": 1,
            "mode": "enforce",
            "playbooks": [
                {
                    "id": "ransomware",
                    "when": {"rule": "PRH-RANSOM-*"},
                    "do": ["suspend_process"],
                    "mode": "enforce",
                }
            ],
        },
        "steps": [
            {
                "at": 0,
                "do": "start_process",
                "name": "zip",
                "executable": "C:\\Program Files\\z.exe",
            },
            *zipped,
            {"at": 5, "do": "start_process", "name": "bad", "executable": "D:\\bad.exe"},
            {"at": 6, "do": "write_file", "path": f"{home}{NAMES[0]}.locked", "by": "bad"},
        ],
        "expect": {
            "alerts": ["PRH-RANSOM-002"],
            "decisions": [
                {"rule": "PRH-RANSOM-002", "outcome": "enforce", "actions": ["suspend_process"]}
            ],
        },
    }
    scenario, errors = parse_scenario(document)
    assert scenario is not None, errors
    assert run_scenario(scenario).problems() == []


def test_the_commands_for_the_whole_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Placed, watched, listed, renewed and removed; the service and the prompt are made up."""
    documents = tmp_path / "Documents"
    documents.mkdir()
    asked: list[bool] = []
    monkeypatch.setattr(decoys_cli, "on_windows", lambda: True)
    monkeypatch.setattr(decoys, "user_folders", lambda: [documents])
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(decoys_cli, "make_fix", lambda _fix, *, undo, **_rest: asked.append(undo))
    monkeypatch.setattr(decoys_cli, "_watched", lambda: bool(asked) and not asked[-1])
    placed = runner.invoke(app, ["decoys", "place", "--yes"])
    assert placed.exit_code == 0, placed.output
    assert "false passwords or keys" in placed.output
    assert asked == [False]
    assert len([p for p in documents.iterdir() if p.name != decoys.HIDDEN_NAMES]) == 4
    assert runner.invoke(app, ["decoys", "list"]).exit_code == 0
    assert runner.invoke(app, ["decoys", "refresh", "--yes"]).exit_code == 0
    assert asked == [False, True, False]
    assert runner.invoke(app, ["decoys", "remove", "--yes"]).exit_code == 0
    assert list(documents.iterdir()) == []
    runner.invoke(app, ["decoys", "place", "--no-watch"])
    assert asked == [False, True, False, True]


def test_the_watch_is_one_undoable_fix() -> None:
    fix = decoys.watch_fix()
    assert find_fix(decoys.FIX_ID) == fix
    marks = fix.settings[1]
    assert marks.matches(True)
    assert not marks.matches(None)  # no decoys: nothing to mark, so the fix is not made
    assert not marks.matches(False)
