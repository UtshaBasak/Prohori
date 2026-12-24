# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Decoy files (step 64b); only in temporary folders."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import decoys as decoys_cli
from prohori.cli.app import app
from prohori.endpoint import decoys
from prohori.endpoint.decoys import NAMES, State
from prohori.endpoint.scenario import parse_scenario, run_scenario
from prohori.endpoint.sensors import sysmon

runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def test_place_list_and_remove_leave_the_folder_as_it_was(tmp_path: Path) -> None:
    mine = tmp_path / "letter.docx"
    mine.write_text("mine", encoding="utf-8")
    assert [p.name for p in decoys.place(tmp_path)] == list(NAMES)
    assert decoys.place(tmp_path) == []
    assert {d.state for d in decoys.look([tmp_path])} == {State.INTACT}
    removed, kept = decoys.remove(tmp_path)
    assert (len(removed), kept) == (2, [])
    assert [p.name for p in tmp_path.iterdir()] == ["letter.docx"]


def test_a_file_that_is_not_ours_is_never_replaced_or_removed(tmp_path: Path) -> None:
    taken = tmp_path / NAMES[0]
    taken.write_text("somebody's own", encoding="utf-8")
    assert [p.name for p in decoys.place(tmp_path)] == [NAMES[1]]
    removed, kept = decoys.remove(tmp_path)
    assert [p.name for p in removed] == [NAMES[1]]
    assert kept == [taken]
    assert taken.read_text(encoding="utf-8") == "somebody's own"


def test_a_changed_decoy_of_the_same_size_is_told(tmp_path: Path) -> None:
    decoys.place(tmp_path)
    path = tmp_path / NAMES[1]
    data = path.read_bytes()
    path.unlink()  # Windows does not open a hidden file for rewriting
    path.write_bytes(bytes(255 - b for b in data))
    states = {d.path.name: d.state for d in decoys.look([tmp_path])}
    assert states == {NAMES[0]: State.INTACT, NAMES[1]: State.CHANGED}


def test_a_failed_placing_leaves_no_draft(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: Path, target: Path) -> Path:
        raise PermissionError(13, "refused")

    monkeypatch.setattr(Path, "rename", refuse)
    with pytest.raises(PermissionError):
        decoys.place(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_the_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    option = ["--folder", str(tmp_path)]
    monkeypatch.setattr(decoys_cli, "on_windows", lambda: False)
    refused = runner.invoke(app, ["decoys", "place", *option])
    assert refused.exit_code == 2
    assert list(tmp_path.iterdir()) == []  # nobody would watch them there
    monkeypatch.setattr(decoys_cli, "on_windows", lambda: True)
    assert runner.invoke(app, ["decoys", "place", *option]).exit_code == 0
    listed = runner.invoke(app, ["decoys", "list", *option, "--output", "json"])
    assert listed.exit_code == 0, listed.output
    assert {d["state"] for d in json.loads(listed.stdout)["decoys"]} == {"intact"}
    (tmp_path / NAMES[0]).unlink()
    (tmp_path / NAMES[0]).write_text("x", encoding="utf-8")
    assert runner.invoke(app, ["decoys", "list", *option]).exit_code == 3
    done = runner.invoke(app, ["decoys", "remove", *option])
    assert done.exit_code == 0
    assert "kept, because it was changed" in done.output
    assert runner.invoke(app, ["decoys", "place", "--folder", str(tmp_path / "no")]).exit_code == 2


def test_sysmon_is_told_about_the_marker() -> None:
    text = Path(sysmon.__file__).with_name("sysmon-config.xml").read_text(encoding="utf-8")
    assert text.count(f">{decoys.MARKER}<") == 2  # created and deleted
    assert all(decoys.MARKER in name for name in NAMES)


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
