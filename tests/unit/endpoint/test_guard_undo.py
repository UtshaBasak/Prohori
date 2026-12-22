# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Rolling back a whole agent session (step 54b): round trips through both hooks on temporary
folders and a temporary git repository, with registry items on :class:`FakeRegistry`. What anyone
else changed is never overwritten."""

import shutil
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import AuditLog, MemoryKeyStore, read_records, verify
from prohori.endpoint.guard import gitstate, record, sessions, undo
from prohori.endpoint.guard.model import Decision, Verdict
from prohori.endpoint.guard.registry import ENVIRONMENT_KEYS, REG_SZ, FakeRegistry, Value
from prohori.endpoint.guard.sessionlog import Row
from prohori.endpoint.guard.settings import GuardSettings
from prohori.endpoint.guard.snapshot import Outcome
from prohori.endpoint.guard.staging import Store
from tests.unit.endpoint.test_guard_sessions import GIT, SESSION, Rig, _git

KEY = MemoryKeyStore(b"k" * 32)
needs_git = pytest.mark.skipif(GIT is None, reason="git is not installed")


class Agent(Rig):
    """An agent at work in ``shop``, and the rollback of what it did."""

    def __init__(self, root: Path, registry: FakeRegistry | None = None) -> None:
        super().__init__(root, registry)
        self.staging = Store(root / "state")

    def path(self, name: str) -> Path:
        return self.project / name

    def write(self, name: str, text: str) -> None:
        call = self.before("Write", file_path=str(self.path(name)), content=text)
        self.path(name).write_bytes(text.encode())
        self.after(call)

    def shell(self, command: str, work: Callable[[], object], *, seen: bool = True) -> None:
        call = self.before("Bash", command=command)
        work()
        if seen:
            self.after(call)

    def stage(self, name: str) -> str:
        """A delete the user allowed, which goes to the staging folder."""
        call = {"tool": "Bash", "verdict": "ask", "command": f"rm -r {name}", "staged": 1}
        self.calls += 1
        self.log.record(SESSION, f"toolu_{self.calls}", call, keep_days=14)
        staged = self.staging.stage([str(self.path(name))], recursive=True, session=SESSION)
        self.log.finish(SESSION, f"toolu_{self.calls}", "ran", {})
        return staged.id

    def told(self) -> sessions.Session:
        (found,) = sessions.build(self.log.rows(), self.store.snapshots(), self.staging.stagings())
        return found

    def plan(self) -> undo.Plan:
        return undo.plan(self.told(), self.store, self.staging.stagings())

    def undo(self) -> undo.Result:
        return undo.apply(self.plan(), self.store, self.staging)

    def tree(self) -> dict[str, str | None]:
        """Every file and folder in the project, outside ``.git``."""
        found: dict[str, str | None] = {}
        for path in sorted(self.project.rglob("*")):
            name = path.relative_to(self.project).as_posix()
            if not name.startswith(".git"):
                found[name] = None if path.is_dir() else path.read_bytes().decode()
        return found


@pytest.fixture
def agent(tmp_path: Path) -> Agent:
    made = Agent(tmp_path)
    made.path("app.py").write_bytes(b"one\n")
    made.path("notes.txt").write_bytes(b"notes\n")
    return made


def test_a_whole_session_goes_back_and_that_can_be_undone(agent: Agent) -> None:
    start = agent.tree()
    agent.write("app.py", "two\n")
    agent.write("new.py", "new\n")
    agent.write("app.py", "three\n")
    agent.shell("rm notes.txt", agent.path("notes.txt").unlink)
    end = agent.tree()
    assert agent.tree() != start

    assert {o.words for o in agent.plan().ops} == {"put back", "remove (the session created it)"}
    assert agent.tree() == end  # the plan changes nothing
    done = agent.undo()
    assert done.complete
    assert agent.tree() == start
    assert done.undo is not None
    assert agent.told().steps[-1].outcome == sessions.ROLLED_BACK
    assert sessions.step_line(agent.told().steps[-1], "") == "the session was rolled back"

    again = agent.plan()  # nothing is left to do
    assert (again.empty, again.left, again.already) == (True, [], 3)
    agent.store.rollback(done.undo.id)
    assert agent.tree() == end
    assert agent.undo().complete  # and it can be rolled back once more
    assert agent.tree() == start


def test_your_edit_after_the_session_is_left(agent: Agent) -> None:
    agent.write("app.py", "two\n")
    agent.write("notes.txt", "agent\n")
    agent.path("app.py").write_bytes(b"mine\n")
    done = agent.undo()
    assert agent.tree() == {"app.py": "mine\n", "notes.txt": "notes\n"}
    (left,) = agent.plan().left
    assert (Path(left.target).name, left.why) == ("app.py", undo.CHANGED)
    assert done.complete  # what was planned; the caller reports what was left


def test_your_edit_between_two_agent_edits_is_left(agent: Agent) -> None:
    agent.write("app.py", "two\n")
    agent.path("app.py").write_bytes(b"mine\n")
    agent.write("app.py", "mine and theirs\n")
    todo = agent.plan()
    assert todo.empty
    assert [x.why for x in todo.left] == [undo.CHANGED]


def test_a_command_with_no_known_result_is_left_unless_it_is_gone(agent: Agent) -> None:
    agent.shell("echo x > app.py", lambda: agent.path("app.py").write_bytes(b"x\n"), seen=False)
    agent.shell("rm notes.txt", agent.path("notes.txt").unlink, seen=False)
    todo = agent.plan()
    assert [Path(o.target).name for o in todo.ops] == ["notes.txt"]
    assert [x.why for x in todo.left] == [undo.UNKNOWN]


def test_a_write_known_from_its_input_goes_back_without_the_second_hook(agent: Agent) -> None:
    agent.before("Write", file_path=str(agent.path("app.py")), content="two\n")
    agent.path("app.py").write_bytes(b"two\n")
    agent.before("Write", file_path=str(agent.path("notes.txt")), content="declined\n")
    assert agent.undo().complete
    assert agent.tree() == {"app.py": "one\n", "notes.txt": "notes\n"}


def test_refused_calls_play_no_part(agent: Agent) -> None:
    agent.before("Bash", mode="bypassPermissions", command="git push origin main > app.py")
    agent.path("app.py").write_bytes(b"mine\n")
    assert agent.plan().left == []


def test_folders_are_followed_file_by_file(agent: Agent) -> None:
    lib = agent.path("lib")
    (lib / "deep").mkdir(parents=True)
    (lib / "empty").mkdir()
    (lib / "a.py").write_bytes(b"a\n")
    (lib / "deep" / "b.py").write_bytes(b"b\n")
    start = agent.tree()
    agent.write("lib/a.py", "changed\n")
    agent.shell("rm -r lib", lambda: shutil.rmtree(lib))
    assert agent.undo().complete
    assert agent.tree() == start


def test_a_deleted_empty_folder_is_made_again(agent: Agent) -> None:
    agent.path("empty").mkdir()
    agent.shell("rm -r empty", agent.path("empty").rmdir)
    assert agent.plan().bare == [str(agent.path("empty"))]
    agent.undo()
    assert agent.path("empty").is_dir()


def test_a_folder_the_session_made_goes_and_your_file_in_it_stays(agent: Agent) -> None:
    source = agent.path("src")
    source.mkdir()
    (source / "x.py").write_bytes(b"x\n")
    for name in ("copy", "other"):
        target = agent.path(name)
        agent.shell(f"cp -r src {name}", lambda to=target: shutil.copytree(source, to))  # type: ignore[misc]
    agent.path("other/mine.txt").write_bytes(b"mine\n")
    agent.undo()
    left = agent.tree()
    assert "copy" not in left
    assert (left["other/mine.txt"], "other/x.py" in left) == ("mine\n", False)


# ---------------------------------------------------------------- staged deletes


def test_an_edit_and_then_a_staged_delete(agent: Agent) -> None:
    lib = agent.path("lib")
    lib.mkdir()
    (lib / "a.py").write_bytes(b"a\n")
    (lib / "b.py").write_bytes(b"b\n")
    start = agent.tree()
    agent.write("lib/a.py", "changed\n")
    agent.stage("lib")
    todo = agent.plan()
    assert ([m.target for m in todo.moves], len(todo.ops)) == ([str(lib)], 1)
    done = agent.undo()
    assert done.complete
    assert agent.tree() == start
    # The agent's own version of the file is kept too.
    assert done.undo is not None
    agent.store.rollback(done.undo.id)
    assert (lib / "a.py").read_bytes() == b"changed\n"


def test_a_staged_folder_made_again_since_is_left(agent: Agent) -> None:
    agent.path("lib").mkdir()
    agent.path("lib/a.py").write_bytes(b"a\n")
    staged = agent.stage("lib")
    agent.path("lib").mkdir()
    agent.path("lib/mine.py").write_bytes(b"mine\n")
    todo = agent.plan()
    assert todo.empty
    assert f"prohori guard restore {staged}" in todo.left[0].why


def test_a_staged_file_written_again_goes_back_from_staging(agent: Agent) -> None:
    agent.stage("notes.txt")
    agent.write("notes.txt", "agent\n")
    done = agent.undo()
    assert [o.detail for o in done.outcomes] == ["from its staged copy"]
    assert agent.tree()["notes.txt"] == "notes\n"


def test_nested_and_repeated_stagings(agent: Agent) -> None:
    for name in ("lib/in/x", "lib/y"):
        agent.path(name).parent.mkdir(parents=True, exist_ok=True)
        agent.path(name).write_bytes(name.encode())
    start = agent.tree()
    agent.stage("lib/in")
    agent.stage("lib")
    agent.path("lib").mkdir()
    agent.write("lib/later", "z")
    agent.stage("lib")
    todo = agent.plan()
    assert len(todo.moves) == 2
    assert any("a later copy stays staged" in text for text in todo.by_hand)
    assert agent.undo().complete
    assert agent.tree() == start


def test_restored_and_purged_stagings(agent: Agent) -> None:
    agent.write("app.py", "two\n")
    agent.staging.restore(agent.stage("app.py"))  # you brought it back yourself
    agent.staging.purge(agent.stage("notes.txt"))
    todo = agent.plan()
    assert [Path(o.target).name for o in todo.ops] == ["app.py"]
    assert [x.why for x in todo.left] == [undo.PURGED]


# ---------------------------------------------------------------- copies that are gone


def test_a_pruned_start_is_not_passed_off_as_the_start(agent: Agent) -> None:
    agent.write("app.py", "two\n")
    agent.write("app.py", "three\n")
    first = min(agent.store.snapshots(), key=lambda s: s.created)
    shutil.rmtree(agent.store.folder(first.id))
    todo = agent.plan()
    assert todo.empty
    assert [x.why for x in todo.left] == [undo.PRUNED]


def test_a_file_in_a_folder_whose_copy_is_gone(agent: Agent) -> None:
    agent.path("lib").mkdir()
    agent.path("lib/a").write_bytes(b"a")
    agent.shell("rm -r lib", lambda: shutil.rmtree(agent.path("lib")))
    first = agent.store.snapshots()[0]
    agent.path("lib").mkdir()
    agent.write("lib/a", "b")
    shutil.rmtree(agent.store.folder(first.id))
    todo = agent.plan()
    assert todo.empty
    assert {Path(x.target).name for x in todo.left} == {"lib", "a"}


def test_a_damaged_copy_changes_nothing(agent: Agent) -> None:
    agent.write("app.py", "two\n")
    (snapshot,) = agent.store.snapshots()
    blob = agent.store.folder(snapshot.id) / "blobs" / snapshot.items[0].data["sha256"]
    blob.write_bytes(b"not it")
    done = agent.undo()
    assert [o.result for o in done.outcomes] == ["failed"]
    assert agent.tree()["app.py"] == "two\n"


def test_a_change_between_the_plan_and_the_rollback_is_left(agent: Agent) -> None:
    agent.write("app.py", "two\n")
    todo = agent.plan()
    agent.path("app.py").write_bytes(b"just now\n")
    done = undo.apply(todo, agent.store, agent.staging)
    assert [o.result for o in done.outcomes] == ["conflict"]
    assert agent.tree()["app.py"] == "just now\n"


def test_nothing_is_overwritten_when_no_copy_can_be_made(
    agent: Agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent.write("app.py", "two\n")
    todo = agent.plan()

    def full(*_args: object, **_more: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(agent.store, "take", full)
    with pytest.raises(undo.UndoError, match="disk full"):
        undo.apply(todo, agent.store, agent.staging)
    assert agent.tree()["app.py"] == "two\n"


# ---------------------------------------------------------------- git, registry, environment


@pytest.fixture
def repo(agent: Agent) -> Agent:
    _git(agent.project, "init", "-b", "main")
    _git(agent.project, "add", ".")
    _git(agent.project, "commit", "-m", "start")
    return agent


def _commit(agent: Agent, message: str) -> None:
    agent.shell(f"git commit -am {message}", lambda: _git(agent.project, "commit", "-am", message))


@needs_git
def test_commits_and_branches_go_back_and_remote_refs_stay(repo: Agent) -> None:
    head = _git(repo.project, "rev-parse", "HEAD")
    repo.write("app.py", "two\n")
    _commit(repo, "two")
    repo.shell("git branch topic", lambda: _git(repo.project, "branch", "topic"))
    _git(repo.project, "update-ref", "refs/remotes/origin/main", "HEAD")  # a background fetch
    assert repo.undo().complete
    assert _git(repo.project, "rev-parse", "HEAD") == head
    assert _git(repo.project, "status", "--porcelain") == ""
    refs = _git(repo.project, "for-each-ref", "--format=%(refname)").split()
    assert refs == ["refs/heads/main", "refs/remotes/origin/main"]


@needs_git
@pytest.mark.parametrize(
    "mine", [("commit", "--allow-empty", "-m", "mine"), ("branch", "mine"), ("rm", "notes.txt")]
)
def test_your_own_git_work_afterwards_is_left(repo: Agent, mine: tuple[str, ...]) -> None:
    repo.write("app.py", "two\n")
    _commit(repo, "two")
    _git(repo.project, *mine)
    before = _git(repo.project, "for-each-ref")
    todo = repo.plan()
    assert [(x.kind, x.why) for x in todo.left] == [("git", undo.CHANGED)]
    repo.undo()
    assert _git(repo.project, "for-each-ref") == before
    assert repo.path("app.py").read_bytes() == b"one\n"  # the file itself could go back


@needs_git
def test_stashed_work_is_never_dropped(repo: Agent) -> None:
    repo.path("app.py").write_bytes(b"my unfinished work\n")
    repo.shell("git stash", lambda: _git(repo.project, "stash"))
    todo = repo.plan()
    assert [x.why for x in todo.left] == [undo.STASHED]
    assert any("`git stash` may have rewritten files" in text for text in todo.by_hand)
    repo.undo()
    assert "refs/stash" in _git(repo.project, "for-each-ref")


def test_registry_and_environment(tmp_path: Path) -> None:
    registry = FakeRegistry()
    key = "HKEY_CURRENT_USER\\Software\\Shop"
    registry.create_key(key)
    registry.set_value(key, "Mode", Value(REG_SZ, "a"))
    agent = Agent(tmp_path, registry)
    agent.shell(
        "reg add 'HKCU\\Software\\Shop' /v Mode /d b /f",
        lambda: registry.set_value(key, "Mode", Value(REG_SZ, "b")),
    )
    environment = ENVIRONMENT_KEYS["user"]
    registry.create_key(environment)
    agent.shell("setx SHOP 1", lambda: registry.set_value(environment, "SHOP", Value(REG_SZ, "1")))
    assert {o.kind for o in agent.plan().ops} == {"registry", "environment"}
    assert agent.undo().complete
    assert (registry.values(key) or {})["Mode"].data == "a"
    assert "SHOP" not in (registry.values(environment) or {})
    # Your own change to the key afterwards.
    agent.shell(
        "reg add 'HKCU\\Software\\Shop' /v Mode /d c /f",
        lambda: registry.set_value(key, "Mode", Value(REG_SZ, "c")),
    )
    registry.set_value(key, "Mine", Value(REG_SZ, "1"))
    assert [(x.kind, x.why) for x in agent.plan().left] == [("registry", undo.CHANGED)]


# ---------------------------------------------------------------- what stays to be done by hand


def test_what_cannot_be_undone_is_listed(agent: Agent) -> None:
    def ran(**data: Any) -> Row:
        return Row(SESSION, 1.0, {"tool": "Bash", "verdict": "ask", **data}, result="ran")

    rows = [ran(command="git push", checks=["outbound"]), ran(command="python build.py")]
    (session,) = sessions.build(rows)
    todo = undo.plan(session, agent.store, [])
    assert "`git push` sent something out; undo it where it went" in todo.by_hand
    assert any(text.startswith("2 other command(s) ran or") for text in todo.by_hand)
    assert todo.empty


def test_a_target_that_was_not_copied_is_left(agent: Agent) -> None:
    agent.path("node_modules").mkdir()
    agent.shell("rm -r node_modules", agent.path("node_modules").rmdir)
    (left,) = agent.plan().left
    assert left.why == "no copy was kept (tools rebuild this folder)"


def test_a_stand_in_session_is_refused(agent: Agent) -> None:
    (session,) = sessions.build([Row("cursor:unknown", 1.0, {"tool": "Bash", "command": "ls"})])
    with pytest.raises(undo.UndoError, match="gave no session id"):
        undo.plan(session, agent.store, [])


def test_the_audit_log_holds_the_rollback_and_verifies(agent: Agent, tmp_path: Path) -> None:
    agent.write("app.py", "two\n")
    done = agent.undo()
    said = record.build(
        session=SESSION,
        tool=sessions.ROLLBACK_TOOL,
        decision=Decision(Verdict.ALLOW, (), changes=True),
        cwd=str(agent.project),
        command=None,
        programs=[],
        snapshot=done.undo,
    )
    assert record.problem(said) is None
    (item,) = said["items"]
    assert item["before"] != item["after"]  # both hashes are there
    assert item["after"] is not None
    folder = tmp_path / "audit"
    with AuditLog(folder, keys=KEY, clock=lambda: datetime.now(UTC)) as log:
        log.append("agent", {**said, "user": "me", "pid": 1})
    (session,) = sessions.build(agent.log.rows(), agent.store.snapshots(), [], read_records(folder))
    last = session.steps[-1]
    assert (last.outcome, last.audit is not None) == (sessions.ROLLED_BACK, True)
    assert verify(folder, key=KEY.get()).ok


# ---------------------------------------------------------------- folders the session made


def test_a_folder_made_and_deleted_in_the_session_is_not_made_again(agent: Agent) -> None:
    start = agent.tree()
    agent.path("tmp").mkdir()
    agent.write("tmp/x", "x")
    agent.shell("rm -r tmp", lambda: shutil.rmtree(agent.path("tmp")))
    agent.shell("mkdir -p out/in", lambda: agent.path("out/in").mkdir(parents=True))
    agent.shell("rm -r out", lambda: shutil.rmtree(agent.path("out")))
    assert agent.plan().empty
    agent.undo()
    assert agent.tree() == start


def test_an_empty_folder_the_session_made_is_removed(agent: Agent) -> None:
    for name in ("empty", "used"):
        agent.shell(f"mkdir {name}", agent.path(name).mkdir)
    agent.path("used/mine.txt").write_bytes(b"mine\n")
    todo = agent.plan()
    assert todo.made == [str(agent.path("empty"))]
    assert not todo.empty
    done = agent.undo()
    assert [(o.kind, o.result) for o in done.outcomes] == [("folder", "restored")]
    assert "empty" not in agent.tree()
    assert "used/mine.txt" in agent.tree()


# ---------------------------------------------------------------- git, once more


@needs_git
def test_a_lost_git_copy_does_not_hold_up_the_files(repo: Agent) -> None:
    repo.shell("git branch topic", lambda: _git(repo.project, "branch", "topic"))
    (first,) = repo.store.snapshots()
    repo.write("app.py", "two\n")
    shutil.rmtree(repo.store.folder(first.id))
    todo = repo.plan()
    assert [Path(o.target).name for o in todo.ops] == ["app.py"]
    assert [x.kind for x in todo.left] == ["git"]


@needs_git
def test_the_first_commit_goes_back_with_its_index(agent: Agent) -> None:
    _git(agent.project, "init", "-b", "main")

    def commit() -> None:
        _git(agent.project, "add", ".")
        _git(agent.project, "commit", "-m", "first")

    agent.shell("git add . && git commit -m first", commit)
    done = agent.undo()
    assert done.complete, done.outcomes
    assert not (agent.project / ".git" / "index").exists()
    assert agent.plan().empty


@needs_git
def test_an_index_that_was_not_copied_leaves_the_repository(repo: Agent) -> None:
    repo.settings = GuardSettings(snapshot_file_bytes=10)
    repo.shell("git branch topic", lambda: _git(repo.project, "branch", "topic"))
    (left,) = repo.plan().left
    assert "larger than the snapshot limit" in left.why


@needs_git
def test_a_git_that_hangs_is_a_failure_and_the_way_back_is_kept(
    repo: Agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo.shell("git branch topic", lambda: _git(repo.project, "branch", "topic"))
    todo = repo.plan()

    def hangs(*_args: object) -> None:
        raise subprocess.TimeoutExpired("git", 30)

    monkeypatch.setattr(gitstate, "restore_state", hangs)
    done = undo.apply(todo, repo.store, repo.staging)
    assert [o.result for o in done.outcomes] == ["failed"]
    assert done.undo is not None


def test_a_target_that_did_not_come_back_is_not_called_restored(
    agent: Agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent.write("app.py", "two\n")
    todo = agent.plan()
    monkeypatch.setattr(
        agent.store, "restore_item", lambda _s, i: Outcome(i.target, i.kind, "restored")
    )
    assert [o.result for o in undo.apply(todo, agent.store, agent.staging).outcomes] == ["failed"]


def test_what_may_have_been_sent_is_listed_too(agent: Agent) -> None:
    ask = {"tool": "Bash", "verdict": "ask", "checks": ["outbound"]}
    rows = [
        Row("s", 0.0, {"tool": "Bash", "verdict": "allow", "command": "ls"}, result="ran"),
        Row("s", 1.0, {**ask, "command": "git push"}),
        Row("s", 2.0, {"tool": "Bash", "verdict": "allow", "command": "git checkout x"}),
        Row("s", 3.0, {**ask, "verdict": "deny", "command": "git push --force"}),
    ]
    (session,) = sessions.build(rows)
    by_hand = undo.plan(session, agent.store, []).by_hand
    assert "if you allowed it, `git push` sent something out; undo it where it went" in by_hand
    assert any(t.startswith("if it ran, `git checkout x` may have rewritten") for t in by_hand)
    assert any(t.startswith("3 other command(s) ran or may have run") for t in by_hand)
    assert not any("--force" in text for text in by_hand)


def test_a_failure_after_staged_deletes_went_back_says_so(
    agent: Agent, monkeypatch: pytest.MonkeyPatch
) -> None:
    agent.write("app.py", "two\n")
    agent.stage("notes.txt")
    todo = agent.plan()

    def full(*_args: object, **_more: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(agent.store, "take", full)
    with pytest.raises(undo.UndoError) as caught:
        undo.apply(todo, agent.store, agent.staging)
    assert [o.result for o in caught.value.done] == ["restored"]
