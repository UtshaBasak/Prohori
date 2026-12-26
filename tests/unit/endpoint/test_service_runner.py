# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""The service's main loop on FakeOS: what each Windows control means, one ``stop`` record on
every way out, sleep and wake, and one lock for calls from several threads."""

import threading
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from prohori.endpoint.audit import FileKeyStore, read_records, verify
from prohori.endpoint.os import FakeOS
from prohori.endpoint.sensors import SECURITY_CHANNEL, SYSMON_CHANNEL, BookmarkStore, SensorHub
from prohori.endpoint.service import Caller, Request, ServiceCore, runner
from prohori.endpoint.service.layout import Layout
from prohori.endpoint.service.runner import (
    PBT_APMRESUMEAUTOMATIC,
    PBT_APMRESUMESUSPEND,
    PBT_APMSUSPEND,
    SERVICE_CONTROL_POWEREVENT,
    SERVICE_CONTROL_PRESHUTDOWN,
    SERVICE_CONTROL_SHUTDOWN,
    SERVICE_CONTROL_STOP,
    Control,
    Sensors,
    ServiceRunner,
    builtin_rules,
    classify,
    open_core,
)
from tests.unit.endpoint.sensor_fakes import FakeSource, security_process

ADMIN = Caller(user="S-1-5-21-1-2-3-1001", elevated=True)
RULES = builtin_rules()


@pytest.mark.parametrize(
    ("control", "event", "expected"),
    [
        (SERVICE_CONTROL_STOP, 0, Control.STOP),
        (SERVICE_CONTROL_SHUTDOWN, 0, Control.SHUTDOWN),
        (SERVICE_CONTROL_PRESHUTDOWN, 0, Control.SHUTDOWN),
        (SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND, Control.SLEEP),
        (SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMEAUTOMATIC, Control.WAKE),
        # the second resume event (a user is present) would record a second wake
        (SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMESUSPEND, Control.IGNORE),
        (SERVICE_CONTROL_POWEREVENT, 10, Control.IGNORE),  # a power setting change
        (4, 0, Control.IGNORE),  # interrogate
        (128, 0, Control.IGNORE),  # a user-defined control
    ],
)
def test_classify(control: int, event: int, expected: Control) -> None:
    assert classify(control, event) is expected


class FakeServer:
    def __init__(self, fail: bool = False) -> None:
        self.fail = fail
        self.started = False
        self.stopped = False

    def start(self) -> None:
        if self.fail:
            msg = "pipe taken"
            raise RuntimeError(msg)
        self.started = True

    def stop(self) -> None:
        self.stopped = True


@pytest.fixture
def layout(tmp_path: Path) -> Layout:
    return Layout(install_dir=tmp_path / "install", data_dir=tmp_path / "data")


class Rig:
    def __init__(
        self,
        layout: Layout,
        server: FakeServer | None = None,
        *,
        open_sensors: Callable[[ServiceCore], Sensors] | None = None,
    ) -> None:
        self.layout = layout
        self.machine = FakeOS()
        self.server = server or FakeServer()
        self.runner = ServiceRunner(
            self._core,
            lambda _core: self.server,
            open_sensors=open_sensors,
            tick_seconds=0.005,
            poll_seconds=0.005,
        )
        self.thread: threading.Thread | None = None
        self.error: Exception | None = None

    def _core(self) -> ServiceCore:
        return open_core(self.machine, self.layout, rules=RULES, fsync=False)

    def _run(self) -> None:
        try:
            self.runner.run()
        except Exception as error:  # kept for the test to inspect
            self.error = error

    def start(self) -> None:
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        for _ in range(400):
            if self.server.started or self.error is not None:
                return
            threading.Event().wait(0.005)
        pytest.fail("the runner did not start")

    def join(self) -> None:
        assert self.thread is not None
        self.thread.join(timeout=10)
        assert not self.thread.is_alive()

    def heartbeats(self) -> list[dict[str, Any]]:
        return [r["data"] for r in read_records(self.layout.audit_dir) if r["kind"] == "heartbeat"]


def _layout_dirs(layout: Layout) -> None:
    layout.keys_dir.mkdir(parents=True)


@pytest.fixture
def rig(layout: Layout) -> Iterator[Rig]:
    _layout_dirs(layout)
    running = Rig(layout)
    yield running
    if running.thread is not None and running.thread.is_alive():
        running.runner.request_stop("test over")
        running.join()


def test_a_stop_from_windows_writes_one_stop_record(rig: Rig) -> None:
    rig.start()
    assert rig.runner.control(SERVICE_CONTROL_STOP) is Control.STOP
    rig.join()
    beats = rig.heartbeats()
    assert beats[0]["phase"] == "start"
    assert [b["phase"] for b in beats].count("stop") == 1
    assert beats[-1] == {"phase": "stop", "reason": "stopped by Windows or an administrator"}
    assert rig.server.stopped


def test_a_shutdown_and_a_preshutdown_are_recorded_as_shutdowns(rig: Rig) -> None:
    rig.start()
    rig.runner.control(SERVICE_CONTROL_PRESHUTDOWN)
    rig.runner.control(SERVICE_CONTROL_SHUTDOWN)  # both arrive; the first reason is kept
    rig.join()
    beats = rig.heartbeats()
    assert [b["phase"] for b in beats].count("stop") == 1
    assert beats[-1]["reason"] == "the PC is shutting down or restarting"


def test_a_stop_over_the_pipe_ends_the_loop_with_a_stop_record(rig: Rig) -> None:
    rig.start()
    assert rig.runner.core is not None
    answer = rig.runner.core.handle(Request(id="1", cmd="stop", args={}), ADMIN)
    assert answer.ok
    rig.join()
    assert rig.heartbeats()[-1]["reason"] == "stopped by an administrator over the pipe"


def test_sleep_and_wake_are_recorded_once(rig: Rig) -> None:
    rig.start()
    rig.runner.control(SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND)
    rig.runner.control(SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMEAUTOMATIC)
    rig.runner.control(SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMESUSPEND)
    rig.runner.control(SERVICE_CONTROL_STOP)
    rig.join()
    phases = [b["phase"] for b in rig.heartbeats()]
    assert phases.count("sleep") == 1
    assert phases.count("wake") == 1


def test_a_failing_server_still_writes_a_stop_record_and_closes_the_log(layout: Layout) -> None:
    _layout_dirs(layout)
    rig = Rig(layout, FakeServer(fail=True))
    rig.start()
    rig.join()
    assert isinstance(rig.error, RuntimeError)
    assert rig.heartbeats()[-1]["reason"] == "failed: RuntimeError"
    # the log was closed: a new writer can open the folder
    again = open_core(FakeOS(), layout, rules=RULES, fsync=False)
    assert again.gap is None  # a recorded failure is not a stop without notice
    again.audit.close()


def test_a_stop_before_the_loop_starts_is_honoured(layout: Layout) -> None:
    _layout_dirs(layout)
    rig = Rig(layout)
    rig.runner.control(SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND)  # no core yet: ignored
    rig.runner.control(SERVICE_CONTROL_STOP)
    rig.runner.run()
    assert [b["phase"] for b in rig.heartbeats()] == ["start", "stop"]


def test_a_restart_after_a_clean_stop_reports_no_gap(rig: Rig) -> None:
    rig.start()
    rig.runner.control(SERVICE_CONTROL_STOP)
    rig.join()
    rig.machine.advance(3600)
    core = open_core(rig.machine, rig.layout, rules=RULES, fsync=False)
    assert core.gap is None
    core.audit.close()


def test_the_log_is_signed_with_the_key_file(rig: Rig) -> None:
    rig.start()
    rig.runner.control(SERVICE_CONTROL_STOP)
    rig.join()
    assert rig.layout.key_file.is_file()
    key = FileKeyStore(rig.layout.key_file).get()
    report = verify(rig.layout.audit_dir, key=key, copy_dir=rig.layout.checkpoint_dir)
    assert report.ok, report.problems
    assert report.checkpoints_verified >= 1


def test_code_from_outside_the_install_folder_is_recorded(layout: Layout) -> None:
    _layout_dirs(layout)
    core = open_core(
        FakeOS(), layout, rules=RULES, fsync=False, outside_code=["C:\\Users\\me\\evil.py"]
    )
    core.audit.close()
    notes = [r["data"] for r in read_records(layout.audit_dir) if r["kind"] == "note"]
    assert notes[-1]["event"] == "code loaded from outside the install folder"
    assert notes[-1]["paths"] == ["C:\\Users\\me\\evil.py"]


def test_calls_from_many_threads_keep_the_log_intact(layout: Layout) -> None:
    _layout_dirs(layout)
    machine = FakeOS()
    core = open_core(machine, layout, rules=RULES, fsync=False)
    core.start()
    status = Request(id="1", cmd="reload_policy", args={})

    def work(kind: int) -> None:
        for _ in range(40):
            if kind == 0:
                core.handle(status, ADMIN)
            elif kind == 1:
                core.on_power("sleep")
            elif kind == 2:
                core.on_power("wake")
            else:
                core.on_stop("x")

    threads = [threading.Thread(target=work, args=(k,)) for k in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    core.audit.close()
    report = verify(layout.audit_dir, key=FileKeyStore(layout.key_file).get())
    assert report.ok, report.problems
    assert report.records >= 160


def test_every_write_to_the_log_holds_the_core_lock(
    layout: Layout, monkeypatch: pytest.MonkeyPatch
) -> None:
    _layout_dirs(layout)
    machine = FakeOS()
    core = open_core(machine, layout, rules=RULES, fsync=False)
    held: list[bool] = []
    append = core.audit.append

    def watched(kind: str, data: Any) -> Any:
        held.append(core.lock._is_owned())  # type: ignore[attr-defined]
        return append(kind, data)

    monkeypatch.setattr(core.audit, "append", watched)
    core.start()
    machine.advance(120)
    core.tick()
    core.on_power("sleep")
    core.on_power("wake")
    core.handle(Request(id="1", cmd="reload_policy", args={}), ADMIN)
    core.handle(Request(id="2", cmd="nope", args={}), ADMIN)
    core.feed(machine.take_events())
    core.on_stop("done")
    core.audit.close()
    assert len(held) >= 5
    assert all(held)


# ---------------------------------------------------------------------- live events (step 46)


class SensorRig(Rig):
    """A runner with a sensor hub reading fake channels."""

    def __init__(self, layout: Layout, *, fail_feed: bool = False) -> None:
        self.source = FakeSource(missing={SYSMON_CHANNEL})
        self.fail_feed = fail_feed
        self.hub: SensorHub | None = None
        super().__init__(layout, open_sensors=self._sensors)

    def _sensors(self, core: ServiceCore) -> SensorHub:
        self.hub = SensorHub(
            self.source,
            bookmarks=BookmarkStore(self.layout.bookmark_file),
            own_pids={4242},
            now=core.machine.now,
            start_wait=0.0,
            retry=timedelta(seconds=0.01),
        )
        if self.fail_feed:
            original = self.hub.drain

            def drain(feed: object, timeout: float) -> int:
                def broken(_events: object) -> None:
                    raise RuntimeError("boom")

                return original(broken, timeout)

            self.hub.drain = drain  # type: ignore[method-assign]
        return self.hub


ENCODED = "powershell.exe -NoProfile -EncodedCommand " + "QQBCAEMARABFAEYARwBIAEkASgBLAEwA"


def _wait_for(condition: object, timeout: float = 10.0) -> None:
    assert callable(condition)
    for _ in range(int(timeout / 0.005)):
        if condition():
            return
        threading.Event().wait(0.005)
    pytest.fail("condition not met in time")


def test_live_events_reach_the_rules_and_the_audit_log(layout: Layout) -> None:
    _layout_dirs(layout)
    rig = SensorRig(layout)
    rig.start()
    when = rig.machine.now() - timedelta(seconds=1)
    rig.source.write(security_process(1, when, pid=900, parent=1, command_line=ENCODED))
    try:
        _wait_for(lambda: rig.runner.core is not None and rig.runner.core.path.counts.alerts > 0)
        status = rig.runner.core.status() if rig.runner.core else {}
    finally:
        rig.runner.request_stop("test over")
        rig.join()
    assert status["events"] == 1
    sensors = status["sensors"]
    assert any(
        c["name"] == SECURITY_CHANNEL and c["state"] == "reading" for c in sensors["channels"]
    )
    assert any(gap.startswith("Sysmon is not installed") for gap in sensors["gaps"])
    alerts = [r["data"] for r in read_records(layout.audit_dir) if r["kind"] == "alert"]
    assert [a["rule"] for a in alerts] == ["PRH-PROC-001"]
    assert BookmarkStore(layout.bookmark_file).load() == {SECURITY_CHANNEL: 1}


def test_prohoris_own_encoded_powershell_raises_nothing(layout: Layout) -> None:
    _layout_dirs(layout)
    rig = SensorRig(layout)
    rig.start()
    when = rig.machine.now() - timedelta(seconds=1)
    rig.source.write(security_process(1, when, pid=901, parent=4242, command_line=ENCODED))
    try:
        _wait_for(lambda: rig.hub is not None and rig.hub.stats[SECURITY_CHANNEL].own == 1)
    finally:
        rig.runner.request_stop("test over")
        rig.join()
    assert [r for r in read_records(layout.audit_dir) if r["kind"] == "alert"] == []


def test_a_failing_batch_is_recorded_and_the_service_goes_on(layout: Layout) -> None:
    _layout_dirs(layout)
    rig = SensorRig(layout, fail_feed=True)
    rig.start()
    when = rig.machine.now() - timedelta(seconds=1)
    rig.source.write(security_process(1, when, pid=900, parent=1, command_line=ENCODED))
    try:
        _wait_for(lambda: rig.runner.failed_batches >= 1)
    finally:
        rig.runner.request_stop("test over")
        rig.join()
    assert rig.error is None
    notes = [r["data"] for r in read_records(layout.audit_dir) if r["kind"] == "note"]
    assert {"event": "live events could not be evaluated", "error": "RuntimeError"} in notes
    assert rig.heartbeats()[-1]["phase"] == "stop"


def test_without_sensors_the_status_says_none(rig: Rig) -> None:
    rig.start()
    try:
        assert rig.runner.core is not None
        assert rig.runner.core.status()["sensors"] is None
    finally:
        rig.runner.request_stop("test over")
        rig.join()


def test_a_service_without_its_rules_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert len(runner.builtin_rules()) > 100
    monkeypatch.setattr(runner, "builtin_rules_dir", lambda: tmp_path)
    with pytest.raises(RuntimeError, match="install Prohori again"):
        runner.builtin_rules()
    (tmp_path / "broken.yml").write_text("id: [", encoding="utf-8")
    with pytest.raises(RuntimeError, match="no built-in rules"):
        runner.builtin_rules()
