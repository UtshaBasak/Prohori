# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Regenerate the committed examples: sample reports in ``docs/examples/`` and the demo image.

* ``docs/examples/account-takeover.md`` and ``.html``: the report of the sample incident.
* ``docs/examples/account-takeover-redacted.md``: the same with ``--redact-ips`` (a fixed,
  published key is used here so the example is reproducible; the command itself uses a random
  key every run).
* ``docs/images/demo.svg``: a terminal capture of ``prohori demo``.

With ``--check`` nothing is written and the exit code is 1 when a report example is out of date
(the image is not checked: its exact bytes depend on the installed Rich version).

    uv run python scripts/generate_examples.py [--check]
"""

import argparse
import hashlib
import io
import os
import sys
import tempfile
from pathlib import Path

from rich.console import Console

from prohori.cli.demo import DEFAULT_SCENARIOS, run_demo
from prohori.endpoint.audit import AuditLog, MemoryKeyStore
from prohori.endpoint.os import Device, FakeOS
from prohori.endpoint.policy.templates import Level, document
from prohori.endpoint.scenario import builtin
from prohori.endpoint.service import Caller, LoopbackClient, ServiceCore
from prohori.reports import ReportFormat, ReportSource, make_report
from prohori.reports.story import build_view, render_html
from prohori.schema import Incident

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = next((ROOT / "samples" / "incidents").glob("INC-*.json"))
EXAMPLES = ROOT / "docs" / "examples"
IMAGE = ROOT / "docs" / "images" / "demo.svg"
#: Published on purpose: only for the reproducible example, never for real redaction.
EXAMPLE_KEY = b"prohori-example-key-not-secret!!"


def reports() -> dict[Path, str]:
    """The example report files and their expected contents."""
    data = SAMPLE.read_bytes()
    incident = Incident.model_validate_json(data)
    source = ReportSource(name=SAMPLE.name, sha256=hashlib.sha256(data).hexdigest())
    return {
        EXAMPLES / "account-takeover.md": make_report(
            incident, ReportFormat.MARKDOWN, source=source
        ),
        EXAMPLES / "account-takeover.html": make_report(incident, ReportFormat.HTML, source=source),
        EXAMPLES / "account-takeover-redacted.md": make_report(
            incident, ReportFormat.MARKDOWN, source=source, redact_ips=True, key=EXAMPLE_KEY
        ),
        EXAMPLES / "story.html": story_page(),
    }


#: A stick is plugged in, a document from it starts a script, and that puts a program there which
#: starts at the next sign-in. Harmless: nothing runs, and the encoded text is Write-Output.
OFFICE = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
SCRIPT = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
HIDDEN = "powershell.exe -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA"
DROPPED = "C:\\Users\\me\\AppData\\Roaming\\helper\\helper.exe"
STARTS = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\helper"


def story_page() -> str:
    """The page that `prohori story show -f html` writes, for a made-up attack on a made-up PC."""
    machine = FakeOS()
    with tempfile.TemporaryDirectory(prefix="prohori-example-") as name:
        folder = Path(name)
        policy = folder / "policy.yml"
        policy.write_text(document(Level.PROTECT), encoding="utf-8")
        keys = MemoryKeyStore(EXAMPLE_KEY)
        with AuditLog(folder / "audit", clock=machine.now, keys=keys, fsync=False) as log:
            core = ServiceCore(machine, log, builtin(), policy_file=policy)
            core.start()

            def feed(seconds: float) -> None:
                core.feed(machine.take_events())
                machine.advance(seconds)

            machine.plug_device(Device("USB\\VID_0000&PID_0000\\1", "storage", "Holiday photos"))
            feed(40)
            word = machine.start_process(
                OFFICE, command_line="WINWORD.EXE E:\\invoice.docm", signer="Microsoft Corporation"
            )
            feed(3)
            shell = machine.start_process(SCRIPT, parent=word.pid, command_line=HIDDEN)
            machine.write_file(DROPPED, by=shell.pid, size=48_000)
            machine.set_registry(STARTS, DROPPED, by=shell.pid)
            machine.connect("203.0.113.50", 443, by=shell.pid)
            feed(2)
            client = LoopbackClient(core.handle, Caller(user="me", elevated=False))
            story = client.send("stories", id="story-1").result
    made = machine.now().timestamp()
    return render_html(build_view(story, exported=made, home=Path("C:/Users/me"))).decode("utf-8")


def demo_image() -> str:
    """Run the demo in a temporary directory and capture its output as SVG."""
    console = Console(
        record=True, width=100, force_terminal=True, color_system="truecolor", file=io.StringIO()
    )
    console.print("[bold green]$[/] prohori demo")
    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        try:
            run_demo(
                Path("prohori-demo"),
                seed=1,
                names=list(DEFAULT_SCENARIOS),
                fmt=ReportFormat.HTML,
                console=console,
            )
        finally:
            os.chdir(previous)
    return console.export_svg(title="prohori demo")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only check the report examples")
    args = parser.parse_args(argv)
    expected = reports()
    stale = [
        p.name
        for p, text in expected.items()
        if not p.is_file() or p.read_text(encoding="utf-8") != text
    ]
    if args.check:
        if stale:
            print(
                f"out of date: {', '.join(stale)}; run scripts/generate_examples.py",
                file=sys.stderr,
            )
            return 1
        return 0
    EXAMPLES.mkdir(parents=True, exist_ok=True)
    for path, text in expected.items():
        path.write_text(text, encoding="utf-8", newline="\n")
    IMAGE.parent.mkdir(parents=True, exist_ok=True)
    svg = "\n".join(line.rstrip() for line in demo_image().splitlines()) + "\n"
    IMAGE.write_text(svg, encoding="utf-8", newline="\n")
    print(f"updated {EXAMPLES} and {IMAGE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
