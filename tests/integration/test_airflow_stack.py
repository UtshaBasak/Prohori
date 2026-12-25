# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Docker smoke test for the orchestration profile: every DAG runs in the stack with Airflow.

Skipped unless ``PROHORI_DOCKER_TESTS=1`` and Docker is running. It builds two images, starts
about 6 GB of containers and **deletes the stack's data volumes** before and after. The
``Docker stack`` workflow runs it on Linux, where data/ holds no dataset, so the nightly
evaluation is skipped (its gate is tested in tests/unit/pipeline/test_jobs.py).

    PROHORI_DOCKER_TESTS=1 uv run pytest tests/integration/test_airflow_stack.py -v
"""

import json
import os
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.pipeline import stack
from prohori.simulate import SCENARIOS


def _docker_running() -> bool:
    if shutil.which("docker") is None:
        return False
    info = subprocess.run(["docker", "info"], capture_output=True, check=False)  # noqa: S607
    return info.returncode == 0


pytestmark = [
    pytest.mark.slow,
    pytest.mark.docker,
    pytest.mark.skipif(
        os.environ.get("PROHORI_DOCKER_TESTS") != "1" or not _docker_running(),
        reason="set PROHORI_DOCKER_TESTS=1 with Docker running to test the Docker stack",
    ),
]

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "pipeline" / "docker-compose.yml"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})


def _airflow(*args: str) -> str:
    """Run the airflow CLI in the container; return its output (warnings stripped)."""
    done = stack.compose(
        ["--profile", stack.ORCHESTRATION, "exec", "-T", "airflow", "airflow", *args],
        COMPOSE,
        capture=True,
    )
    assert done.returncode == 0, done.stdout[-2000:] + done.stderr[-2000:]
    return done.stdout


def _json(text: str) -> Any:
    return json.loads(next(line for line in text.splitlines() if line[:1] in "[{"))


def _run(dag_id: str, conf: str = "{}", timeout: float = 1200) -> dict[str, str]:
    """Trigger a DAG, wait for the run to finish and return its task states."""
    run_id = _json(_airflow("dags", "trigger", dag_id, "--conf", conf, "-o", "json"))[0][
        "dag_run_id"
    ]
    deadline = time.monotonic() + timeout
    state = ""
    while time.monotonic() < deadline:
        runs = _json(_airflow("dags", "list-runs", dag_id, "-o", "json"))
        state = next(r["state"] for r in runs if r["run_id"] == run_id)
        if state in {"success", "failed"}:
            break
        time.sleep(10)
    tasks = _json(_airflow("tasks", "states-for-dag-run", dag_id, run_id, "-o", "json"))
    states = {t["task_id"]: t["state"] for t in tasks}
    assert state == "success", (dag_id, states)
    return states


def _api(path: str, *, body: object | None = None, token: str | None = None) -> tuple[int, Any]:
    """An HTTP call to Airflow's API: the status code and the JSON answer."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(  # noqa: S310 - fixed http://127.0.0.1 URL
        stack.airflow_url() + path, data, headers
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        return exc.code, None


def _check_login() -> None:
    """Airflow refuses anonymous API calls; the generated user's password gets a token."""
    password = stack.read_env(stack.env_path(COMPOSE))["PROHORI_AIRFLOW_PASSWORD"]
    assert _api("/api/v2/monitor/health")[0] == 200  # the container's health check
    assert _api("/api/v2/dags")[0] == 401
    wrong = {"username": "prohori", "password": "not" + "-it"}
    assert _api("/auth/token", body=wrong)[0] in {401, 403}
    status, answer = _api("/auth/token", body={"username": "prohori", "password": password})
    assert status in {200, 201}, status
    code, dags = _api("/api/v2/dags", token=answer["access_token"])
    assert code == 200
    assert dags["total_entries"] >= 1


def _rows(dsn: str, table: str) -> int:
    import psycopg

    with psycopg.connect(dsn, connect_timeout=5) as connection:
        row = connection.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608
        return int(row[0]) if row else 0


#: Each dashboard: the time it shows (where the simulated attacks lie), and its height.
PICTURES = {
    "overview": ("from=2026-10-20T00:00:00.000Z&to=2026-11-04T00:00:00.000Z", 1165),
    "detection-quality": ("from=2026-10-20T00:00:00.000Z&to=2026-11-04T00:00:00.000Z", 1165),
    "pipeline-health": ("from=now-1h&to=now", 720),
}


def _take_pictures(folder: Path) -> None:
    """The dashboards as docs/images shows them, taken by the Chrome of GitHub's machine."""
    chrome = shutil.which("google-chrome")
    assert chrome is not None, "PROHORI_PICTURES needs Google Chrome"
    folder.mkdir(parents=True, exist_ok=True)
    for name, (query, height) in PICTURES.items():
        file = folder / f"dashboard-{name}.png"
        address = f"http://127.0.0.1:13000/d/prohori-{name}?orgId=1&timezone=utc&{query}&kiosk"
        subprocess.run(  # noqa: S603 - fixed words
            [
                chrome,
                "--headless=new",
                "--hide-scrollbars",
                f"--window-size=1600,{height}",
                "--virtual-time-budget=45000",
                f"--screenshot={file}",
                address,
            ],
            check=True,
            capture_output=True,
            timeout=180,
        )
        assert file.stat().st_size > 15_000, f"{file.name} is empty"


def test_every_dag_runs_in_the_stack(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    # Airflow's database URL is built with the password URL-quoted: these characters would break
    # a URL written by hand (and %41 would decode to "A").
    awkward = "@/:#%41 '"
    monkeypatch.setenv("PROHORI_AIRFLOW_DB_PASSWORD", "af" + awkward)
    monkeypatch.setenv("PROHORI_APP_DB_PASSWORD", "app" + awkward)
    monkeypatch.delenv("PROHORI_POSTGRES_DSN", raising=False)
    pictures = os.environ.get("PROHORI_PICTURES", "")
    if pictures:  # a browser that takes pictures cannot sign in
        monkeypatch.setenv("PROHORI_GRAFANA_ANONYMOUS", "true")
    stack.down(COMPOSE, volumes=True)
    try:
        up = runner.invoke(app, ["pipeline", "up", "--orchestration", "--timeout", "900"])
        assert up.exit_code == 0, up.output
        assert "Airflow: http://127.0.0.1:18080" in up.stdout
        _check_login()
        assert _json(_airflow("dags", "list-import-errors", "-o", "json")) == []

        # Backfill all fifteen scenarios into the empty stack, then build the marts.
        states = _run("prohori_backfill", '{"start": "2026-10-20T06:00:00Z"}', timeout=2400)
        assert set(states.values()) == {"success"}
        dsn = stack.default_dsn()
        assert _rows(dsn, "raw.labels") == _rows(dsn, "raw.events") > 7000
        assert _rows(dsn, "marts.attack_detection") == len(SCENARIOS)

        quality = _run("prohori_data_quality")
        assert quality == {"dbt_build": "success", "source_freshness": "success"}
        if pictures:
            _take_pictures(Path(pictures))
        assert _run("prohori_incident_digest") == {"write_digest": "success"}
        digests = stack.compose(
            [
                "--profile",
                stack.ORCHESTRATION,
                "exec",
                "-T",
                "airflow",
                "sh",
                "-c",
                # The newest digest only: a run that crosses midnight UTC leaves two.
                'cat "$(ls /opt/prohori-output/digests/incidents-*.json | sort | tail -n 1)"',
            ],
            COMPOSE,
            capture=True,
        )
        assert json.loads(digests.stdout)["events"] == _rows(dsn, "raw.events")
        assert _run("prohori_enrichment_refresh") == {
            "update_intel": "success",
            "refresh_cache": "success",
        }
        # No dataset in data/ on CI: training is skipped and so are the steps after it.
        nightly = _run("prohori_nightly_evaluation")
        if not (ROOT / "data" / "raw" / "unsw-nb15").is_dir():
            assert set(nightly.values()) == {"skipped"}
    except BaseException:
        logs = stack.compose(
            ["--profile", stack.ORCHESTRATION, "logs", "--no-color", "--tail", "150"],
            COMPOSE,
            capture=True,
        )
        print(logs.stdout[-60000:], logs.stderr[-5000:])  # noqa: T201 - shown on failure
        raise
    finally:
        down = runner.invoke(app, ["pipeline", "down", "--volumes"])
        assert down.exit_code == 0, down.output
    assert stack.services(COMPOSE) == []
