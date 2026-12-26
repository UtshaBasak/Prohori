# Scripts

Maintenance and reproducibility scripts (dataset download, results-table generation and similar).
Scripts are run explicitly; nothing is downloaded at import time.

| Script | Purpose |
| -------- | --------- |
| `download_datasets.py` | List, fetch (CIC-IDS-2017 only, on request), verify and prepare the ML datasets in `data/`; see `docs/DATASETS.md` |
| `evaluate_baselines.py` | Count the account-baseline signals (impossible travel, new country or network, unusual hour) on every scenario's attack and benign incidents and write `results/baselines_eval.json` and the table in `docs/SIMULATOR.md` |
| `evaluate_rules.py` | Run the built-in rules on every simulated scenario (default and held-out variants, seeds 1-5) and write `results/rules_eval.json` |
| `generate_results_table.py` | Write the evaluation tables into `docs/SIMULATOR.md`, `docs/MODEL_CARD.md` and the README from `results/` (`--check` only verifies) |
| `traffic_clones.py` | Fold GitHub's 14-day clone numbers into an all-time record and badge (run daily by `.github/workflows/traffic.yml`) |
| `release_notes.py` | Print a version's CHANGELOG section (used by the release workflow) |
| `generate_examples.py` | Regenerate `docs/examples/` and `docs/images/demo.svg` |
| `cross_dataset_study.py` | The pre-registered cross-dataset generalisation study (ADR-0041): every adaptation arm, both directions, seeds 0-2, paired bootstrap; writes `results/ml_adapt.json` |
| `benchmark.py` | Measure throughput and peak memory on million-line logs and write `results/performance.json` |
| `check_links.py` | Check that the public guidance `prohori help-me` cites is still there (run weekly by `.github/workflows/links.yml`); needs the network |
| `build_service.py` | Build the frozen Windows service (`dist/prohori-service/`) with PyInstaller; needs `uv sync --extra endpoint --group build`; installs nothing |
| `agent_benchmark.py` | Measure the AI-agent guard on `tests/agent_corpus` and write `results/agent_guard.json` |
| `popular_packages.py` | Renew the popular npm names for `prohori pkg`, or check Prohori's own PyPI list (`--check-pypi`); needs the network |
| `endpoint_latency.py` | Measure event-to-decision time on the low-latency endpoint path and write `results/endpoint_latency.json` |
| `live_drills.py` | Put the measurements of several runs of the live tests together in `results/live_drills.json` |
| `build_attack_corpus.py` | Build `src/prohori/llm/data/attack.jsonl` from the pinned ATT&CK STIX bundle (network access, about 50 MB) |
| `build_llm_eval_set.py` | Rebuild the LLM evaluation cases in `evaluation/llm/cases/` from the simulator |
| `verify_attack.py` | Check `prohori.rules.attack` against the pinned official ATT&CK STIX bundle (network access, about 50 MB) |
| `evaluate_injection.py` | Measure the hidden-instruction scanner on its labelled texts and write `results/injection_eval.json` |
| `evaluate_files.py` | Measure `prohori file check` and `mail check` on made-up files and mails and write `results/file_check.json` |
| `evaluate_unrecovered.py` | Derive the threshold of PRH-AUTH-012, score it once on fresh held-out runs, and keep both in `results/unrecovered_eval.json` |
| `benign_maxima.py` | Measure how far the benign background goes, to set the thresholds of PRH-AUTH-005 to PRH-AUTH-010 |
| `proof.py` | Put together what shows that each rule and protection works; `generate_results_table.py` writes the tables |
| `ordinary_week.py` | Run a week of made-up ordinary work on the made-up PC and count false alerts, memory and processor time |
| `ordinary_work.py` | Ordinary work with real programs under protection; **changes the computer**, for GitHub's throw-away machines |
| `every_command.py` | Run every command of an installed Prohori once and write a table of the results (`as-installed.yml`) |
| `update_check.py` | Update an older Prohori with a service and data to a newer one; **changes the computer**, for GitHub's machines |
| `traces.py` | List services, start-up places, folders and firewall rules before an install and after removal, and compare |
| `build_lite_warehouse.py` | Build a lite-mode warehouse from the simulator, for the dbt models |
| `install_dbt.sh` | Install the locked dependencies with dbt, for the workflows and the Airflow image |
| `install_airflow.sh` | Install Airflow with its constraints into an environment, for the test of the DAGs |
| `licence_headers.py` | Check, or add, the licence header of Prohori's own source files |
