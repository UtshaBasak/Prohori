# Results

Evaluation metrics as JSON files (committed), from which the documentation tables are generated
by `scripts/generate_results_table.py`.

| File | Contents | Written by |
| ------ | ---------- | ------------ |
| `rules_eval.json` | Rule precision and recall on the simulated scenarios ([SIMULATOR.md](../docs/SIMULATOR.md)) | `scripts/evaluate_rules.py` |
| `baselines_eval.json` | How well learned habits (a new place, a new device) tell a stolen account, on made-up people | `scripts/evaluate_baselines.py` |
| `unrecovered_eval.json` | The rule for sign-in failures nobody recovers from, on addresses it was not made with | `scripts/evaluate_unrecovered.py` |
| `ml_unsw-nb15.json`, `ml_cicids2017.json` | Flow-model metrics per seed, variant and model, with seed summaries ([MODEL_CARD.md](../docs/MODEL_CARD.md)) | `python -m prohori.ml.train` |
| `ml_adapt.json` | Cross-dataset study (pre-registered, ADR-0041): every adaptation arm, bootstrap intervals and diagnostics ([MODEL_CARD.md](../docs/MODEL_CARD.md#cross-dataset-study)) | `python scripts/cross_dataset_study.py` |
| `ml_cross.json` | Cross-dataset test: both directions, in-dataset and cross-dataset metrics ([MODEL_CARD.md](../docs/MODEL_CARD.md#cross-dataset-test)) | `python -m prohori.ml.transfer` |
| `ml_logs.json` | Log anomaly detectors against the rules on the simulated scenarios ([ANOMALY.md](../docs/ANOMALY.md)) | `python -m prohori.ml.logeval` |
| `performance.json` | Throughput and peak memory on logs of a million lines, with the machine ([PERFORMANCE.md](../docs/PERFORMANCE.md)) | `scripts/benchmark.py` |
| `agent_guard.json` | The AI-agent guard on attacks and ordinary work: stopped, missed and why, questions asked, decision time ([AGENT_BENCHMARK.md](../docs/AGENT_BENCHMARK.md)) | `scripts/agent_benchmark.py` |
| `agent_guard_first.json` | The same, the first time the corpus was measured (2026-12-23); kept as it was | `scripts/agent_benchmark.py` |
| `agent_guard_before_90.json` | The same on the held-out set before step 90 taught the guard to see through more disguises; kept to compare | `scripts/agent_benchmark.py` |
| `endpoint_latency.json` | Event-to-decision time on the low-latency endpoint path, with the machine ([ENDPOINT.md](../docs/ENDPOINT.md#prohoris-own-share-event-to-decision)) | `scripts/endpoint_latency.py` |
| `live_drills.json` | How soon Prohori alerted or stopped harmless versions of attacks on GitHub's Windows runners ([ENDPOINT.md](../docs/ENDPOINT.md#measured-from-start-to-finish-live-drills)) | `scripts/live_drills.py`, from the artifacts of the live workflow |
| `sysmon_load.json` | What Sysmon's settings cost: events and processor time for the same work under three settings, and what Sysmon shows of renames ([ENDPOINT.md](../docs/ENDPOINT.md)) | `tests_live/test_sysmon_live.py`, from the artifact of the live workflow |
| `file_check.json` | How many made-up bad and honest files `prohori file check` tells ([ENDPOINT.md](../docs/ENDPOINT.md#may-i-open-this-file)) | `scripts/evaluate_files.py` |
| `injection_eval.json` | How many hidden orders in texts and web pages are found, and how many harmless texts are taken for one | `scripts/evaluate_injection.py` |
| `ordinary_week.json` | A made-up week of ordinary use: false alerts, memory and time per event ([AS_INSTALLED.md](../docs/AS_INSTALLED.md#a-made-up-week)) | `scripts/ordinary_week.py` |
| `llm_eval.json` | LLM analyst: factual errors, indicators, points and injections per system and case, from recorded answers ([LLM_ANALYST.md](../docs/LLM_ANALYST.md#evaluation)) | `python -m prohori.llm.evaluate score` |

Trained models are not kept here: they go to the git-ignored `models/` directory.
