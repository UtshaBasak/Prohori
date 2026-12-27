# Documentation

| Document | Contents |
| ---------- | ---------- |
| [CLI.md](CLI.md) | Command-line reference: commands, shared options, formats and exit codes |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data flow and run modes |
| [examples/](examples/) | Sample incident reports (Markdown, HTML, redacted) |
| [DECISIONS.md](DECISIONS.md) | Architecture decision log |
| [RELEASING.md](RELEASING.md) | Release process: tag, TestPyPI, approval, PyPI, GitHub release |
| [SCHEMA.md](SCHEMA.md) | Event, Alert and Incident schema |
| [PARSERS.md](PARSERS.md) | Parser framework and supported log formats |
| [RULES.md](RULES.md) | Detection rule format and authoring guide |
| [ENRICHMENT.md](ENRICHMENT.md) | IP enrichment providers, privacy, cache and rate limits |
| [INCIDENTS.md](INCIDENTS.md) | Incident grouping, scoring table, confidence and limitations |
| [REPORTS.md](REPORTS.md) | Report formats and sections, redaction and output safety |
| [UI.md](UI.md) | The pages in the browser: `prohori ui`, what they show and who can read them |
| [APP.md](APP.md) | The desktop app: a window for checking log files |
| [LIBRARY.md](LIBRARY.md) | Prohori from Python: the functions that stay, with examples |
| [GITHUB_ACTION.md](GITHUB_ACTION.md) | Checking log files in a GitHub workflow |
| [EXTENSIONS.md](EXTENSIONS.md) | Prohori in the browser and in VS Code |
| [LEARN.md](LEARN.md) | Learn mode: 16 labs on made-up data |
| [NOTIFY.md](NOTIFY.md) | Notifications: what is sent, the webhook, Slack and email channels, settings, retries and limits |
| [SIMULATOR.md](SIMULATOR.md) | Attack scenarios, labels, and rule precision and recall |
| [DATASETS.md](DATASETS.md) | ML datasets: sources, licences, download, leakage controls, measured effects |
| [ANOMALY.md](ANOMALY.md) | Log anomaly detection: features, detectors, comparison with the rules |
| [MODEL_CARD.md](MODEL_CARD.md) | Flow detectors: intended use, evaluation method, results, cross-dataset test, failure cases |
| [PIPELINE.md](PIPELINE.md) | Streaming pipeline: lite mode and the Docker stack, topics, delivery guarantees, dead letters, tailing |
| [WAREHOUSE.md](WAREHOUSE.md) | dbt models, data-quality checks, labels and model results |
| [DASHBOARD.md](DASHBOARD.md) | The Grafana dashboards: panels, access, changing a dashboard |
| [ORCHESTRATION.md](ORCHESTRATION.md) | The Airflow jobs: backfill, data quality, nightly evaluation, digest, enrichment refresh |
| [LLM_ANALYST.md](LLM_ANALYST.md) | `prohori explain` and `ask`: what is sent, redaction, sources, injection defences, evaluation |
| [PERFORMANCE.md](PERFORMANCE.md) | Throughput and peak memory on logs of a million lines |
| [AS_INSTALLED.md](AS_INSTALLED.md) | Every command tried as a user installs it, ordinary work under protection, and what was not tried |
| [ENDPOINT.md](ENDPOINT.md) | Endpoint defense: threats covered, safety rules, speed targets, the policy file, `prohori policy`, recovery |
| [TEAM.md](TEAM.md) | Several PCs without a server: `prohori team`, what a bundle holds, how to keep it safe |
| [AGENT_BENCHMARK.md](AGENT_BENCHMARK.md) | The AI-agent guard measured: attacks stopped and missed, questions on ordinary work |
| [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md) | `prohori pkg` and `prohori model scan`: package names that imitate others, registry checks, lockfiles, model files that run code |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, trust boundaries, threats, controls and residual risks |
| [LICENSES.md](LICENSES.md) | Terms of third-party data and services |
