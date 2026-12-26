# Architecture

> This describes the components as they are. [CHANGELOG.md](../CHANGELOG.md) says when each one
> came.

## Data flow

```text
 log files / app JSON events / dataset CSVs
              |
        +-----v------+      +----------------------+
        |  parsers   |----->| common event schema  |
        +------------+      +----------+-----------+
                                       |
              +------------------------+------------------------+
              |                                                 |
      +-------v--------+                                +-------v--------+
      | rule engine    |                                | ML detectors   |
      | (YAML rules)   |                                | (flows, logs)  |
      +-------+--------+                                +-------+--------+
              +------------------------+------------------------+
                                       |
                                +------v-------+
                                |    alerts    |
                                +------+-------+
                                       |
                             +---------v----------+     +----------------+
                             | enrichment         |<----| cache (SQLite) |
                             +---------+----------+     +----------------+
                                       |
                             +---------v----------+
                             | incident builder   |  group, score, map to ATT&CK
                             +---------+----------+
                                       |
            +--------------------------+--------------------------+
            |                          |                          |
     +------v------+           +-------v-------+          +-------v--------+
     | reports     |           | warehouse     |          | LLM analyst    |
     | md/html/json|           | + dashboard   |          | (optional)     |
     +-------------+           +---------------+          +----------------+
```

## Run modes

Both modes share the same core library.

- **Batch / CLI mode** (no Docker): file in, incidents and report out.
- **Pipeline mode** (Docker Compose): producers -> Kafka-compatible message queue -> consumers
  (normalise -> detect -> alert -> incident) -> warehouse, with scheduled jobs and a dashboard.
  A file-based **lite mode** (`prohori pipeline replay` / `tail`) runs the same consumers in one
  process without Docker, storing results in DuckDB; see [PIPELINE.md](PIPELINE.md).

## Package layout

| Package | Responsibility |
| --------- | ---------------- |
| `prohori.cli` | Typer application and commands |
| `prohori.schema` | Pydantic models: `Event`, `Alert`, `Incident` |
| `prohori.parsers` | Streaming log parsers and the parser registry |
| `prohori.rules` | Rule loader, validator, engine and built-in rules |
| `prohori.enrich` | Enrichment providers, cache, rate limiting, offline fixtures |
| `prohori.incidents` | Grouping, scoring, ATT&CK mapping |
| `prohori.reports` | Report templates, renderers and redaction |
| `prohori.ui` | The read-only pages in the browser and the lookup API: sources, access, plain words, what the service answers, templates ([UI.md](UI.md)) |
| `prohori.learn` | Labs on made-up data: their texts, the evidence and facts worked out from it, progress ([LEARN.md](LEARN.md)) |
| `prohori.desktop` | The desktop app: a window with the pages, checking a file, the look for new versions ([APP.md](APP.md)) |
| `prohori.simulate` | Labelled attack-scenario log generator |
| `prohori.ml` | Dataset registry, chunked loading, leakage-controlled cleaning, flow models, training, SOC metrics, the cross-dataset test, flow scoring and log anomaly detection |
| `prohori.pipeline` | Topics and messages, transports (memory, file, Kafka), producers (replay, rotation-aware tailer), consumers (normalise, detect, incidents), DuckDB and PostgreSQL sinks, the warehouse tables and loaders (labels, model results), the lite-mode runner, `serve` for one stage per container and the Docker stack helpers ([PIPELINE.md](PIPELINE.md)); Grafana dashboards are provisioned from `pipeline/grafana/` ([DASHBOARD.md](DASHBOARD.md)); the scheduled jobs (`jobs`: digest, recall gate, enrichment refresh) run as Airflow DAGs from `pipeline/airflow/` ([ORCHESTRATION.md](ORCHESTRATION.md)) |
| `prohori.llm` | The opt-in LLM analyst: providers (`none`, `mock`, `gemini`, `ollama`, `openai-compatible`), settings, the redacted, fenced allow-list payload, BM25 retrieval over ATT&CK and the runbooks, read-only tools with a call limit, answer validation, `explain` / `ask` with their local fallbacks, and the offline evaluation against recorded answers ([LLM_ANALYST.md](LLM_ANALYST.md)) |
| `prohori.endpoint` | The defender of a PC: operating system backends, sensors, the low-latency path, policy, responses with their undo, the audit log, the service, the checkup, the AI-agent guard and the MCP proxy ([ENDPOINT.md](ENDPOINT.md)) |
| `prohori.intel` | Threat-intel blocklists: downloading on request, and reading them offline ([ENRICHMENT.md](ENRICHMENT.md)) |
| `prohori.supply` | Package names and lockfiles, and what a model file would run when loaded ([SUPPLY_CHAIN.md](SUPPLY_CHAIN.md)) |
| `prohori.suppress` | Reviewed suppressions and allow-lists ([RULES.md](RULES.md)) |
| `prohori.team` | Encrypted evidence files of several PCs and the merged report ([TEAM.md](TEAM.md)) |
| `prohori.runbooks` | What to do about each rule's alert, shipped with the package |
| `prohori.notify` | Incident notifications: settings, the redacted allow-listed message, the signed webhook, Slack and email channels with bounded retries, and the notifier with its sent-once record and hourly limit ([NOTIFY.md](NOTIFY.md)) |

## Principles

- Logs are untrusted input: bounded sizes, escaped output, safe YAML only, no `eval` or pickle on
  untrusted data.
- The base install stays small; heavy dependencies sit behind the `ml`, `pipeline` and `llm` extras.
- Everything works offline and on free services only.
- On logs, Prohori recommends actions and never takes them. Only the endpoint service acts (on Windows and Linux; on a Mac
  it can do little), on its own PC, under the policy file or at the user's word ([ENDPOINT.md](ENDPOINT.md)).
