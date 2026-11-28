# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Enrichment refresh: keep the incident stage's blocklists and enrichment cache current.

Daily: downloads the blocklists named in PROHORI_INTEL_LISTS (``prohori intel update``; nothing
is downloaded when it is empty, the default), and removes expired answers from the cache the
incident stage reads (a volume both containers mount; the lists are stored next to it) and looks
up again the public addresses seen in the last week. Online lookups happen only when
ABUSEIPDB_API_KEY or VIRUSTOTAL_API_KEY is set for the stack; otherwise nothing leaves the
machine.
"""

from airflow.providers.standard.operators.bash import BashOperator
from airflow.sdk import DAG
from prohori_common import DEFAULT_ARGS, START, TAGS

UPDATE_INTEL = """set -euo pipefail
if [ -z "${PROHORI_INTEL_LISTS:-}" ]; then
  echo "PROHORI_INTEL_LISTS is empty: no blocklists downloaded"
  exit 0
fi
read -r -a lists <<< "$PROHORI_INTEL_LISTS"
prohori intel update "${lists[@]}"
"""

REFRESH = """set -euo pipefail
mode=()
if [ -n "${ABUSEIPDB_API_KEY:-}${VIRUSTOTAL_API_KEY:-}" ]; then mode=(--online); fi
prohori pipeline refresh-enrichment --days 7 --postgres "$PROHORI_POSTGRES_DSN" "${mode[@]}"
"""

with DAG(
    dag_id="prohori_enrichment_refresh",
    description="Refresh the enrichment cache for recently seen addresses",
    doc_md=__doc__,
    schedule="30 3 * * *",
    start_date=START,
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=[*TAGS, "enrichment"],
) as dag:
    # Independent tasks: a blocklist download that fails does not hold up the cache refresh,
    # and still fails the run.
    BashOperator(task_id="update_intel", bash_command=UPDATE_INTEL)
    BashOperator(task_id="refresh_cache", bash_command=REFRESH)
