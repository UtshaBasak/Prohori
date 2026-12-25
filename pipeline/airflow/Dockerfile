# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
# Airflow for the Docker stack's orchestration profile, with Prohori and dbt in their own
# environment (/opt/prohori) so Airflow's dependencies and Prohori's never mix. The DAGs and the
# dbt project are mounted at run time. Build context: the repository root.
#   docker compose -p prohori -f pipeline/docker-compose.yml --profile orchestration build airflow

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM apache/airflow:slim-3.3.2-python3.13@sha256:881c35bfb1f6b76d233dd402b7228b5c37003702068b865db5db76061458b2bd

# The PostgreSQL drivers for Airflow's own database, at the versions in Airflow 3.3.2's
# constraints file, pinned by hash and installed without dependencies (they have none).
COPY pipeline/airflow/requirements.txt /tmp/airflow-requirements.txt
RUN pip install --no-cache-dir --no-deps --only-binary :all: --require-hashes -r /tmp/airflow-requirements.txt

USER root
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/prohori
WORKDIR /tmp/prohori-src
COPY pyproject.toml uv.lock README.md LICENSE CHANGELOG.md ./
COPY src ./src
COPY scripts/install_dbt.sh ./scripts/install_dbt.sh
# The pipeline extra (Kafka, PostgreSQL), the ml extra (nightly evaluation) and dbt.
# Wheels only, but for dbt's parser (see the script). Prohori is built here.
RUN sh scripts/install_dbt.sh --frozen --no-dev --extra pipeline --extra ml \
        --python /usr/local/bin/python \
    && uv build --quiet --wheel --out-dir /tmp/wheel --python /usr/local/bin/python \
    && uv pip install --python /opt/prohori/bin/python --no-build --no-deps /tmp/wheel/*.whl \
    && rm -rf /tmp/prohori-src /tmp/wheel /root/.cache \
    # Job output and the enrichment cache shared with the incidents stage (uid 10001, group 0).
    && mkdir -p /opt/prohori-output /opt/prohori-cache \
    && chown 10001:0 /opt/prohori-output /opt/prohori-cache \
    && chmod u=rwx,g=rwxs,o= /opt/prohori-output /opt/prohori-cache

ENV PATH=$PATH:/opt/prohori/bin
WORKDIR /opt/airflow
# Runs as the stage containers' uid with group 0, which the Airflow image supports, so both can
# write the shared volumes.
# No image-level health check: one image runs several roles (a one-off CLI command, the
# streaming stages, the Airflow services), so docker-compose.yml defines a fitting check for
# each service instead.
HEALTHCHECK NONE
USER 10001:0
