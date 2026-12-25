#!/bin/sh
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
# Install Airflow into the environment $1, for the test of the DAGs. Airflow's own list of constraints
# pins every version. Some of its dependencies are published as source only, so they are built here:
# this job holds no secret and publishes nothing.
set -eu
uv venv --python 3.13 "$1"
uv pip install --python "$1" "apache-airflow==3.3.2" pytest \
  --constraint https://raw.githubusercontent.com/apache/airflow/constraints-3.3.2/constraints-3.13.txt
