#!/bin/sh
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
# Install the locked dependencies with dbt, for the workflows and the Airflow image. Extra words go to
# `uv sync`. Everything comes as a wheel, so that no package runs code of its own while it is
# installed, except dbt's parser: it is published as source only, and is built from the file whose
# hash is in uv.lock.
set -eu
uv sync --no-install-project --group dbt --no-build --no-install-package dbt-core-experimental-parser "$@"
uv sync --no-install-project --group dbt "$@"
