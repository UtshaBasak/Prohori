# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
# The Prohori image for the Docker stack: the package with the pipeline extra, installed from
# this checkout with the versions pinned in uv.lock. Build context: the repository root.
#   docker build -f pipeline/Dockerfile -t prohori:local .

FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/prohori
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE CHANGELOG.md ./
COPY src ./src
# Wheels only: no dependency runs code of its own while it is installed. Prohori is built here.
RUN uv sync --frozen --no-dev --extra pipeline --no-build --no-install-project \
    && uv build --quiet --wheel --out-dir /tmp/wheel \
    && uv pip install --python /opt/prohori/bin/python --no-build --no-deps /tmp/wheel/*.whl

FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
# The enrichment cache directory exists in the image so a volume mounted on it is owned by prohori.
RUN useradd --create-home --uid 10001 prohori \
    && install -d -o prohori -g prohori /home/prohori/.cache/prohori
COPY --from=build /opt/prohori /opt/prohori
ENV PATH=/opt/prohori/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PROHORI_CACHE_PATH=/home/prohori/.cache/prohori/enrichment.sqlite
# No image-level health check: one image runs several roles (a one-off CLI command, the
# streaming stages, the Airflow services), so docker-compose.yml defines a fitting check for
# each service instead.
HEALTHCHECK NONE
USER prohori
WORKDIR /home/prohori
ENTRYPOINT ["prohori"]
CMD ["--help"]
