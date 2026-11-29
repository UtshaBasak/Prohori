# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
# The Prohori image for the Docker stack: the package with the pipeline extra, installed from
# this checkout with the versions pinned in uv.lock. Build context: the repository root.
#   docker build -f pipeline/Dockerfile -t prohori:local .

FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

FROM python:3.13.18-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/prohori
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE CHANGELOG.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --extra pipeline --no-editable

FROM python:3.13.18-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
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
