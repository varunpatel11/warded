# syntax=docker/dockerfile:1
# Owner: WP-6. Multi-stage image built with uv. Not built in v1 CI.
#
#   docker build -t warded .
#   docker run --rm -p 8790:8790 -v "$PWD/demo:/srv/project:ro" \
#     -v warded-audit:/srv/project/.warded warded
#
# Mount a project directory at /srv/project (warded.yaml, sources.yaml, models/,
# policies.yaml). Pass secrets as environment variables named by *_env fields.
# The audit log must be writable: mount a volume at the audit.path directory (default
# .warded/ under the project), or set audit.sink: stdout and let the runtime ship it.
# The container serves MCP over Streamable HTTP with bearer tokens; use
# `serve rest` as the command for the REST API. Both answer GET /healthz.

FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim AS build
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-install-project --no-dev --extra postgres --extra mysql
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable --extra postgres --extra mysql

FROM python:3.12-slim-bookworm
LABEL org.opencontainers.image.title="warded" \
      org.opencontainers.image.description="A governed semantic layer for AI agents" \
      org.opencontainers.image.source="https://github.com/varunpatel11/warded" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin warded
COPY --from=build /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /srv/project
USER warded
EXPOSE 8790
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8790/healthz', timeout=2)"]
ENTRYPOINT ["warded", "-c", "/srv/project/warded.yaml"]
CMD ["serve", "mcp", "--transport", "http", "--host", "0.0.0.0", "--port", "8790"]
