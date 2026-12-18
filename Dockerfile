# syntax=docker/dockerfile:1
# Owner: WP-6. Multi-stage image built with uv. Not built in v1 CI.
#
#   docker build -t warded .
#   docker run --rm -p 8790:8790 -v "$PWD/demo:/srv/project:ro" warded
#
# Mount a project directory at /srv/project (warded.yaml, sources.yaml, models/,
# policies.yaml). Pass secrets as environment variables named by *_env fields.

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
RUN useradd --system --uid 10001 --home-dir /srv --shell /usr/sbin/nologin warded
COPY --from=build /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1
WORKDIR /srv/project
USER warded
EXPOSE 8790
ENTRYPOINT ["warded", "-c", "/srv/project/warded.yaml"]
CMD ["serve", "mcp", "--transport", "http", "--host", "0.0.0.0", "--port", "8790"]
