# OneSeven Tech AWS Diagnostics MCP: remote Streamable HTTP server (AWS App Runner)
FROM python:3.12-slim AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m pip wheel --wheel-dir /wheels .

FROM python:3.12-slim

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    MCP_TRANSPORT=streamable-http \
    MCP_REMOTE_MODE=1

COPY --from=build /wheels /wheels
RUN python -m pip install /wheels/*.whl && rm -rf /wheels \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser

USER appuser
WORKDIR /home/appuser
EXPOSE 8080

# Honors App Runner's PORT env var; binds on all interfaces; serves /mcp and /health.
CMD ["sh", "-c", "exec aws-diagnostics-mcp --transport streamable-http --host 0.0.0.0 --port ${PORT:-8080}"]
