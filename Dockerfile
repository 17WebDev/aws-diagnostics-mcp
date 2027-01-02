# OneSeven Tech AWS Diagnostics MCP
#
# Default CMD speaks MCP over stdio (Glama introspection, `docker run -i`, local
# clients). Do not bake MCP_TRANSPORT / MCP_REMOTE_MODE into the image ENV —
# those force Streamable HTTP and require MCP_KEY_SECRET, which makes Glama's
# stdio tools/list probe fail with "server did not start".
#
# Hosted HTTP (AWS App Runner): set the service start command to
#   aws-diagnostics-mcp --transport streamable-http --host 0.0.0.0 --port ${PORT}
# and provide MCP_KEY_SECRET (MCP_REMOTE_MODE is set automatically for HTTP).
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
    PORT=8080

COPY --from=build /wheels /wheels
RUN python -m pip install /wheels/*.whl && rm -rf /wheels \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser

USER appuser
WORKDIR /home/appuser
EXPOSE 8080

CMD ["aws-diagnostics-mcp"]
