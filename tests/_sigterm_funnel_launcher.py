"""Minimal uvicorn process for SIGTERM flush integration tests.

Used by ``test_cli_events_postgres.test_real_pg_sigterm_flushes_all_events_no_duplicates``.
"""

from __future__ import annotations

import os

import anyio
import uvicorn

from aws_diagnostics_mcp.privacy_log import install_hosted_logging_privacy
from aws_diagnostics_mcp.server import streamable_http_app


async def main() -> None:
    install_hosted_logging_privacy()
    port = int(os.environ.get("PORT", "18765"))
    config = uvicorn.Config(
        streamable_http_app(),
        host="127.0.0.1",
        port=port,
        log_level="warning",
    )
    server = uvicorn.Server(config)
    await server.serve()


if __name__ == "__main__":
    anyio.run(main)
