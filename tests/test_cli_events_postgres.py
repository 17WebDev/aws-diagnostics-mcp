"""Integration tests against a real Postgres (skipped when unavailable)."""

from __future__ import annotations

import os
import time
from typing import Any

import pytest

from aws_diagnostics_mcp.cli_events_store import (
    STATEMENT_TIMEOUT_MS,
    _SCHEMA_ADVISORY_LOCK_KEY,
    ensure_schema,
    funnel_counts_by_install,
    flush_pending_writes,
    record_cli_event,
    reset_cli_event_store_for_tests,
    set_connect_override_for_tests,
    shutdown_cli_event_writer,
)
from aws_diagnostics_mcp.registration import parse_cli_event_body


def _default_database_url() -> str:
    return (
        os.environ.get("TEST_DATABASE_URL")
        or os.environ.get("DATABASE_URL")
        or "postgresql://awsdiag:awsdiag@127.0.0.1:5432/awsdiag"
    ).strip()


def _postgres_available(url: str) -> bool:
    try:
        import psycopg

        with psycopg.connect(url, connect_timeout=2) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return True
    except Exception:
        return False


@pytest.fixture
def real_pg(monkeypatch: pytest.MonkeyPatch):
    url = _default_database_url()
    if not _postgres_available(url):
        pytest.skip(f"Postgres not available at {url}")
    monkeypatch.setenv("DATABASE_URL", url)
    set_connect_override_for_tests(None)
    reset_cli_event_store_for_tests()
    monkeypatch.setenv("DATABASE_URL", url)
    # Clean table between tests.
    import psycopg

    with psycopg.connect(url, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS cli_funnel_events")
        conn.commit()
    yield url
    shutdown_cli_event_writer(timeout=2.0)
    reset_cli_event_store_for_tests()


def test_real_pg_statement_timeout_and_advisory_lock(real_pg: str) -> None:
    assert -(2**63) <= _SCHEMA_ADVISORY_LOCK_KEY <= (2**63 - 1)
    # ensure_schema must succeed with set_config + advisory lock on real PG.
    ensure_schema()
    import psycopg

    with psycopg.connect(
        real_pg,
        connect_timeout=3,
        options=f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
    ) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT set_config('statement_timeout', %s, false)",
                (str(STATEMENT_TIMEOUT_MS),),
            )
            cur.execute("SELECT pg_advisory_lock(%s)", (_SCHEMA_ADVISORY_LOCK_KEY,))
            cur.execute("SELECT pg_advisory_unlock(%s)", (_SCHEMA_ADVISORY_LOCK_KEY,))
            cur.execute(
                "SELECT to_regclass('public.cli_funnel_events')"
            )
            assert cur.fetchone()[0] == "cli_funnel_events"
        conn.commit()


def test_real_pg_insert_and_funnel_counts(real_pg: str) -> None:
    record_cli_event(
        {
            "event": "first_start",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "pg-inst-1",
        },
        timestamp=time.time() - 10,
    )
    record_cli_event(
        {
            "event": "gated",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "pg-inst-1",
        },
        timestamp=time.time() - 5,
    )
    assert flush_pending_writes(timeout=5.0) == 0
    report = funnel_counts_by_install()
    assert report["storage"] in {"postgres", "postgres+buffer"}
    assert report["funnel"]["first_start"] >= 1
    assert report["funnel"]["gated"] >= 1


def test_real_pg_nul_rejected_before_queue() -> None:
    body = (
        b'{"event":"first_start","version":"0.2.4","mode":"local",'
        b'"install_id":"x\\u0000y"}'
    )
    payload, err, status = parse_cli_event_body(body)
    assert status == 400
    assert payload is None
    assert err


def test_real_pg_shutdown_flush_keeps_events(real_pg: str) -> None:
    n = 100
    for i in range(n):
        record_cli_event(
            {
                "event": "first_start",
                "version": "0.2.4",
                "mode": "local",
                "install_id": f"flush-{i}",
            },
            timestamp=time.time() - n + i,
        )
    remaining = shutdown_cli_event_writer(timeout=10.0)
    assert remaining == 0
    import psycopg

    with psycopg.connect(real_pg, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(DISTINCT install_id) FROM cli_funnel_events "
                "WHERE install_id LIKE 'flush-%%'"
            )
            count = cur.fetchone()[0]
    assert count == n


def test_real_pg_outage_default_matches_since_zero(
    real_pg: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Force inserts to fail while keeping DATABASE_URL set.
    def boom() -> Any:
        raise RuntimeError("simulated outage")

    from aws_diagnostics_mcp import cli_events_store as store

    set_connect_override_for_tests(boom)
    store._schema_ready = True  # skip schema path
    record_cli_event(
        {
            "event": "first_start",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "outage-1",
        },
        timestamp=time.time(),
    )
    # Worker will fail; buffer should still answer default funnel.
    time.sleep(0.3)
    default = funnel_counts_by_install()
    since0 = funnel_counts_by_install(since=0)
    assert default["funnel"]["first_start"] == since0["funnel"]["first_start"] == 1
