"""Integration tests against a real Postgres (skipped when unavailable)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path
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
                "event_id": str(uuid.uuid4()),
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
            cur.execute(
                "SELECT COUNT(*) FROM cli_funnel_events "
                "WHERE install_id LIKE 'flush-%%'"
            )
            total = cur.fetchone()[0]
    assert count == n
    assert total == n  # no duplicates


def test_real_pg_event_id_on_conflict_dedupes(real_pg: str) -> None:
    eid = str(uuid.uuid4())
    payload = {
        "event": "first_start",
        "version": "0.2.4",
        "mode": "local",
        "install_id": "conflict-1",
        "event_id": eid,
    }
    record_cli_event(payload, timestamp=time.time())
    record_cli_event(payload, timestamp=time.time())
    assert flush_pending_writes(timeout=5.0) == 0
    import psycopg

    with psycopg.connect(real_pg, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM cli_funnel_events WHERE event_id = %s",
                (eid,),
            )
            assert cur.fetchone()[0] == 1


def test_real_pg_migrates_missing_event_id_column(real_pg: str) -> None:
    """ensure_schema must add event_id when an older table lacks the column."""
    import psycopg

    from aws_diagnostics_mcp import cli_events_store as store

    with psycopg.connect(real_pg, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS cli_funnel_events")
            cur.execute(
                """
                CREATE TABLE cli_funnel_events (
                    id BIGSERIAL PRIMARY KEY,
                    install_id TEXT NOT NULL,
                    event TEXT NOT NULL,
                    tool TEXT,
                    version TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    ts TIMESTAMPTZ NOT NULL
                )
                """
            )
        conn.commit()
    store._schema_ready = False
    ensure_schema()
    with psycopg.connect(real_pg, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'cli_funnel_events' AND column_name = 'event_id'
                """
            )
            assert cur.fetchone() is not None


def test_real_pg_sigterm_flushes_all_events_no_duplicates(real_pg: str) -> None:
    """Real uvicorn + SIGTERM must flush 100/100 with unique event_ids."""
    import httpx
    import psycopg

    port = 18765
    launcher = Path(__file__).resolve().parent / "_sigterm_funnel_launcher.py"
    env = {
        **os.environ,
        "DATABASE_URL": real_pg,
        "MCP_REMOTE_MODE": "1",
        "MCP_REQUIRE_OAUTH": "false",
        "MCP_KEY_SECRET": "test-sigterm-secret-32chars-min!!",
        "PORT": str(port),
    }
    # Clean slate.
    with psycopg.connect(real_pg, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS cli_funnel_events")
        conn.commit()

    log_path = Path(__file__).resolve().parent / "_sigterm_funnel_launcher.log"
    log_file = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, str(launcher)],
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.time() + 20
        healthy = False
        while time.time() < deadline:
            try:
                r = httpx.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
                if r.status_code == 200:
                    healthy = True
                    break
            except Exception:
                time.sleep(0.2)
        assert healthy, (
            "uvicorn did not become healthy\n"
            + log_path.read_text(encoding="utf-8", errors="replace")
        )
        n = 100
        with httpx.Client(timeout=5.0) as client:
            for i in range(n):
                resp = client.post(
                    f"http://127.0.0.1:{port}/api/cli-events",
                    json={
                        "event": "first_start",
                        "version": "0.2.4",
                        "mode": "local",
                        "install_id": f"sigterm-{i}",
                        "event_id": str(uuid.uuid4()),
                    },
                )
                assert resp.status_code == 200, resp.text
        # Give the queue a moment, then SIGTERM like Render.
        time.sleep(0.1)
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
            raise AssertionError(
                "server did not exit after SIGTERM\n"
                + log_path.read_text(encoding="utf-8", errors="replace")
            )
        with psycopg.connect(real_pg, connect_timeout=3) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT COUNT(*) FROM cli_funnel_events "
                    "WHERE install_id LIKE 'sigterm-%%'"
                )
                total = cur.fetchone()[0]
                cur.execute(
                    "SELECT COUNT(DISTINCT event_id) FROM cli_funnel_events "
                    "WHERE install_id LIKE 'sigterm-%%'"
                )
                distinct = cur.fetchone()[0]
        assert total == n, f"expected {n} rows after SIGTERM, got {total}"
        assert distinct == n, f"expected {n} distinct event_ids, got {distinct}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        try:
            log_file.close()
        except Exception:
            pass
        try:
            log_path.unlink()
        except OSError:
            pass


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
