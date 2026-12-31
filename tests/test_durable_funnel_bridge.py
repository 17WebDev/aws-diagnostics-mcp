"""Durable funnel store, marker-after-send, and mocked hosted-bridge timeouts."""

from __future__ import annotations

import json
import math
import time
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from aws_diagnostics_mcp import registration
from aws_diagnostics_mcp.cli_events_store import (
    FALLBACK_BUFFER_MAX,
    CONNECT_TIMEOUT_SECONDS,
    STATEMENT_TIMEOUT_MS,
    _SCHEMA_ADVISORY_LOCK_KEY,
    funnel_counts_by_install,
    flush_pending_writes_for_tests,
    get_db_health,
    parse_since,
    record_cli_event,
    reset_cli_event_store_for_tests,
    set_connect_override_for_tests,
)
from aws_diagnostics_mcp.hosted_bridge import (
    BridgeError,
    hosted_bridge_unavailable,
    mark_hosted_bridge_unavailable,
    probe_hosted_bridge,
    reset_hosted_bridge_unavailable_for_tests,
)
from aws_diagnostics_mcp.registration import (
    FUNNEL_OPT_OUT_ENV,
    FIRST_START_SENT_FILENAME,
    GATED_SENT_FILENAME,
    clear_state_for_tests,
    set_local_runtime,
)
import aws_diagnostics_mcp.server as server_mod


@pytest.fixture(autouse=True)
def _iso(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv(FUNNEL_OPT_OUT_ENV, raising=False)
    monkeypatch.delenv("MCP_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("MCP_KEY_SECRET", raising=False)
    monkeypatch.delenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", raising=False)
    clear_state_for_tests()
    reset_cli_event_store_for_tests()
    reset_hosted_bridge_unavailable_for_tests()
    set_local_runtime(False)
    yield
    reset_cli_event_store_for_tests()
    reset_hosted_bridge_unavailable_for_tests()
    clear_state_for_tests()


class _FakeCursor:
    def __init__(self, store: list[tuple[Any, ...]], *, hang: bool = False) -> None:
        self.store = store
        self.hang = hang
        self._rows: list[tuple[Any, ...]] = []
        self._one: tuple[Any, ...] | None = None
        self.executed: list[str] = []
        self.locked = False

    def execute(self, sql: str, params: Any = None) -> None:
        if self.hang:
            # Simulate a DB that accepts the connection then never answers.
            time.sleep(60)
        text = " ".join(sql.split()).lower()
        self.executed.append(text)
        if "pg_advisory_lock" in text:
            self.locked = True
            return
        if "pg_advisory_unlock" in text:
            self.locked = False
            return
        if text.startswith("set ") or "set_config" in text:
            return
        if text.startswith("create ") or text.startswith("alter ") or text.startswith("update "):
            return
        if text.startswith("insert "):
            row = tuple(params or ())
            # ON CONFLICT (event_id) DO NOTHING — event_id is params[0].
            if row and any(existing and existing[0] == row[0] for existing in self.store):
                return
            self.store.append(row)
            return
        if "count(distinct install_id)" in text:
            # params: (event_id, install_id, event, tool, version, mode, ts)
            rows = list(self.store)
            if params:
                since = params[0]
                rows = [row for row in rows if row[6] >= since]
            installs = len({row[1] for row in rows})
            first = len({row[1] for row in rows if row[2] == "first_start"})
            gated = len(
                {
                    row[1]
                    for row in rows
                    if row[2] in {"gated", "gated_tool_call", "registration_prompt_shown"}
                }
            )
            registered = len(
                {
                    row[1]
                    for row in rows
                    if row[2] in {"registered", "register_success"}
                }
            )
            tool_used = len({row[1] for row in rows if row[2] == "tool_used"})
            self._one = (installs, first, gated, registered, tool_used)
            return
        if "from cli_funnel_events" in text:
            rows = [(row[1], row[2]) for row in self.store]
            if params:
                since = params[0]
                rows = [
                    (row[1], row[2])
                    for row in self.store
                    if row[6] >= since
                ]
            self._rows = rows

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._one

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, *a: Any) -> None:
        return None


class _FakeConn:
    def __init__(
        self,
        store: list[tuple[Any, ...]],
        *,
        hang: bool = False,
        fail_insert: bool = False,
        fail_connect_times: int = 0,
    ) -> None:
        self.store = store
        self.hang = hang
        self.fail_insert = fail_insert
        self.fail_connect_times = fail_connect_times
        self.cursors: list[_FakeCursor] = []

    def cursor(self) -> _FakeCursor:
        cur = _FakeCursor(self.store, hang=self.hang)
        self.cursors.append(cur)
        if self.fail_insert:
            original = cur.execute

            def _execute(sql: str, params: Any = None) -> None:
                text = " ".join(sql.split()).lower()
                if text.startswith("insert "):
                    raise RuntimeError("permission denied for table cli_funnel_events")
                return original(sql, params)

            cur.execute = _execute  # type: ignore[method-assign]
        return cur

    def commit(self) -> None:
        return None

    def close(self) -> None:
        return None

    def __enter__(self) -> "_FakeConn":
        return self

    def __exit__(self, *a: Any) -> None:
        return None


def _payload(event: str = "first_start", install_id: str = "inst-1") -> dict[str, str]:
    return {
        "event": event,
        "version": "0.2.4",
        "mode": "local",
        "install_id": install_id,
    }


def test_postgres_store_survives_memory_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    rows: list[tuple[Any, ...]] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn(rows))
    record_cli_event(_payload("first_start"), timestamp=1_700_000_000)
    record_cli_event(_payload("gated"), timestamp=1_700_000_100)
    flush_pending_writes_for_tests()
    assert len(rows) == 2
    # Simulate process restart: drop memory, keep fake Postgres rows.
    reset_cli_event_store_for_tests()
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn(rows))
    report = funnel_counts_by_install()
    assert report["storage"] == "postgres"
    assert report["funnel"]["first_start"] == 1
    assert report["funnel"]["gated"] == 1
    later = funnel_counts_by_install(since=1_700_000_050)
    assert later["funnel"]["first_start"] == 0
    assert later["funnel"]["gated"] == 1


def test_db_timeouts_configured() -> None:
    assert CONNECT_TIMEOUT_SECONDS == 3.0
    assert STATEMENT_TIMEOUT_MS == 2000


def test_record_cli_event_returns_before_db_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Request path must enqueue only — never open a DB connection inline."""
    connects = {"n": 0}

    def connector() -> _FakeConn:
        connects["n"] += 1
        time.sleep(2.0)  # would blow the request budget if called inline
        return _FakeConn([])

    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(connector)
    started = time.perf_counter()
    record = record_cli_event(_payload(), timestamp=1_700_000_000)
    elapsed = time.perf_counter() - started
    assert record["event"] == "first_start"
    assert connects["n"] == 0
    assert elapsed < 0.5, f"record_cli_event blocked for {elapsed:.2f}s"
    # Stop the worker before it hits the slow connector.
    reset_cli_event_store_for_tests()


def test_outage_buffers_and_flushes_on_recover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows: list[tuple[Any, ...]] = []
    state = {"fail": True}
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")

    def connector() -> _FakeConn:
        return _FakeConn(rows, fail_insert=state["fail"])

    set_connect_override_for_tests(connector)
    record_cli_event(_payload("first_start", "inst-out"), timestamp=1_700_000_000)
    flush_pending_writes_for_tests(timeout=1.0)
    assert rows == []
    health = get_db_health()
    assert health["ok"] is False
    assert health["error"]
    assert health["pending"] >= 1

    state["fail"] = False
    # Wake the worker so it retries the buffered row.
    from aws_diagnostics_mcp import cli_events_store as store

    store._worker_wake.set()
    flush_pending_writes_for_tests(timeout=2.0)
    assert len(rows) == 1
    assert get_db_health()["ok"] is True


def test_schema_uses_advisory_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    rows: list[tuple[Any, ...]] = []
    conns: list[_FakeConn] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")

    def connector() -> _FakeConn:
        conn = _FakeConn(rows)
        conns.append(conn)
        return conn

    set_connect_override_for_tests(connector)
    record_cli_event(_payload(), timestamp=1_700_000_000)
    flush_pending_writes_for_tests()
    lock_sqls = [
        sql
        for conn in conns
        for cur in conn.cursors
        for sql in cur.executed
        if "pg_advisory_lock" in sql
    ]
    assert lock_sqls, "expected pg_advisory_lock during schema create"
    assert any(str(_SCHEMA_ADVISORY_LOCK_KEY) in sql or "%s" in sql for sql in lock_sqls)


def test_fallback_buffer_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    # Fail all inserts so rows stay in the outage ring only.
    set_connect_override_for_tests(lambda: _FakeConn([], fail_insert=True))
    for i in range(FALLBACK_BUFFER_MAX + 250):
        record_cli_event(
            _payload("first_start", f"inst-{i}"),
            timestamp=1_700_000_000 + i,
        )
    from aws_diagnostics_mcp import cli_events_store as store

    with store._cli_event_stages_lock:
        assert len(store._cli_event_memory_rows) <= FALLBACK_BUFFER_MAX
        assert len(store._pending_writes) <= FALLBACK_BUFFER_MAX


def test_postgres_funnel_uses_sql_aggregates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows: list[tuple[Any, ...]] = []
    conns: list[_FakeConn] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")

    def connector() -> _FakeConn:
        conn = _FakeConn(rows)
        conns.append(conn)
        return conn

    set_connect_override_for_tests(connector)
    record_cli_event(_payload("first_start"), timestamp=1_700_000_000)
    record_cli_event(_payload("gated"), timestamp=1_700_000_100)
    flush_pending_writes_for_tests()
    report = funnel_counts_by_install()
    assert report["storage"] == "postgres"
    assert report["funnel"]["first_start"] == 1
    agg_sqls = [
        sql
        for conn in conns
        for cur in conn.cursors
        for sql in cur.executed
        if "count(distinct install_id)" in sql
    ]
    assert agg_sqls, "expected COUNT(DISTINCT) aggregate SQL for funnel"


def test_parse_since_iso_and_unix() -> None:
    assert parse_since(None) is None
    assert parse_since("1700000000") == 1700000000.0
    ts = parse_since("2026-12-01T00:00:00Z")
    assert ts is not None and ts > 0
    with pytest.raises(ValueError):
        parse_since("not-a-date")


def test_parse_since_rejects_nan_inf_out_of_range() -> None:
    for bad in ("nan", "NaN", "inf", "+inf", "-inf", "Infinity"):
        with pytest.raises(ValueError):
            parse_since(bad)
    with pytest.raises(ValueError):
        parse_since("-1")
    with pytest.raises(ValueError):
        parse_since(str(10**15))
    # More than one day in the future → reject (not 200 empty).
    future = str(time.time() + 86_400 * 2)
    with pytest.raises(ValueError, match="one day"):
        parse_since(future)
    assert math.isfinite(parse_since("1700000000") or 0)


def test_advisory_lock_key_fits_signed_bigint() -> None:
    assert -(2**63) <= _SCHEMA_ADVISORY_LOCK_KEY <= (2**63 - 1)


def test_outage_default_report_includes_buffer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")

    def boom() -> _FakeConn:
        raise RuntimeError("database is down")

    set_connect_override_for_tests(boom)
    from aws_diagnostics_mcp import cli_events_store as store

    # Pretend schema already exists so the read path hits the dead connector.
    store._schema_ready = True
    record_cli_event(_payload("first_start", "inst-buf"), timestamp=1_700_000_000)
    time.sleep(0.2)
    default = funnel_counts_by_install()
    since_zero = funnel_counts_by_install(since=0)
    assert default["storage"] == "memory_fallback"
    assert default["funnel"]["first_start"] == 1
    assert since_zero["funnel"]["first_start"] == 1


def test_nul_rejected_at_validation() -> None:
    body = json.dumps(
        {
            "event": "first_start",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "inst\x00bad",
        }
    ).encode()
    payload, err, status = registration.parse_cli_event_body(body)
    assert payload is None
    assert status == 400
    assert err and "invalid" in err.lower()


def test_permanent_row_error_does_not_block_queue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows: list[tuple[Any, ...]] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")

    class _NulConn(_FakeConn):
        def cursor(self) -> _FakeCursor:  # type: ignore[override]
            cur = super().cursor()
            original = cur.execute

            def _execute(sql: str, params: Any = None) -> None:
                text = " ".join(sql.split()).lower()
                if text.startswith("insert ") and params and any(
                    isinstance(p, str) and "\x00" in p for p in params
                ):
                    raise RuntimeError("unsupported Unicode escape sequence: \\u0000")
                return original(sql, params)

            cur.execute = _execute  # type: ignore[method-assign]
            return cur

    set_connect_override_for_tests(lambda: _NulConn(rows))
    # Bypass HTTP validation and inject a bad row ahead of a good one.
    from aws_diagnostics_mcp import cli_events_store as store

    bad = {
        "event_id": "11111111-1111-1111-1111-111111111111",
        "install_id": "bad\x00id",
        "event": "first_start",
        "tool": "",
        "version": "0.2.4",
        "mode": "local",
        "timestamp": 1_700_000_000.0,
    }
    good = {
        "event_id": "22222222-2222-2222-2222-222222222222",
        "install_id": "good-id",
        "event": "gated",
        "tool": "",
        "version": "0.2.4",
        "mode": "local",
        "timestamp": 1_700_000_001.0,
    }
    with store._cli_event_stages_lock:
        store._pending_writes.append(bad)
        store._pending_writes.append(good)
    store._ensure_worker()
    store._worker_wake.set()
    flush_pending_writes_for_tests(timeout=2.0)
    assert any(row[1] == "good-id" for row in rows)
    with store._cli_event_stages_lock:
        assert not any(
            "\x00" in str(item.get("install_id")) for item in store._pending_writes
        )


def test_shutdown_flush_drains_queue(monkeypatch: pytest.MonkeyPatch) -> None:
    from aws_diagnostics_mcp.cli_events_store import shutdown_cli_event_writer

    rows: list[tuple[Any, ...]] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn(rows))
    for i in range(100):
        record_cli_event(
            _payload("first_start", f"inst-flush-{i}"),
            timestamp=1_700_000_000 + i,
        )
    remaining = shutdown_cli_event_writer(timeout=5.0)
    assert remaining == 0
    assert len(rows) == 100


def test_event_id_dedupes_double_insert(monkeypatch: pytest.MonkeyPatch) -> None:
    """Same event_id must not create two Postgres rows (flush + worker race)."""
    rows: list[tuple[Any, ...]] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn(rows))
    eid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    payload = {**_payload("first_start", "dedupe-1"), "event_id": eid}
    record_cli_event(payload, timestamp=1_700_000_000)
    # Simulate a second enqueue of the same logical event (shutdown + worker).
    from aws_diagnostics_mcp import cli_events_store as store

    with store._cli_event_stages_lock:
        store._pending_writes.append(
            {
                "event_id": eid,
                "install_id": "dedupe-1",
                "event": "first_start",
                "tool": "",
                "version": "0.2.4",
                "mode": "local",
                "timestamp": 1_700_000_000.0,
            }
        )
    flush_pending_writes_for_tests(timeout=2.0)
    assert len(rows) == 1
    assert rows[0][0] == eid


def test_server_generates_event_id_when_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn([]))
    record = record_cli_event(_payload(), timestamp=1_700_000_000)
    assert record["event_id"]
    import uuid as _uuid

    _uuid.UUID(record["event_id"])  # raises if not a UUID
    reset_cli_event_store_for_tests()


def test_parse_cli_event_accepts_client_event_id() -> None:
    eid = "123e4567-e89b-12d3-a456-426614174000"
    body = json.dumps(
        {
            "event": "first_start",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "inst-1",
            "event_id": eid,
        }
    ).encode()
    payload, err, status = registration.parse_cli_event_body(body)
    assert status == 200
    assert err is None
    assert payload is not None
    assert payload["event_id"] == eid


def test_funnel_endpoint_since_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
    from aws_diagnostics_mcp.server import api_cli_events, api_cli_events_funnel

    reset_rate_limiters_for_tests()
    app = Starlette(
        routes=[
            Route("/api/cli-events", endpoint=api_cli_events, methods=["POST"]),
            Route("/api/cli-events/funnel", endpoint=api_cli_events_funnel, methods=["GET"]),
        ]
    )
    monkeypatch.setenv("MCP_ADMIN_TOKEN", "admin-secret")
    with TestClient(app) as client:
        client.post(
            "/api/cli-events",
            json={
                "event": "first_start",
                "version": "0.2.4",
                "mode": "local",
                "install_id": "inst-since",
            },
        )
        bad = client.get(
            "/api/cli-events/funnel?since=nope",
            headers={"Authorization": "Bearer admin-secret"},
        )
        assert bad.status_code == 400
        for since in ("nan", "inf", "-1", "9999999999"):
            resp = client.get(
                f"/api/cli-events/funnel?since={since}",
                headers={"Authorization": "Bearer admin-secret"},
            )
            assert resp.status_code == 400, since
        ok = client.get(
            "/api/cli-events/funnel?since=0",
            headers={"Authorization": "Bearer admin-secret"},
        )
    assert ok.status_code == 200
    assert ok.json()["funnel"]["first_start"] == 1


def test_health_exposes_db_permission_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from starlette.applications import Starlette
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from aws_diagnostics_mcp.server import health

    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn([], fail_insert=True))
    record_cli_event(_payload(), timestamp=1_700_000_000)
    flush_pending_writes_for_tests(timeout=1.0)

    app = Starlette(routes=[Route("/health", endpoint=health, methods=["GET"])])
    with TestClient(app) as client:
        resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["funnel_storage"]["ok"] is False
    assert "permission" in (body["funnel_storage"]["error"] or "").lower()


def test_funnel_report_cli_calls_server(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    class FakeResp:
        status_code = 200
        text = ""

        def json(self) -> dict[str, Any]:
            return {"ok": True, "funnel": {"first_start": 2}}

    class FakeClient:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def get(self, url: str, **kwargs: Any) -> FakeResp:
            captured["url"] = url
            captured["params"] = kwargs.get("params")
            captured["headers"] = kwargs.get("headers")
            return FakeResp()

    monkeypatch.setenv("MCP_ADMIN_TOKEN", "admin-secret")
    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    code = registration.print_funnel_report(
        since="2026-12-01T00:00:00Z",
        remote_url="https://mcp.oneseventech.com/mcp",
    )
    assert code == 0
    assert captured["url"] == "https://mcp.oneseventech.com/api/cli-events/funnel"
    assert captured["params"]["since"] == "2026-12-01T00:00:00Z"
    assert captured["headers"]["Authorization"] == "Bearer admin-secret"


def test_readme_admin_token_before_key_secret() -> None:
    from pathlib import Path

    readme = Path(__file__).resolve().parents[1] / "README.md"
    text = readme.read_text(encoding="utf-8")
    admin_at = text.find("MCP_ADMIN_TOKEN")
    key_at = text.find("`MCP_KEY_SECRET` | Fallback Bearer")
    assert admin_at != -1
    assert key_at != -1
    assert admin_at < key_at
    assert "prefer `MCP_ADMIN_TOKEN`" in text
    assert "otherwise `MCP_KEY_SECRET`" in text


def test_markers_written_only_after_successful_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FailClient:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        def __enter__(self) -> "FailClient":
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def post(self, *a: Any, **k: Any) -> Any:
            resp = MagicMock()
            resp.status_code = 503
            return resp

    monkeypatch.setenv("AWS_DIAGNOSTICS_CLI_EVENTS_URL", "http://127.0.0.1:9/api/cli-events")
    monkeypatch.setattr(registration.httpx, "Client", FailClient)
    registration.log_first_start_once(mode="local")
    registration.log_funnel_event("gated_tool_call", tool="cost_analyzer")
    deadline = time.time() + 2
    while time.time() < deadline:
        time.sleep(0.05)
    assert not registration._marker_exists(FIRST_START_SENT_FILENAME)
    assert not registration._marker_exists(GATED_SENT_FILENAME)


def test_opt_out_never_writes_markers(monkeypatch: pytest.MonkeyPatch) -> None:
    called = {"n": 0}

    class FakeClient:
        def __init__(self, *a: Any, **k: Any) -> None:
            called["n"] += 1

        def __enter__(self) -> "FakeClient":
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def post(self, *a: Any, **k: Any) -> Any:
            raise AssertionError("opt-out must not POST")

    monkeypatch.setenv(FUNNEL_OPT_OUT_ENV, "1")
    monkeypatch.setattr(registration.httpx, "Client", FakeClient)
    registration.log_first_start_once(mode="local")
    registration.log_funnel_event("gated_tool_call", tool="cost_analyzer")
    time.sleep(0.2)
    assert called["n"] == 0
    assert not registration._marker_exists(FIRST_START_SENT_FILENAME)
    assert not registration._marker_exists(GATED_SENT_FILENAME)


def test_hosted_bridge_probe_failure_falls_back_to_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", "1")
    registration.store_cli_access_token("fresh.tok", expires_in=3600)
    monkeypatch.setattr(server_mod, "is_unlocked", lambda: True)

    async def boom(*a: Any, **k: Any) -> None:
        raise BridgeError("probe failed")

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.probe_hosted_bridge", boom
    )
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    run.assert_called_once_with()
    assert hosted_bridge_unavailable()


def test_hosted_bridge_mid_session_death_falls_back_to_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", "1")
    registration.store_cli_access_token("fresh.tok", expires_in=3600)
    monkeypatch.setattr(server_mod, "is_unlocked", lambda: True)

    async def ok_probe(*a: Any, **k: Any) -> None:
        return None

    async def die(*a: Any, **k: Any) -> None:
        raise BridgeError("host died mid-session", failed_message={"replay": True})

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.probe_hosted_bridge", ok_probe
    )
    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.run_hosted_bridge_with_local_handoff",
        die,
    )
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    run.assert_called_once_with()
    assert hosted_bridge_unavailable()


def test_after_first_failure_later_calls_skip_probe_immediately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mark_hosted_bridge_unavailable()
    probe_calls = {"n": 0}

    async def counting_probe(*a: Any, **k: Any) -> None:
        probe_calls["n"] += 1
        raise AssertionError("probe must not run after sticky failure")

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.probe_hosted_bridge", counting_probe
    )
    started = time.perf_counter()
    ok = server_mod._try_hosted_bearer_bridge(
        "https://mcp.oneseventech.com/mcp", "tok"
    )
    elapsed = time.perf_counter() - started
    assert ok is False
    assert probe_calls["n"] == 0
    assert elapsed < 0.2


def test_probe_401_counts_as_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    import anyio

    class FakeResp:
        status_code = 401

    class FakeClient:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *a: Any) -> None:
            return None

        async def post(self, *a: Any, **k: Any) -> FakeResp:
            return FakeResp()

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.httpx.AsyncClient", FakeClient
    )

    async def _go() -> None:
        await probe_hosted_bridge(
            "https://mcp.oneseventech.com/mcp",
            "bad-token",
            connect_timeout=3.0,
            read_timeout=3.0,
        )

    with pytest.raises(BridgeError, match="rejected|401"):
        anyio.run(_go)
    assert hosted_bridge_unavailable()


def test_probe_403_counts_as_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    import anyio

    class FakeResp:
        status_code = 403

    class FakeClient:
        def __init__(self, *a: Any, **k: Any) -> None:
            pass

        async def __aenter__(self) -> "FakeClient":
            return self

        async def __aexit__(self, *a: Any) -> None:
            return None

        async def post(self, *a: Any, **k: Any) -> FakeResp:
            return FakeResp()

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.httpx.AsyncClient", FakeClient
    )

    async def _go() -> None:
        await probe_hosted_bridge(
            "https://mcp.oneseventech.com/mcp",
            "bad-token",
        )

    with pytest.raises(BridgeError, match="403"):
        anyio.run(_go)
    assert hosted_bridge_unavailable()


def test_local_handoff_on_hard_connection_error_without_replay() -> None:
    """Hard connection errors hand off to local; in-flight replay is not attempted."""
    import anyio

    handed: dict[str, Any] = {}

    async def local_runner(read_stream: Any, write_stream: Any, replay: Any) -> None:
        handed["replay"] = replay
        handed["ran"] = True

    async def fake_relay(*a: Any, **k: Any) -> None:
        raise BridgeError(
            "connection reset by peer",
            hard_connection_error=True,
            failed_message={"should_not_replay": True},
        )

    class _CM:
        async def __aenter__(self) -> tuple[Any, Any]:
            return MagicMock(), MagicMock()

        async def __aexit__(self, *a: Any) -> None:
            return None

    class _HttpClient(MagicMock):
        async def __aenter__(self) -> "_HttpClient":
            return self

        async def aclose(self) -> None:
            return None

    async def go() -> None:
        with (
            patch(
                "aws_diagnostics_mcp.hosted_bridge.stdio_server",
                return_value=_CM(),
            ),
            patch(
                "aws_diagnostics_mcp.hosted_bridge.create_mcp_http_client",
                return_value=_HttpClient(),
            ),
            patch(
                "aws_diagnostics_mcp.hosted_bridge._relay_stdio_until_remote_fails",
                fake_relay,
            ),
        ):
            from aws_diagnostics_mcp.hosted_bridge import (
                run_hosted_bridge_with_local_handoff,
            )

            await run_hosted_bridge_with_local_handoff(
                "https://mcp.oneseventech.com/mcp",
                "tok",
                local_runner=local_runner,
            )

    anyio.run(go)
    assert handed.get("ran") is True
    assert handed.get("replay") is None
    assert hosted_bridge_unavailable()


def test_soft_failure_does_not_mid_session_handoff() -> None:
    """Quiet-host / non-connection failures must not switch the same stdio session."""
    import anyio

    handed = {"n": 0}

    async def local_runner(*a: Any, **k: Any) -> None:
        handed["n"] += 1

    async def fake_relay(*a: Any, **k: Any) -> None:
        raise BridgeError("read timeout waiting for host")

    class _CM:
        async def __aenter__(self) -> tuple[Any, Any]:
            return MagicMock(), MagicMock()

        async def __aexit__(self, *a: Any) -> None:
            return None

    class _HttpClient(MagicMock):
        async def __aenter__(self) -> "_HttpClient":
            return self

        async def aclose(self) -> None:
            return None

    async def go() -> None:
        with (
            patch(
                "aws_diagnostics_mcp.hosted_bridge.stdio_server",
                return_value=_CM(),
            ),
            patch(
                "aws_diagnostics_mcp.hosted_bridge.create_mcp_http_client",
                return_value=_HttpClient(),
            ),
            patch(
                "aws_diagnostics_mcp.hosted_bridge._relay_stdio_until_remote_fails",
                fake_relay,
            ),
        ):
            from aws_diagnostics_mcp.hosted_bridge import (
                run_hosted_bridge_with_local_handoff,
            )

            with pytest.raises(BridgeError, match="read timeout"):
                await run_hosted_bridge_with_local_handoff(
                    "https://mcp.oneseventech.com/mcp",
                    "tok",
                    local_runner=local_runner,
                )

    anyio.run(go)
    assert handed["n"] == 0
    assert hosted_bridge_unavailable()


def test_bridge_read_timeout_is_scan_length() -> None:
    assert registration.BRIDGE_CONNECT_TIMEOUT_SECONDS == 3.0
    assert registration.BRIDGE_INIT_READ_TIMEOUT_SECONDS == 3.0
    assert registration.BRIDGE_READ_TIMEOUT_SECONDS >= 120.0
    assert not hasattr(registration, "BRIDGE_RESPONSE_WAIT_SECONDS")
    assert not hasattr(registration, "BRIDGE_OVERALL_TIMEOUT_SECONDS")


def test_bridge_stdin_close_exits_within_two_seconds() -> None:
    """Client stdin EOF must cancel the relay and close HTTP within ~2s."""
    import anyio

    class _HangRead:
        def __aiter__(self) -> "_HangRead":
            return self

        async def __anext__(self) -> Any:
            await anyio.sleep(60)
            raise StopAsyncIteration

    class _Write:
        async def send(self, item: Any) -> None:
            return None

    closed = {"n": 0}

    class _HttpClient:
        async def aclose(self) -> None:
            closed["n"] += 1

    async def go() -> None:
        from aws_diagnostics_mcp.hosted_bridge import _relay_stdio_until_remote_fails

        class _HttpCM:
            async def __aenter__(self) -> tuple[Any, Any, Any]:
                return _HangRead(), _Write(), None

            async def __aexit__(self, *a: Any) -> None:
                return None

        with patch(
            "aws_diagnostics_mcp.hosted_bridge.streamable_http_client",
            return_value=_HttpCM(),
        ):
            send, recv = anyio.create_memory_object_stream(8)
            await send.aclose()  # stdin EOF immediately
            started = time.perf_counter()
            await _relay_stdio_until_remote_fails(
                "https://mcp.oneseventech.com/mcp",
                _HttpClient(),
                recv,
                _Write(),
            )
            elapsed = time.perf_counter() - started
            assert elapsed < 2.0, f"stdin close took {elapsed:.2f}s"
            assert closed["n"] >= 1

    anyio.run(go)
