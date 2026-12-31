"""Durable funnel store, marker-after-send, and mocked hosted-bridge timeouts."""

from __future__ import annotations

import json
import time
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from aws_diagnostics_mcp import registration
from aws_diagnostics_mcp.cli_events_store import (
    funnel_counts_by_install,
    parse_since,
    record_cli_event,
    reset_cli_event_store_for_tests,
    set_connect_override_for_tests,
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
    set_local_runtime(False)
    yield
    reset_cli_event_store_for_tests()
    clear_state_for_tests()


class _FakeCursor:
    def __init__(self, store: list[tuple[Any, ...]]) -> None:
        self.store = store
        self._rows: list[tuple[Any, ...]] = []

    def execute(self, sql: str, params: Any = None) -> None:
        text = " ".join(sql.split()).lower()
        if text.startswith("create "):
            return
        if text.startswith("insert "):
            self.store.append(tuple(params or ()))
            return
        if "from cli_funnel_events" in text:
            rows = [(row[0], row[1]) for row in self.store]
            if params:
                since = params[0]
                rows = [
                    (row[0], row[1])
                    for row in self.store
                    if row[5] >= since
                ]
            self._rows = rows

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, *a: Any) -> None:
        return None


class _FakeConn:
    def __init__(self, store: list[tuple[Any, ...]]) -> None:
        self.store = store

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self.store)

    def commit(self) -> None:
        return None

    def __enter__(self) -> "_FakeConn":
        return self

    def __exit__(self, *a: Any) -> None:
        return None


def test_postgres_store_survives_memory_reset(monkeypatch: pytest.MonkeyPatch) -> None:
    rows: list[tuple[Any, ...]] = []
    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    set_connect_override_for_tests(lambda: _FakeConn(rows))
    record_cli_event(
        {
            "event": "first_start",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "inst-1",
        },
        timestamp=1_700_000_000,
    )
    record_cli_event(
        {
            "event": "gated",
            "version": "0.2.4",
            "mode": "local",
            "install_id": "inst-1",
        },
        timestamp=1_700_000_100,
    )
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


def test_parse_since_iso_and_unix() -> None:
    assert parse_since(None) is None
    assert parse_since("1700000000") == 1700000000.0
    ts = parse_since("2026-12-01T00:00:00Z")
    assert ts is not None and ts > 0
    with pytest.raises(ValueError):
        parse_since("not-a-date")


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
        future = client.get(
            "/api/cli-events/funnel?since=9999999999",
            headers={"Authorization": "Bearer admin-secret"},
        )
    assert future.status_code == 200
    assert future.json()["funnel"]["first_start"] == 0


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
    monkeypatch.setattr(registration, "is_unlocked", lambda: True)

    async def boom(*a: Any, **k: Any) -> None:
        from aws_diagnostics_mcp.hosted_bridge import BridgeError

        raise BridgeError("probe failed")

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.probe_hosted_bridge", boom
    )
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    run.assert_called_once_with()


def test_hosted_bridge_mid_session_death_falls_back_to_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", "1")
    registration.store_cli_access_token("fresh.tok", expires_in=3600)
    monkeypatch.setattr(registration, "is_unlocked", lambda: True)

    async def ok_probe(*a: Any, **k: Any) -> None:
        return None

    async def die(*a: Any, **k: Any) -> None:
        from aws_diagnostics_mcp.hosted_bridge import BridgeError

        raise BridgeError("host died mid-session")

    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.probe_hosted_bridge", ok_probe
    )
    monkeypatch.setattr(
        "aws_diagnostics_mcp.hosted_bridge.run_hosted_bridge_with_bearer", die
    )
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    run.assert_called_once_with()


def test_bridge_read_timeout_is_scan_length() -> None:
    assert registration.BRIDGE_CONNECT_TIMEOUT_SECONDS == 3.0
    assert registration.BRIDGE_INIT_READ_TIMEOUT_SECONDS == 3.0
    assert registration.BRIDGE_READ_TIMEOUT_SECONDS >= 120.0
    assert not hasattr(registration, "BRIDGE_OVERALL_TIMEOUT_SECONDS")
