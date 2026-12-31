"""Durable anonymous CLI funnel event storage.

Render has no persistent disk today, so accepted ``/api/cli-events`` rows are
forwarded to Postgres when ``DATABASE_URL`` is set. When it is unset, the
process keeps the previous in-memory BoundedLRU (lost on restart/deploy).

Never stores email, company, AWS data, or tokens.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

FUNNEL_STAGES = ("first_start", "gated", "registered", "tool_used")
_FUNNEL_STAGE_FOR_EVENT = {
    "first_start": "first_start",
    "gated": "gated",
    "gated_tool_call": "gated",
    "registration_prompt_shown": "gated",
    "registered": "registered",
    "register_success": "registered",
    "tool_used": "tool_used",
}

_CLI_EVENT_STAGES_MAX = 100_000
_cli_event_stages: Any = None
_cli_event_memory_rows: list[dict[str, Any]] = []
_cli_event_stages_lock = threading.RLock()
_schema_ready = False
_schema_lock = threading.Lock()

# Tests inject a fake connector so the suite never talks to a real database.
_connect_override: Any = None


def set_connect_override_for_tests(connector: Any) -> None:
    """Replace the Postgres connector (tests only)."""
    global _connect_override
    _connect_override = connector


def database_url() -> str:
    return (os.environ.get("DATABASE_URL") or "").strip()


def using_postgres() -> bool:
    return bool(database_url())


def _cli_event_stages_store() -> Any:
    global _cli_event_stages
    if _cli_event_stages is None:
        from .security import BoundedLRU

        _cli_event_stages = BoundedLRU(_CLI_EVENT_STAGES_MAX)
    return _cli_event_stages


def reset_cli_event_store_for_tests() -> None:
    """Clear in-memory funnel stage store and schema flag (tests only)."""
    global _cli_event_stages, _schema_ready, _cli_event_memory_rows
    with _cli_event_stages_lock:
        _cli_event_stages = None
        _cli_event_memory_rows = []
    _schema_ready = False
    set_connect_override_for_tests(None)


def parse_since(raw: str | None) -> float | None:
    """Parse ``since`` as unix seconds or ISO-8601. None means no filter."""
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    iso = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError as exc:
        raise ValueError("since must be a unix timestamp or ISO-8601 datetime.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _memory_record(record: dict[str, Any]) -> None:
    stage = _FUNNEL_STAGE_FOR_EVENT.get(str(record["event"]))
    install_id = str(record["install_id"])
    with _cli_event_stages_lock:
        _cli_event_memory_rows.append(dict(record))
        if not stage:
            return
        store = _cli_event_stages_store()
        existing = set(store.get(install_id) or ())
        existing.add(stage)
        store[install_id] = frozenset(existing)


def _memory_counts(*, since: float | None = None) -> dict[str, Any]:
    counts = {stage: 0 for stage in FUNNEL_STAGES}
    seen: dict[str, set[str]] = {}
    with _cli_event_stages_lock:
        if since is None:
            store = _cli_event_stages_store()
            for install_id, stages in store.items():
                seen[str(install_id)] = set(stages)
        else:
            for row in _cli_event_memory_rows:
                if float(row.get("timestamp") or 0) < since:
                    continue
                stage = _FUNNEL_STAGE_FOR_EVENT.get(str(row.get("event") or ""))
                install_id = str(row.get("install_id") or "")
                if not install_id:
                    continue
                bucket = seen.setdefault(install_id, set())
                if stage:
                    bucket.add(stage)
        for stages in seen.values():
            for stage in stages:
                if stage in counts:
                    counts[stage] += 1
        installs = len(seen)
    return {
        "ok": True,
        "installs": installs,
        "funnel": counts,
        "stages": list(FUNNEL_STAGES),
        "since": since,
        "storage": "memory",
    }


def _connect():
    if _connect_override is not None:
        return _connect_override()
    url = database_url()
    if not url:
        raise RuntimeError("DATABASE_URL is unset")
    parsed = urlparse(url)
    if parsed.scheme not in {"postgres", "postgresql"}:
        raise RuntimeError("DATABASE_URL must be a postgres:// or postgresql:// URL")
    import psycopg

    # Render internal URLs often omit sslmode; require TLS on public hosts.
    kwargs: dict[str, Any] = {}
    if "sslmode=" not in url and parsed.hostname not in {None, "localhost", "127.0.0.1"}:
        kwargs["sslmode"] = "require"
    return psycopg.connect(url, **kwargs)


_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS cli_funnel_events (
    id BIGSERIAL PRIMARY KEY,
    install_id TEXT NOT NULL,
    event TEXT NOT NULL,
    tool TEXT,
    version TEXT NOT NULL,
    mode TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS cli_funnel_events_ts_idx ON cli_funnel_events (ts);
CREATE INDEX IF NOT EXISTS cli_funnel_events_install_idx ON cli_funnel_events (install_id);
"""


def ensure_schema() -> None:
    global _schema_ready
    if _schema_ready or not using_postgres():
        return
    with _schema_lock:
        if _schema_ready:
            return
        with _connect() as conn:
            with conn.cursor() as cur:
                cur.execute(_CREATE_SQL)
            conn.commit()
        _schema_ready = True


def _postgres_insert(record: dict[str, Any]) -> None:
    ensure_schema()
    ts = datetime.fromtimestamp(float(record["timestamp"]), tz=timezone.utc)
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cli_funnel_events
                    (install_id, event, tool, version, mode, ts)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    record["install_id"],
                    record["event"],
                    record.get("tool") or None,
                    record["version"],
                    record["mode"],
                    ts,
                ),
            )
        conn.commit()


def _postgres_counts(*, since: float | None = None) -> dict[str, Any]:
    ensure_schema()
    counts = {stage: 0 for stage in FUNNEL_STAGES}
    params: list[Any] = []
    where = ""
    if since is not None:
        where = "WHERE ts >= %s"
        params.append(datetime.fromtimestamp(since, tz=timezone.utc))
    sql = f"""
        SELECT install_id, event
        FROM cli_funnel_events
        {where}
    """
    seen: dict[str, set[str]] = {}
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            rows = cur.fetchall()
    for install_id, event in rows:
        stage = _FUNNEL_STAGE_FOR_EVENT.get(str(event))
        bucket = seen.setdefault(str(install_id), set())
        if stage:
            bucket.add(stage)
    for stages in seen.values():
        for stage in stages:
            if stage in counts:
                counts[stage] += 1
    return {
        "ok": True,
        "installs": len(seen),
        "funnel": counts,
        "stages": list(FUNNEL_STAGES),
        "since": since,
        "storage": "postgres",
    }


def record_cli_event(payload: dict[str, str], *, timestamp: float | None = None) -> dict[str, Any]:
    """Store a validated CLI event and return the JSON log record."""
    ts = float(timestamp if timestamp is not None else time.time())
    record = {
        "install_id": payload["install_id"],
        "event": payload["event"],
        "tool": payload.get("tool") or "",
        "version": payload["version"],
        "mode": payload["mode"],
        "timestamp": ts,
    }
    # Always keep the in-process view so a DB blip still has current-process data.
    _memory_record(record)
    if using_postgres():
        try:
            _postgres_insert(record)
        except Exception as exc:  # noqa: BLE001 — never fail the public endpoint
            logger.warning(
                "cli_event postgres insert failed: %s", type(exc).__name__
            )
    return record


def funnel_counts_by_install(*, since: float | None = None) -> dict[str, Any]:
    """Unique install_id counts per funnel stage."""
    if using_postgres():
        try:
            return _postgres_counts(since=since)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "cli_event postgres funnel read failed: %s", type(exc).__name__
            )
            report = _memory_counts(since=since)
            report["storage"] = "memory_fallback"
            return report
    return _memory_counts(since=since)
