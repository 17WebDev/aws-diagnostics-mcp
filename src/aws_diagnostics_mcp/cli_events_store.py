"""Durable anonymous CLI funnel event storage.

Render has no persistent disk today, so accepted ``/api/cli-events`` rows are
forwarded to Postgres when ``DATABASE_URL`` is set. When it is unset, the
process keeps a capped in-memory ring buffer (lost on restart/deploy).

Writes never block the request path: ``record_cli_event`` enqueues and returns
immediately; a background worker drains the queue with short DB timeouts.
During a DB outage, events stay in a bounded memory buffer and flush when the
DB recovers.

Never stores email, company, AWS data, or tokens.
"""

from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import deque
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

# Cap in-process rows (memory-only mode and Postgres outage buffer).
FALLBACK_BUFFER_MAX = 10_000
_CLI_EVENT_STAGES_MAX = 100_000

CONNECT_TIMEOUT_SECONDS = 3.0
STATEMENT_TIMEOUT_MS = 2000
# Stable lock id for schema creation (avoid concurrent CREATE races).
_SCHEMA_ADVISORY_LOCK_KEY = 0xA45D_1467_C11E_0001

_cli_event_stages: Any = None
# Ring buffer: memory-only store and/or durable outage fallback.
_cli_event_memory_rows: deque[dict[str, Any]] = deque(maxlen=FALLBACK_BUFFER_MAX)
_pending_writes: deque[dict[str, Any]] = deque(maxlen=FALLBACK_BUFFER_MAX)
_cli_event_stages_lock = threading.RLock()
_schema_ready = False
_schema_lock = threading.Lock()

_worker_lock = threading.Lock()
_worker_thread: threading.Thread | None = None
_worker_wake = threading.Event()
_worker_stop = threading.Event()

# Last known DB health (exposed via /health). Cleared on successful ops.
_db_health_lock = threading.Lock()
_db_health: dict[str, Any] = {
    "enabled": False,
    "ok": True,
    "error": None,
    "pending": 0,
}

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


def get_db_health() -> dict[str, Any]:
    """Snapshot of funnel storage health for ``/health``."""
    with _db_health_lock:
        detail = dict(_db_health)
    with _cli_event_stages_lock:
        detail["pending"] = len(_pending_writes)
        detail["buffered"] = len(_cli_event_memory_rows)
    detail["enabled"] = using_postgres()
    detail["storage"] = "postgres" if using_postgres() else "memory"
    return detail


def _set_db_error(exc: BaseException | str) -> None:
    if isinstance(exc, BaseException):
        message = f"{type(exc).__name__}: {exc}"
    else:
        message = str(exc)
    logger.error("cli_event postgres error: %s", message)
    with _db_health_lock:
        _db_health["ok"] = False
        _db_health["error"] = message


def _clear_db_error() -> None:
    with _db_health_lock:
        _db_health["ok"] = True
        _db_health["error"] = None


def reset_cli_event_store_for_tests() -> None:
    """Clear in-memory funnel store, worker queue, and schema flag (tests only)."""
    global _cli_event_stages, _schema_ready, _cli_event_memory_rows, _pending_writes
    global _worker_thread
    _worker_stop.set()
    _worker_wake.set()
    thread = _worker_thread
    if thread is not None and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=2.0)
    with _worker_lock:
        _worker_thread = None
    _worker_stop.clear()
    _worker_wake.clear()
    with _cli_event_stages_lock:
        _cli_event_stages = None
        _cli_event_memory_rows = deque(maxlen=FALLBACK_BUFFER_MAX)
        _pending_writes = deque(maxlen=FALLBACK_BUFFER_MAX)
    _schema_ready = False
    with _db_health_lock:
        _db_health["ok"] = True
        _db_health["error"] = None
        _db_health["pending"] = 0
    set_connect_override_for_tests(None)


def parse_since(raw: str | None) -> float | None:
    """Parse ``since`` as unix seconds or ISO-8601. None means no filter.

    Rejects NaN, Infinity, and out-of-range timestamps with ``ValueError``.
    """
    text = (raw or "").strip()
    if not text:
        return None
    lower = text.lower()
    if lower in {
        "nan",
        "+nan",
        "-nan",
        "inf",
        "+inf",
        "-inf",
        "infinity",
        "+infinity",
        "-infinity",
    }:
        raise ValueError("since must be a finite unix timestamp or ISO-8601 datetime.")

    # Prefer ISO when the string looks like a datetime (avoids float("2026-12-01")).
    looks_iso = ("T" in text) or ("t" in text) or (":" in text) or (text.count("-") >= 2)
    if not looks_iso:
        try:
            value = float(text)
        except ValueError:
            pass
        else:
            if not math.isfinite(value):
                raise ValueError(
                    "since must be a finite unix timestamp or ISO-8601 datetime."
                )
            if value < 0 or value > 1_000_000_000_000:
                raise ValueError("since is out of range.")
            return float(value)

    iso = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError as exc:
        raise ValueError("since must be a unix timestamp or ISO-8601 datetime.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    ts = parsed.timestamp()
    if not math.isfinite(ts) or ts < 0 or ts > 1_000_000_000_000:
        raise ValueError("since is out of range.")
    return ts


def _memory_record(record: dict[str, Any]) -> None:
    """Record into the capped in-process stage index + ring buffer."""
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
    kwargs: dict[str, Any] = {
        "connect_timeout": int(CONNECT_TIMEOUT_SECONDS),
    }
    if "sslmode=" not in url and parsed.hostname not in {None, "localhost", "127.0.0.1"}:
        kwargs["sslmode"] = "require"
    # Bound statement runtime so a stuck query cannot freeze the process.
    kwargs["options"] = f"-c statement_timeout={STATEMENT_TIMEOUT_MS}"
    conn = psycopg.connect(url, **kwargs)
    try:
        with conn.cursor() as cur:
            cur.execute("SET statement_timeout TO %s", (STATEMENT_TIMEOUT_MS,))
        conn.commit()
    except Exception:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
        raise
    return conn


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
                cur.execute("SELECT pg_advisory_lock(%s)", (_SCHEMA_ADVISORY_LOCK_KEY,))
                try:
                    cur.execute(_CREATE_SQL)
                    conn.commit()
                finally:
                    try:
                        cur.execute(
                            "SELECT pg_advisory_unlock(%s)",
                            (_SCHEMA_ADVISORY_LOCK_KEY,),
                        )
                    except Exception:  # noqa: BLE001
                        pass
        _schema_ready = True


def _postgres_insert_one(conn: Any, record: dict[str, Any]) -> None:
    ts = datetime.fromtimestamp(float(record["timestamp"]), tz=timezone.utc)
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
    params: list[Any] = []
    where = ""
    if since is not None:
        where = "WHERE ts >= %s"
        params.append(datetime.fromtimestamp(since, tz=timezone.utc))

    # Map raw event names → funnel stages in SQL; COUNT DISTINCT per stage.
    sql = f"""
        SELECT
            COUNT(DISTINCT install_id) AS installs,
            COUNT(DISTINCT install_id) FILTER (
                WHERE event = 'first_start'
            ) AS first_start,
            COUNT(DISTINCT install_id) FILTER (
                WHERE event IN ('gated', 'gated_tool_call', 'registration_prompt_shown')
            ) AS gated,
            COUNT(DISTINCT install_id) FILTER (
                WHERE event IN ('registered', 'register_success')
            ) AS registered,
            COUNT(DISTINCT install_id) FILTER (
                WHERE event = 'tool_used'
            ) AS tool_used
        FROM cli_funnel_events
        {where}
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
    installs, first_start, gated, registered, tool_used = row or (0, 0, 0, 0, 0)
    return {
        "ok": True,
        "installs": int(installs or 0),
        "funnel": {
            "first_start": int(first_start or 0),
            "gated": int(gated or 0),
            "registered": int(registered or 0),
            "tool_used": int(tool_used or 0),
        },
        "stages": list(FUNNEL_STAGES),
        "since": since,
        "storage": "postgres",
    }


def _ensure_worker() -> None:
    global _worker_thread
    with _worker_lock:
        if _worker_thread is not None and _worker_thread.is_alive():
            return
        _worker_stop.clear()
        _worker_thread = threading.Thread(
            target=_worker_loop,
            name="cli-events-pg-writer",
            daemon=True,
        )
        _worker_thread.start()


def _worker_loop() -> None:
    """Drain ``_pending_writes`` with short DB timeouts; re-queue on failure."""
    while not _worker_stop.is_set():
        _worker_wake.wait(timeout=1.0)
        _worker_wake.clear()
        if _worker_stop.is_set():
            break
        if not using_postgres():
            continue
        while True:
            with _cli_event_stages_lock:
                if not _pending_writes:
                    break
                record = _pending_writes[0]
            try:
                ensure_schema()
                with _connect() as conn:
                    _postgres_insert_one(conn, record)
                with _cli_event_stages_lock:
                    if _pending_writes and _pending_writes[0] is record:
                        _pending_writes.popleft()
                    elif _pending_writes and _pending_writes[0] == record:
                        _pending_writes.popleft()
                    else:
                        try:
                            _pending_writes.remove(record)
                        except ValueError:
                            pass
                _clear_db_error()
            except Exception as exc:  # noqa: BLE001 — keep buffering; retry later
                _set_db_error(exc)
                # Back off briefly so a wedged DB cannot spin the worker.
                _worker_stop.wait(0.5)
                break


def flush_pending_writes_for_tests(timeout: float = 2.0) -> None:
    """Block until the write queue drains or timeout (tests only)."""
    deadline = time.time() + timeout
    _worker_wake.set()
    while time.time() < deadline:
        with _cli_event_stages_lock:
            if not _pending_writes:
                return
        _worker_wake.set()
        time.sleep(0.02)


def record_cli_event(payload: dict[str, str], *, timestamp: float | None = None) -> dict[str, Any]:
    """Accept a validated CLI event without blocking on the database.

    When Postgres is enabled the row is queued for a background worker and a
    capped ring buffer is kept only as an outage fallback. When Postgres is
    disabled the in-process BoundedLRU + ring buffer is the sole store.
    """
    ts = float(timestamp if timestamp is not None else time.time())
    record = {
        "install_id": payload["install_id"],
        "event": payload["event"],
        "tool": payload.get("tool") or "",
        "version": payload["version"],
        "mode": payload["mode"],
        "timestamp": ts,
    }
    if using_postgres():
        with _cli_event_stages_lock:
            # Outage / lag buffer only — not a full durable replica in memory.
            _cli_event_memory_rows.append(dict(record))
            _pending_writes.append(dict(record))
        _ensure_worker()
        _worker_wake.set()
        return record

    _memory_record(record)
    return record


def funnel_counts_by_install(*, since: float | None = None) -> dict[str, Any]:
    """Unique install_id counts per funnel stage."""
    if using_postgres():
        try:
            report = _postgres_counts(since=since)
            _clear_db_error()
            return report
        except Exception as exc:  # noqa: BLE001
            _set_db_error(exc)
            report = _memory_counts(since=since)
            report["storage"] = "memory_fallback"
            return report
    return _memory_counts(since=since)
