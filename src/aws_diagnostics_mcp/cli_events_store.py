"""Durable anonymous CLI funnel event storage.

Render has no persistent disk today, so accepted ``/api/cli-events`` rows are
forwarded to Postgres when ``DATABASE_URL`` is set. When it is unset, the
process keeps a capped in-memory ring buffer (lost on restart/deploy).

Writes never block the request path: ``record_cli_event`` enqueues and returns
immediately; a background worker drains the queue with short DB timeouts.
During a DB outage, events stay in a bounded memory buffer and flush when the
DB recovers. Graceful shutdown drains the queue with a bounded wait.

Never stores email, company, AWS data, or tokens.
"""

from __future__ import annotations

import atexit
import logging
import math
import os
import threading
import time
import uuid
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
SHUTDOWN_FLUSH_SECONDS = 5.0
# Must fit in signed int64 (pg_advisory_lock(bigint)).
_SCHEMA_ADVISORY_LOCK_KEY = 0x0A45_D146_7C11_E001  # 740227814431776769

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
_atexit_registered = False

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

    Rejects NaN, Infinity, out-of-range, and timestamps more than one day in
    the future with ``ValueError``.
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
            return _validate_since_timestamp(value)

    iso = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError as exc:
        raise ValueError("since must be a unix timestamp or ISO-8601 datetime.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _validate_since_timestamp(parsed.timestamp())


def _validate_since_timestamp(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("since must be a finite unix timestamp or ISO-8601 datetime.")
    if value < 0 or value > 1_000_000_000_000:
        raise ValueError("since is out of range.")
    # More than one day ahead of "now" is almost certainly a client mistake.
    if value > time.time() + 86_400:
        raise ValueError("since cannot be more than one day in the future.")
    return float(value)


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


def _counts_from_rows(rows: list[dict[str, Any]], *, since: float) -> dict[str, Any]:
    counts = {stage: 0 for stage in FUNNEL_STAGES}
    seen: dict[str, set[str]] = {}
    for row in rows:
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
    return {
        "ok": True,
        "installs": len(seen),
        "funnel": counts,
        "stages": list(FUNNEL_STAGES),
        "since": None if since == 0.0 else since,
        "storage": "memory",
    }


def _memory_counts(*, since: float | None = None) -> dict[str, Any]:
    """Count from the ring buffer.

    ``since=None`` matches ``since=0`` so default reports include every buffered
    row (important during a Postgres outage when the stage LRU was never filled).
    """
    effective = 0.0 if since is None else float(since)
    with _cli_event_stages_lock:
        rows = [dict(row) for row in _cli_event_memory_rows]
    report = _counts_from_rows(rows, since=effective)
    report["since"] = since
    return report


def _merge_funnel_reports(primary: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Union distinct install coverage from two funnel snapshots (best-effort)."""
    # Without per-install sets we can only take the max per stage / installs.
    # That under-counts when the same install is only in one side, but never
    # under-counts relative to either side alone — enough for the lag window.
    merged = dict(primary)
    funnel = dict(primary.get("funnel") or {})
    extra_funnel = extra.get("funnel") or {}
    for stage in FUNNEL_STAGES:
        funnel[stage] = max(int(funnel.get(stage) or 0), int(extra_funnel.get(stage) or 0))
    merged["funnel"] = funnel
    merged["installs"] = max(int(primary.get("installs") or 0), int(extra.get("installs") or 0))
    return merged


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
        # Bound statement runtime via libpq options (SET ... %s is invalid SQL).
        "options": f"-c statement_timeout={STATEMENT_TIMEOUT_MS}",
    }
    if "sslmode=" not in url and parsed.hostname not in {None, "localhost", "127.0.0.1"}:
        kwargs["sslmode"] = "require"
    conn = psycopg.connect(url, **kwargs)
    try:
        with conn.cursor() as cur:
            # Reinforce timeout with a parameterized GUC setter (valid SQL).
            cur.execute(
                "SELECT set_config('statement_timeout', %s, false)",
                (str(STATEMENT_TIMEOUT_MS),),
            )
        conn.commit()
    except Exception:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
        raise
    return conn


# New installs get event_id from day one. Existing tables are migrated below
# before indexes that reference event_id are created.
_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS cli_funnel_events (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID,
    install_id TEXT NOT NULL,
    event TEXT NOT NULL,
    tool TEXT,
    version TEXT NOT NULL,
    mode TEXT NOT NULL,
    ts TIMESTAMPTZ NOT NULL
)
"""

# Safe when the column is missing (IF NOT EXISTS) and when it already exists.
_MIGRATE_EVENT_ID_SQL = """
ALTER TABLE cli_funnel_events ADD COLUMN IF NOT EXISTS event_id UUID;
UPDATE cli_funnel_events
    SET event_id = gen_random_uuid()
    WHERE event_id IS NULL;
ALTER TABLE cli_funnel_events ALTER COLUMN event_id SET NOT NULL
"""

_CREATE_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS cli_funnel_events_ts_idx ON cli_funnel_events (ts);
CREATE INDEX IF NOT EXISTS cli_funnel_events_install_idx ON cli_funnel_events (install_id);
CREATE UNIQUE INDEX IF NOT EXISTS cli_funnel_events_event_id_uidx
    ON cli_funnel_events (event_id)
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
                    cur.execute(_CREATE_TABLE_SQL)
                    # Existing deployments may predate event_id.
                    cur.execute(_MIGRATE_EVENT_ID_SQL)
                    cur.execute(_CREATE_INDEXES_SQL)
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


def _normalize_event_id(value: Any) -> str:
    """Return a canonical UUID string; generate one when missing/invalid."""
    text = str(value or "").strip()
    if text:
        try:
            return str(uuid.UUID(text))
        except ValueError:
            pass
    return str(uuid.uuid4())


def _postgres_insert_one(conn: Any, record: dict[str, Any]) -> None:
    ts = datetime.fromtimestamp(float(record["timestamp"]), tz=timezone.utc)
    event_id = _normalize_event_id(record.get("event_id"))
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO cli_funnel_events
                (event_id, install_id, event, tool, version, mode, ts)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (event_id) DO NOTHING
            """,
            (
                event_id,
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


def _is_permanent_row_error(exc: BaseException) -> bool:
    """True when retrying the same row cannot succeed (bad data, not outage)."""
    text = f"{type(exc).__name__}: {exc}".lower()
    markers = (
        "nul",
        "null character",
        "invalid byte",
        "unsupported unicode",
        "character encoding",
        "string contains null",
        "unsupported unicode escape",
    )
    return any(marker in text for marker in markers)


def _pop_pending(record: dict[str, Any]) -> None:
    with _cli_event_stages_lock:
        if _pending_writes and _pending_writes[0] is record:
            _pending_writes.popleft()
            return
        if _pending_writes and _pending_writes[0] == record:
            _pending_writes.popleft()
            return
        try:
            _pending_writes.remove(record)
        except ValueError:
            pass


def _ensure_worker() -> None:
    global _worker_thread, _atexit_registered
    with _worker_lock:
        if not _atexit_registered:
            atexit.register(_atexit_flush)
            _atexit_registered = True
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
    """Drain ``_pending_writes`` with short DB timeouts; drop permanent bad rows."""
    while not _worker_stop.is_set():
        _worker_wake.wait(timeout=1.0)
        _worker_wake.clear()
        if _worker_stop.is_set():
            break
        if not using_postgres():
            continue
        _drain_pending_once(stop_on_transient=True)


def _drain_pending_once(*, stop_on_transient: bool) -> None:
    """Process queued rows. Permanent errors drop the row; transient may stop."""
    while True:
        with _cli_event_stages_lock:
            if not _pending_writes:
                return
            record = _pending_writes[0]
        try:
            ensure_schema()
            with _connect() as conn:
                _postgres_insert_one(conn, record)
            _pop_pending(record)
            _clear_db_error()
        except Exception as exc:  # noqa: BLE001
            if _is_permanent_row_error(exc):
                logger.error(
                    "cli_event dropping unsavable row install_id=%s event=%s: %s",
                    record.get("install_id"),
                    record.get("event"),
                    type(exc).__name__,
                )
                _pop_pending(record)
                _set_db_error(exc)
                continue
            _set_db_error(exc)
            if stop_on_transient:
                # Back off so a wedged DB cannot spin the worker.
                _worker_stop.wait(0.5)
                return
            # Shutdown flush: leave remaining rows and stop.
            return


def flush_pending_writes(*, timeout: float = SHUTDOWN_FLUSH_SECONDS) -> int:
    """Block until the write queue drains or ``timeout`` elapses.

    Returns the number of rows still pending when the wait ends.
    """
    if not using_postgres():
        with _cli_event_stages_lock:
            return len(_pending_writes)
    _ensure_worker()
    deadline = time.time() + max(0.0, timeout)
    _worker_wake.set()
    while time.time() < deadline:
        with _cli_event_stages_lock:
            if not _pending_writes:
                return 0
        _worker_wake.set()
        # Also drain inline so shutdown does not depend solely on the thread.
        _drain_pending_once(stop_on_transient=False)
        with _cli_event_stages_lock:
            if not _pending_writes:
                return 0
        time.sleep(0.02)
    with _cli_event_stages_lock:
        return len(_pending_writes)


def flush_pending_writes_for_tests(timeout: float = 2.0) -> None:
    """Block until the write queue drains or timeout (tests only)."""
    flush_pending_writes(timeout=timeout)


def shutdown_cli_event_writer(*, timeout: float = SHUTDOWN_FLUSH_SECONDS) -> int:
    """Flush queued writes then stop the background worker."""
    remaining = flush_pending_writes(timeout=timeout)
    _worker_stop.set()
    _worker_wake.set()
    thread = _worker_thread
    if thread is not None and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=min(2.0, timeout))
    return remaining


def _atexit_flush() -> None:
    try:
        shutdown_cli_event_writer(timeout=SHUTDOWN_FLUSH_SECONDS)
    except Exception:  # noqa: BLE001 — never raise from atexit
        logger.exception("cli_event atexit flush failed")


def record_cli_event(payload: dict[str, str], *, timestamp: float | None = None) -> dict[str, Any]:
    """Accept a validated CLI event without blocking on the database.

    When Postgres is enabled the row is queued for a background worker and a
    capped ring buffer is kept only as an outage fallback. When Postgres is
    disabled the in-process BoundedLRU + ring buffer is the sole store.

    Each event carries a unique ``event_id`` (client UUID, or server-generated)
    so shutdown flush and the background writer cannot double-insert the same
    row (``ON CONFLICT DO NOTHING``).
    """
    ts = float(timestamp if timestamp is not None else time.time())
    record = {
        "event_id": _normalize_event_id(payload.get("event_id")),
        "install_id": payload["install_id"],
        "event": payload["event"],
        "tool": payload.get("tool") or "",
        "version": payload["version"],
        "mode": payload["mode"],
        "timestamp": ts,
    }
    if using_postgres():
        with _cli_event_stages_lock:
            # Outage / lag buffer — also feeds default funnel during outage.
            _cli_event_memory_rows.append(dict(record))
            _pending_writes.append(dict(record))
        _ensure_worker()
        _worker_wake.set()
        return record

    _memory_record(record)
    return record


def funnel_counts_by_install(*, since: float | None = None) -> dict[str, Any]:
    """Unique install_id counts per funnel stage.

    Default (``since=None``) includes every buffered in-memory row, matching
    ``since=0``. When Postgres is healthy, SQL aggregates are merged with the
    pending buffer so unflushed events still appear.
    """
    if using_postgres():
        buffered = _memory_counts(since=since)
        try:
            report = _postgres_counts(since=since)
            _clear_db_error()
            # Include not-yet-flushed rows in the default/lag window.
            with _cli_event_stages_lock:
                pending = len(_pending_writes)
            if pending:
                report = _merge_funnel_reports(report, buffered)
                report["storage"] = "postgres+buffer"
            return report
        except Exception as exc:  # noqa: BLE001
            _set_db_error(exc)
            buffered["storage"] = "memory_fallback"
            return buffered
    return _memory_counts(since=since)
