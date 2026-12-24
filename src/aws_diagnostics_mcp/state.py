"""Per-session scan state shared by the five tools.

Each MCP session (one stdio process, or one Streamable HTTP ``mcp-session-id``)
gets its own SessionState, so concurrent remote users never see or overwrite
each other's AWS connection, inventory, or findings. Sessions idle for longer
than ``MCP_SESSION_TTL_SECONDS`` (default 1800, matching the MCP SDK's own
30-minute idle timeout) are dropped, along with their temporary credentials.

``RESULTS`` and ``INVENTORY`` are kept as module-level names for backward
compatibility, but they are proxies that resolve to the *current* session's
dictionaries, so existing tool code keeps working unchanged.

State lives only in memory. It is never written to disk or sent anywhere
unless the user explicitly opts in to lead capture, and even then only the
aggregate summary is sent.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections.abc import Iterator, MutableMapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from .models import Finding, ToolResult

DEFAULT_SESSION_KEY = "local-stdio"


def is_remote_mode() -> bool:
    """True when the server runs as a hosted remote MCP (Streamable HTTP)."""
    return os.environ.get("MCP_REMOTE_MODE", "").strip().lower() in {"1", "true", "yes", "on"}


def _env_seconds(name: str, default: float) -> float:
    try:
        return max(60.0, float(os.environ.get(name, str(default))))
    except ValueError:
        return default


def session_ttl_seconds() -> float:
    return _env_seconds("MCP_SESSION_TTL_SECONDS", 1800.0)


def download_ttl_seconds() -> float:
    return _env_seconds("MCP_DOWNLOAD_TTL_SECONDS", 900.0)


@dataclass
class SessionState:
    results: dict[str, ToolResult] = field(default_factory=dict)
    inventory: dict[str, Any] = field(default_factory=dict)
    connection: Any = None
    demo_mode: bool = False
    last_access: float = field(default_factory=time.monotonic)


@dataclass
class Download:
    data: bytes
    filename: str
    content_type: str
    expires_at: float  # time.monotonic()


_sessions: dict[str, SessionState] = {}
_downloads: dict[str, Download] = {}
_lock = threading.RLock()
_current_key: ContextVar[str] = ContextVar("aws_diagnostics_session_key", default=DEFAULT_SESSION_KEY)


def set_current_session(key: str) -> None:
    _current_key.set(key or DEFAULT_SESSION_KEY)


def current_session_key() -> str:
    return _current_key.get()


def _cleanup_locked(now: float) -> None:
    ttl = session_ttl_seconds()
    for key in [k for k, s in _sessions.items() if now - s.last_access > ttl]:
        del _sessions[key]
    for tok in [t for t, d in _downloads.items() if d.expires_at <= now]:
        del _downloads[tok]


def cleanup_expired() -> None:
    with _lock:
        _cleanup_locked(time.monotonic())


def get_session(key: str | None = None) -> SessionState:
    key = key or current_session_key()
    now = time.monotonic()
    with _lock:
        _cleanup_locked(now)
        sess = _sessions.get(key)
        if sess is None:
            sess = _sessions[key] = SessionState()
        sess.last_access = now
        return sess


def drop_session(key: str) -> None:
    with _lock:
        _sessions.pop(key, None)


def session_count() -> int:
    with _lock:
        _cleanup_locked(time.monotonic())
        return len(_sessions)


class _SessionDictProxy(MutableMapping):
    """Dict-like view of one attribute of the current session's state."""

    def __init__(self, attr: str) -> None:
        self._attr = attr

    def _d(self) -> dict:
        return getattr(get_session(), self._attr)

    def __getitem__(self, key):
        return self._d()[key]

    def __setitem__(self, key, value) -> None:
        self._d()[key] = value

    def __delitem__(self, key) -> None:
        del self._d()[key]

    def __iter__(self) -> Iterator:
        return iter(list(self._d()))

    def __len__(self) -> int:
        return len(self._d())

    def __repr__(self) -> str:
        return f"<session {current_session_key()!r} {self._attr}: {self._d()!r}>"


RESULTS: MutableMapping[str, ToolResult] = _SessionDictProxy("results")
INVENTORY: MutableMapping[str, Any] = _SessionDictProxy("inventory")


def save_result(result: ToolResult) -> None:
    RESULTS[result.tool] = result


def set_demo_mode(enabled: bool = True) -> None:
    get_session().demo_mode = bool(enabled)


def is_demo_mode() -> bool:
    sess = get_session()
    if sess.demo_mode:
        return True
    return bool(sess.inventory.get("demo_mode"))


def all_findings() -> list[Finding]:
    out: list[Finding] = []
    for res in list(RESULTS.values()):
        out.extend(res.findings)
    return out


# --- short-lived in-memory report downloads (remote mode) -------------------

def store_download(data: bytes, filename: str, content_type: str = "application/pdf") -> tuple[str, float]:
    token = secrets.token_urlsafe(32)
    ttl = download_ttl_seconds()
    with _lock:
        _cleanup_locked(time.monotonic())
        _downloads[token] = Download(data=data, filename=filename, content_type=content_type,
                                     expires_at=time.monotonic() + ttl)
    return token, ttl


def get_download(token: str) -> Download | None:
    with _lock:
        _cleanup_locked(time.monotonic())
        return _downloads.get(token)
