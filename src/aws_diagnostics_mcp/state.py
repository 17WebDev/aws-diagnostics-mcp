"""Per-session scan state shared by the diagnostic tools.

Each MCP session (one stdio process, or one Streamable HTTP ``mcp-session-id``)
gets its own SessionState, so concurrent remote users never see or overwrite
each other's AWS connection, inventory, or findings. Sessions idle for longer
than ``MCP_SESSION_TTL_SECONDS`` (default 1800, matching the MCP SDK's own
30-minute idle timeout) are dropped, along with their temporary credentials.

In remote / OAuth mode each session is bound to the authenticated OAuth identity
(``sub`` / email) that created it, and to the AWS ``role_arn`` + ``external_id``
used for ``AssumeRole``. Another Bearer token / caller cannot reuse that session.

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
from .security import (
    DEFAULT_MAX_DOWNLOADS,
    DEFAULT_MAX_SESSIONS,
    BoundedLRU,
    _env_int,
)

DEFAULT_SESSION_KEY = "local-stdio"


class SessionAccessDenied(PermissionError):
    """Caller OAuth identity does not match the session's bound identity."""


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
    # Bound on first authenticated request; subsequent callers must match.
    oauth_sub: str | None = None
    oauth_email: str | None = None
    # Bound when connect_and_inventory assumes a cross-account role.
    role_arn: str | None = None
    external_id: str | None = None


@dataclass
class Download:
    data: bytes
    filename: str
    content_type: str
    expires_at: float  # time.monotonic()


_sessions: BoundedLRU[str, SessionState] = BoundedLRU(
    _env_int("MCP_MAX_SESSIONS", DEFAULT_MAX_SESSIONS)
)
_downloads: BoundedLRU[str, Download] = BoundedLRU(
    _env_int("MCP_MAX_DOWNLOADS", DEFAULT_MAX_DOWNLOADS)
)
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


def peek_session(key: str) -> SessionState | None:
    """Return an existing session without creating one or refreshing TTL."""
    now = time.monotonic()
    with _lock:
        _cleanup_locked(now)
        return _sessions.get(key)


def drop_session(key: str) -> None:
    with _lock:
        _sessions.pop(key, None)


def session_count() -> int:
    with _lock:
        _cleanup_locked(time.monotonic())
        return len(_sessions)


def reset_sessions_for_tests() -> None:
    """Clear all in-memory sessions and downloads (tests only)."""
    with _lock:
        _sessions.clear()
        _downloads.clear()
        _sessions.get_or_set_maxsize(_env_int("MCP_MAX_SESSIONS", DEFAULT_MAX_SESSIONS))
        _downloads.get_or_set_maxsize(_env_int("MCP_MAX_DOWNLOADS", DEFAULT_MAX_DOWNLOADS))
    set_current_session(DEFAULT_SESSION_KEY)


def sessions_store_for_tests() -> BoundedLRU[str, SessionState]:
    return _sessions


def downloads_store_for_tests() -> BoundedLRU[str, Download]:
    return _downloads


def oauth_identity_key(
    *,
    sub: str | None = None,
    email: str | None = None,
    token_fp: str | None = None,
) -> str | None:
    """Stable identity key for session binding.

    Priority:
    1. ``token_fp`` — fingerprint of the concrete Bearer string (covers legacy
       tokens that still have ``sub`` = email, so two old tokens for the same
       address cannot share a session while the same token keeps working).
    2. Opaque ``tok_…`` sub or ``apikey:ost_…`` key id.

    Email alone is never used — including when a legacy token's ``sub`` claim
    is the email address.
    """
    if token_fp is not None:
        fp = str(token_fp).strip()
        if fp:
            return fp if fp.startswith("atp_") else f"atp_{fp}"
    if sub is not None:
        value = str(sub).strip()
        if value.startswith("tok_") or value.startswith("apikey:"):
            return value
        # Legacy email-shaped ``sub`` without a token fingerprint must not bind.
    _ = email  # retained for call-site compatibility; never a binding key
    return None


def api_key_identity(key: str | None) -> str | None:
    """Session-binding identity for a personalized ``ost_…`` API key (not email)."""
    if not key:
        return None
    value = str(key).strip()
    if value.startswith("ost_"):
        return f"apikey:{value}"
    return None


def bind_or_verify_oauth(
    key: str,
    *,
    sub: str | None = None,
    email: str | None = None,
    token_fp: str | None = None,
) -> SessionState:
    """Bind the session to an opaque auth identity, or reject a mismatched caller.

    Identity is the access-token fingerprint (preferred), opaque ``tok_…`` sub,
    or ``apikey:ost_…`` — never email alone (including legacy email ``sub``).

    - Unbound session + identity present → bind ``oauth_sub`` / ``oauth_email``.
    - Bound session + matching identity → allow (refresh last_access via get_session).
    - Bound session + missing / different identity → ``SessionAccessDenied``.
    - Unbound session + no identity → allow (local stdio / open directory review).
    """
    identity = oauth_identity_key(sub=sub, email=email, token_fp=token_fp)
    sess = get_session(key)
    with _lock:
        if sess.oauth_sub:
            if identity is None:
                raise SessionAccessDenied(
                    "This MCP session is bound to an authenticated OAuth identity; "
                    "a matching Bearer token is required."
                )
            if identity != sess.oauth_sub:
                raise SessionAccessDenied(
                    "OAuth identity does not match the identity bound to this MCP session."
                )
            return sess
        if identity is not None:
            sess.oauth_sub = identity
            # Email is metadata only (logging); it is not the session binding key.
            email_meta = (email or "").strip().lower()
            sess.oauth_email = email_meta or None
        return sess


def bind_aws_role(*, role_arn: str, external_id: str, key: str | None = None) -> SessionState:
    """Bind the assumed role ARN + external_id to the session (and its OAuth identity)."""
    sess = get_session(key)
    with _lock:
        # If already bound to a different role/external_id under the same session, refuse reuse.
        if sess.role_arn and sess.role_arn != role_arn:
            raise SessionAccessDenied("This MCP session is already bound to a different AWS role_arn.")
        if sess.external_id and sess.external_id != external_id:
            raise SessionAccessDenied("This MCP session is already bound to a different external_id.")
        sess.role_arn = role_arn
        sess.external_id = external_id
        return sess


def session_owns_aws_binding(key: str, *, role_arn: str | None, external_id: str | None) -> bool:
    """True when the session's bound role/external_id match the provided values."""
    sess = peek_session(key)
    if sess is None:
        return False
    if not sess.role_arn or not sess.external_id:
        return False
    return sess.role_arn == role_arn and sess.external_id == external_id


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
