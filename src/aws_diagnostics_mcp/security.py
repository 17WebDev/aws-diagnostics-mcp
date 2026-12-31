"""Shared security primitives: bounded stores, rate limits, CSRF, honeypot, async HTTP."""

from __future__ import annotations

import hmac
import logging
import os
import secrets
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Generic, TypeVar

import httpx

logger = logging.getLogger(__name__)

K = TypeVar("K")
V = TypeVar("V")

# --- Body size / webhook timeouts -------------------------------------------

MAX_OAUTH_BODY_BYTES = 8_192
WEBHOOK_TIMEOUT_SECONDS = 5.0

# --- Bounded LRU ------------------------------------------------------------

DEFAULT_MAX_CLIENTS = 2_048
DEFAULT_MAX_AUTH_CODES = 4_096
DEFAULT_MAX_ISSUED_KEYS = 10_000
DEFAULT_MAX_SESSION_TO_KEY = 10_000
DEFAULT_MAX_SESSIONS = 2_048
DEFAULT_MAX_DOWNLOADS = 512


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        return max(1, int(str(raw).strip()))
    except ValueError:
        return default


class BoundedLRU(OrderedDict, Generic[K, V]):
    """Thread-unsafe size-capped LRU dict (callers must hold their own lock)."""

    def __init__(self, maxsize: int) -> None:
        super().__init__()
        self.maxsize = max(1, int(maxsize))

    def __setitem__(self, key: K, value: V) -> None:  # type: ignore[override]
        if key in self:
            self.move_to_end(key)
        super().__setitem__(key, value)
        while len(self) > self.maxsize:
            self.popitem(last=False)

    def get_or_set_maxsize(self, maxsize: int) -> None:
        self.maxsize = max(1, int(maxsize))
        while len(self) > self.maxsize:
            self.popitem(last=False)


# --- Rate limiting ----------------------------------------------------------

DEFAULT_SIGNUP_IP_LIMIT = 10
DEFAULT_SIGNUP_IP_WINDOW_SECONDS = 600.0  # 10 minutes
DEFAULT_SIGNUP_EMAIL_LIMIT = 5
DEFAULT_SIGNUP_EMAIL_WINDOW_SECONDS = 3600.0  # 1 hour
DEFAULT_CLI_EVENTS_IP_LIMIT = 300
DEFAULT_CLI_EVENTS_IP_WINDOW_SECONDS = 60.0  # 1 minute


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter keyed by arbitrary strings."""

    def __init__(self, *, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1.0, float(window_seconds))
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.RLock()

    def _prune(self, hits: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while hits and hits[0] <= cutoff:
            hits.popleft()

    def allow(self, key: str, *, now: float | None = None) -> bool:
        """Record a hit and return True when under the limit, else False."""
        key = (key or "").strip().lower()
        if not key:
            key = "unknown"
        now = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                hits = deque()
                self._hits[key] = hits
            self._prune(hits, now)
            if len(hits) >= self.max_requests:
                return False
            hits.append(now)
            # Bound map growth: drop empty buckets occasionally.
            if len(self._hits) > 50_000:
                empty = [k for k, v in self._hits.items() if not v]
                for k in empty[:10_000]:
                    self._hits.pop(k, None)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


_signup_ip_limiter: SlidingWindowRateLimiter | None = None
_signup_email_limiter: SlidingWindowRateLimiter | None = None
_cli_events_ip_limiter: SlidingWindowRateLimiter | None = None
_limiter_lock = threading.Lock()


def signup_ip_limiter() -> SlidingWindowRateLimiter:
    global _signup_ip_limiter
    with _limiter_lock:
        if _signup_ip_limiter is None:
            _signup_ip_limiter = SlidingWindowRateLimiter(
                max_requests=_env_int("MCP_SIGNUP_IP_LIMIT", DEFAULT_SIGNUP_IP_LIMIT),
                window_seconds=float(
                    os.environ.get(
                        "MCP_SIGNUP_IP_WINDOW_SECONDS",
                        str(DEFAULT_SIGNUP_IP_WINDOW_SECONDS),
                    )
                ),
            )
        return _signup_ip_limiter


def signup_email_limiter() -> SlidingWindowRateLimiter:
    global _signup_email_limiter
    with _limiter_lock:
        if _signup_email_limiter is None:
            _signup_email_limiter = SlidingWindowRateLimiter(
                max_requests=_env_int("MCP_SIGNUP_EMAIL_LIMIT", DEFAULT_SIGNUP_EMAIL_LIMIT),
                window_seconds=float(
                    os.environ.get(
                        "MCP_SIGNUP_EMAIL_WINDOW_SECONDS",
                        str(DEFAULT_SIGNUP_EMAIL_WINDOW_SECONDS),
                    )
                ),
            )
        return _signup_email_limiter


def cli_events_ip_limiter() -> SlidingWindowRateLimiter:
    global _cli_events_ip_limiter
    with _limiter_lock:
        if _cli_events_ip_limiter is None:
            _cli_events_ip_limiter = SlidingWindowRateLimiter(
                max_requests=_env_int(
                    "MCP_CLI_EVENTS_IP_LIMIT", DEFAULT_CLI_EVENTS_IP_LIMIT
                ),
                window_seconds=float(
                    os.environ.get(
                        "MCP_CLI_EVENTS_IP_WINDOW_SECONDS",
                        str(DEFAULT_CLI_EVENTS_IP_WINDOW_SECONDS),
                    )
                ),
            )
        return _cli_events_ip_limiter


def reset_rate_limiters_for_tests() -> None:
    global _signup_ip_limiter, _signup_email_limiter, _cli_events_ip_limiter
    with _limiter_lock:
        if _signup_ip_limiter is not None:
            _signup_ip_limiter.reset()
        if _signup_email_limiter is not None:
            _signup_email_limiter.reset()
        if _cli_events_ip_limiter is not None:
            _cli_events_ip_limiter.reset()
        _signup_ip_limiter = None
        _signup_email_limiter = None
        _cli_events_ip_limiter = None


def check_cli_events_rate_limits(*, ip: str) -> str | None:
    """Return an error message when funnel events are rate limited, else None."""
    if not cli_events_ip_limiter().allow(f"cli-events-ip:{ip}"):
        return "Too many events from this network. Please try again later."
    return None


def client_ip_from_request(request: Any) -> str:
    """Best-effort client IP (Render/proxy X-Forwarded-For first hop)."""
    try:
        xff = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")
    except Exception:
        xff = None
    if xff:
        first = str(xff).split(",")[0].strip()
        if first:
            return first
    try:
        client = request.client
        if client is not None and getattr(client, "host", None):
            return str(client.host)
    except Exception:
        pass
    return "unknown"


def check_signup_rate_limits(*, ip: str, email: str) -> str | None:
    """Return an error message when rate limited, else None."""
    if not signup_ip_limiter().allow(f"ip:{ip}"):
        return "Too many requests from this network. Please try again later."
    email_key = (email or "").strip().lower()
    if email_key and not signup_email_limiter().allow(f"email:{email_key}"):
        return "Too many requests for this email. Please try again later."
    return None


# --- CSRF -------------------------------------------------------------------

CSRF_COOKIE_NAME = "mcp_csrf"
CSRF_FORM_FIELD = "csrf_token"
CSRF_HEADER_NAME = "x-csrf-token"


def issue_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def validate_csrf(*, cookie_token: str | None, submitted_token: str | None) -> bool:
    if not cookie_token or not submitted_token:
        return False
    if len(cookie_token) < 16 or len(submitted_token) < 16:
        return False
    return hmac.compare_digest(cookie_token, submitted_token)


# --- Honeypot ---------------------------------------------------------------

HONEYPOT_FIELD = "website"  # classic bot trap; must stay empty
QA_HONEYPOT_VALUE = "qa"  # legacy /api/keys QA bypass (skips CRM, still issues key)


def honeypot_triggered(value: str | None) -> bool:
    """True when a honeypot field is filled (bot signal)."""
    return bool((value or "").strip())


def keys_honeypot_status(hp: str | None) -> str:
    """Classify ``hp`` on /api/keys: ``ok``, ``qa``, or ``reject``."""
    raw = (hp or "").strip()
    if not raw:
        return "ok"
    if raw.lower() == QA_HONEYPOT_VALUE:
        return "qa"
    return "reject"


# --- Disposable / lead-forward gating ---------------------------------------

# Common disposable / throwaway providers. Not exhaustive; blocks easy spam.
DISPOSABLE_EMAIL_DOMAINS = frozenset(
    {
        "mailinator.com",
        "guerrillamail.com",
        "guerrillamail.net",
        "sharklasers.com",
        "grr.la",
        "guerrillamailblock.com",
        "pokemail.net",
        "spam4.me",
        "tempmail.com",
        "temp-mail.org",
        "temp-mail.io",
        "throwaway.email",
        "yopmail.com",
        "yopmail.fr",
        "trashmail.com",
        "trashmail.me",
        "maildrop.cc",
        "discard.email",
        "dispostable.com",
        "mailnesia.com",
        "mintemail.com",
        "fakeinbox.com",
        "10minutemail.com",
        "10minutemail.net",
        "getnada.com",
        "emailondeck.com",
        "moakt.com",
        "tempail.com",
        "mailcatch.com",
        "mytemp.email",
        "tmpmail.org",
        "tmpmail.net",
    }
)


def is_disposable_email_domain(domain: str) -> bool:
    return domain.strip().lower() in DISPOSABLE_EMAIL_DOMAINS


def email_domain(email: str) -> str:
    parts = (email or "").strip().lower().rsplit("@", 1)
    return parts[1] if len(parts) == 2 else ""


def is_disposable_email(email: str) -> bool:
    domain = email_domain(email)
    return bool(domain) and is_disposable_email_domain(domain)


def _looks_like_email(email: str) -> bool:
    """Cheap syntax gate shared by CRM + Instantly forward checks."""
    if not email or email.count("@") != 1:
        return False
    local, domain = email.split("@", 1)
    return bool(local) and "." in domain and " " not in email


def should_forward_lead_webhook(
    email: str,
    *,
    is_work_email_fn: Any = None,
    require_work_email: bool = False,
) -> bool:
    """Gate CRM lead webhooks: syntactically valid, non-disposable emails.

    Personal addresses are forwarded to the CRM (owner policy: every signup
    reaches the CRM). Disposable / malformed addresses are never forwarded.

    When ``require_work_email=True`` (Instantly / marketing only), also require
    ``is_work_email_fn(email)``. Instantly callers must use
    :func:`should_enroll_instantly` — personal emails must never enter
    marketing sequences.
    """
    email = (email or "").strip().lower()
    if not _looks_like_email(email):
        return False
    if is_disposable_email(email):
        return False
    if require_work_email:
        if is_work_email_fn is None:
            return False
        try:
            return bool(is_work_email_fn(email))
        except Exception:
            return False
    return True


def should_enroll_instantly(email: str, *, is_work_email_fn: Any) -> bool:
    """Gate Instantly / marketing enrollment: work emails only (never personal)."""
    return should_forward_lead_webhook(
        email, is_work_email_fn=is_work_email_fn, require_work_email=True
    )


# --- Async / sync HTTP POST (webhooks) --------------------------------------


def http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = WEBHOOK_TIMEOUT_SECONDS,
) -> tuple[int, bytes]:
    """Blocking JSON POST with a short timeout (safe for tests / thread offload)."""
    from . import __version__

    hdrs = {
        "Content-Type": "application/json",
        "User-Agent": f"aws-diagnostics-mcp/{__version__}",
    }
    if headers:
        hdrs.update(headers)
    with httpx.Client(timeout=timeout) as client:
        resp = client.post(url, json=payload, headers=hdrs)
        return resp.status_code, resp.content


async def http_post_json_async(
    url: str,
    payload: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    timeout: float = WEBHOOK_TIMEOUT_SECONDS,
) -> tuple[int, bytes]:
    """Non-blocking JSON POST; never holds the event loop on a hung peer beyond timeout."""
    from . import __version__

    hdrs = {
        "Content-Type": "application/json",
        "User-Agent": f"aws-diagnostics-mcp/{__version__}",
    }
    if headers:
        hdrs.update(headers)
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, json=payload, headers=hdrs)
        return resp.status_code, resp.content


def read_body_with_limit(body: bytes, *, max_bytes: int) -> bytes | None:
    """Return body when within limit, else None (caller should respond 413)."""
    if len(body) > max_bytes:
        return None
    return body
