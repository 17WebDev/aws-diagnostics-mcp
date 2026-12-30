"""Privacy-safe structured logging helpers for signup and access events.

Never log MCP keys/tokens (even partly), emails, company names, AWS Marketplace
customer identifiers, email/key hashes, full URL query strings, or submitted
attribution values. Logs stay useful via a random ``event_id``, route, outcome,
failure type, and company-versus-personal email domain type.

Redaction and logging helpers must never raise — a parse failure falls back to
string splitting or a fixed placeholder. Access-log filters fail closed: they
log a fixed path label, never the original text, and never drop the record.
"""

from __future__ import annotations

import logging
import re
import secrets
import traceback
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

# Match oauth.email_domain_type labels without importing oauth (circular risk).
EMAIL_DOMAIN_COMPANY = "Company Domain"
EMAIL_DOMAIN_PERSONAL = "Personal Email"

INVALID_URL_PLACEHOLDER = "[invalid-url]"
UNMATCHED_PATH = "/[unmatched]"

# Hosts that may appear in attribution logs (never path/query/userinfo).
_ALLOWLISTED_ATTR_HOSTS = frozenset(
    {
        "oneseventech.com",
        "www.oneseventech.com",
        "mcp.oneseventech.com",
    }
)

# Known hosted HTTP routes → stable access-log templates (no user-controlled segments).
# Order matters: more specific prefixes first.
_KNOWN_ROUTE_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("/.well-known/openai-apps-challenge", "/.well-known/openai-apps-challenge"),
    ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource"),
    ("/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server"),
    ("/aws-marketplace/fulfillment", "/aws-marketplace/fulfillment"),
    ("/oauth/authorize", "/oauth/authorize"),
    ("/oauth/register", "/oauth/register"),
    ("/oauth/token", "/oauth/token"),
    ("/api/cli-leads", "/api/cli-leads"),
    ("/api/keys", "/api/keys"),
    ("/health", "/health"),
)

_NOISY_LIBRARY_LOGGERS = (
    "botocore",
    "boto3",
    "urllib3",
    "httpx",
    "httpcore",
    "mcp",
    "sse_starlette",
    "openai",
)

_ACCESS_FILTER_INSTALLED = False
_ERROR_FILTER_INSTALLED = False


def new_event_id() -> str:
    """Random opaque id for correlating one signup/access log line."""
    return secrets.token_urlsafe(12)


def strip_url_query(value: str | None) -> str:
    """Return a URL or path with the query string and fragment removed.

    Never raises. On malformed absolute URLs, falls back to string splitting;
    if that still fails, returns ``[invalid-url]``.
    """
    try:
        text = ("" if value is None else str(value)).strip()
    except Exception:
        return INVALID_URL_PLACEHOLDER
    if not text:
        return ""
    try:
        if "://" in text:
            try:
                parts = urlsplit(text)
                return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            except ValueError:
                # Malformed absolute URL (e.g. invalid IPv6). Fall back to
                # scheme-preserving string split — never re-raise.
                try:
                    scheme, _, rest = text.partition("://")
                    pathish = rest.split("?", 1)[0].split("#", 1)[0]
                    return f"{scheme}://{pathish}" if pathish else INVALID_URL_PLACEHOLDER
                except Exception:
                    return INVALID_URL_PLACEHOLDER
        return text.split("?", 1)[0].split("#", 1)[0]
    except Exception:
        return INVALID_URL_PLACEHOLDER


def _decode_path_safely(path: str) -> str:
    """Percent-decode a path once or twice; never raise."""
    try:
        once = unquote(path)
        twice = unquote(once)
        return twice
    except Exception:
        return path


def _path_only_from_request_target(target: str) -> str:
    """Extract a path from a request-target (origin-form or absolute-form)."""
    text = strip_url_query(target)
    if not text or text == INVALID_URL_PLACEHOLDER:
        return UNMATCHED_PATH
    try:
        if "://" in text:
            try:
                parts = urlsplit(text)
                path = parts.path or "/"
            except ValueError:
                # Absolute-form with bad host: take everything after netloc-ish slash.
                after = text.split("://", 1)[-1]
                slash = after.find("/")
                path = after[slash:] if slash >= 0 else "/"
        else:
            path = text
        if not path.startswith("/"):
            path = "/" + path
        return path
    except Exception:
        return UNMATCHED_PATH


def access_log_route(request_target: str | None) -> str:
    """Map a request-target to a known route template, or ``/[unmatched]``.

    Never raises. Never returns user-controlled path segments (keys, emails,
    tokens). Handles percent-encoded and double-encoded forms.
    """
    try:
        raw = "" if request_target is None else str(request_target)
        path = _path_only_from_request_target(raw)
        decoded = _decode_path_safely(path)
        # Normalize trailing slash for /mcp only.
        if decoded in {"/mcp", "/mcp/"}:
            return "/mcp"
        if decoded.startswith("/reports/"):
            return "/reports/[name]"
        for prefix, template in _KNOWN_ROUTE_TEMPLATES:
            if decoded == prefix or decoded == prefix + "/":
                return template
        # Exact /mcp only — /mcp/<key> and encoded variants are unmatched.
        return UNMATCHED_PATH
    except Exception:
        return UNMATCHED_PATH


def allowlisted_attr_host(value: str | None) -> str | None:
    """Return hostname when it is on the attribution allowlist; else None."""
    if not value:
        return None
    try:
        text = strip_url_query(value)
        if not text or text == INVALID_URL_PLACEHOLDER:
            return None
        if "://" in text:
            try:
                host = (urlsplit(text).hostname or "").lower()
            except ValueError:
                return None
        else:
            return None
        if host in _ALLOWLISTED_ATTR_HOSTS:
            return host
        # Allow subdomains of oneseventech.com (e.g. staging).
        if host.endswith(".oneseventech.com") and host.count(".") >= 2:
            return host
        return None
    except Exception:
        return None


def allowlisted_attr_route(value: str | None) -> str | None:
    """Return a known route template when the value's path matches; else None."""
    if not value:
        return None
    try:
        route = access_log_route(value)
        if route == UNMATCHED_PATH:
            return None
        return route
    except Exception:
        return None


def email_domain_type_for_log(email: str) -> str:
    """Classify email as company vs personal for logs (no address, no hash)."""
    from . import oauth

    email_n = oauth.normalize_email(email)
    if not email_n or not oauth.is_valid_email_syntax(email_n):
        return EMAIL_DOMAIN_PERSONAL
    return oauth.email_domain_type(email_n)


def privacy_event(
    event: str,
    *,
    route: str | None = None,
    outcome: str | None = None,
    failure_type: str | None = None,
    email: str | None = None,
    email_domain_type: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Build a structured log payload with required safe fields only."""
    payload: dict[str, Any] = {
        "event_id": new_event_id(),
        "event": event,
    }
    if route:
        payload["route"] = route
    if outcome:
        payload["outcome"] = outcome
    if failure_type:
        payload["failure_type"] = failure_type
    domain_type = email_domain_type
    if domain_type is None and email is not None:
        domain_type = email_domain_type_for_log(email)
    if domain_type:
        payload["email_domain_type"] = domain_type
    for key, value in extra.items():
        if value is None:
            continue
        payload[key] = value
    return payload


def exception_locations(exc: BaseException, *, limit: int = 8) -> list[str]:
    """Return ``file:lineno:function`` frames without exception messages/values."""
    frames: list[str] = []
    try:
        tb = traceback.extract_tb(exc.__traceback__) if exc.__traceback__ else []
        for frame in tb[-limit:]:
            frames.append(f"{frame.filename}:{frame.lineno}:{frame.name}")
    except Exception:
        return frames
    return frames


def log_exception_privacy(
    logger: logging.Logger,
    *,
    route: str,
    exc: BaseException,
    event_id: str | None = None,
) -> str:
    """Log exception type + route + code locations; never message or chain text."""
    eid = event_id or new_event_id()
    locs = exception_locations(exc)
    logger.error(
        "unhandled_exception event_id=%s route=%s failure_type=%s locations=%s",
        eid,
        route,
        type(exc).__name__,
        locs,
    )
    return eid


class AccessLogStripQueryFilter(logging.Filter):
    """Rewrite uvicorn access log paths to known route templates only.

    Uvicorn formats from ``record.args`` (client, method, path+query, version,
    status). Redacting ``record.msg`` alone does not work — rewrite args[2].
    Never raises; on any failure replaces the path with ``/[unmatched]``.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            args = record.args
            if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
                safe = access_log_route(args[2])
                if safe != args[2]:
                    record.args = (*args[:2], safe, *args[3:])
            elif isinstance(args, dict) and "r" in args:
                # Alternate uvicorn formats occasionally use mapping args.
                try:
                    args["r"] = access_log_route(str(args.get("r") or ""))
                except Exception:
                    args["r"] = UNMATCHED_PATH
        except Exception:
            # Fail closed: never leave the original request-target in place.
            try:
                args = record.args
                if isinstance(args, tuple) and len(args) >= 3:
                    record.args = (*args[:2], UNMATCHED_PATH, *args[3:])
            except Exception:
                record.args = ()
                record.msg = "access_log_redacted"
        return True


class UvicornErrorPrivacyFilter(logging.Filter):
    """Strip exception messages / request lines that may contain secrets.

    Keeps the record (fail closed for delivery) but replaces ``exc_info`` text
    exposure by clearing ``exc_info`` after recording type-only context when
    present. Also redacts request-target-like strings in the message args.
    """

    _TARGET_RE = re.compile(r"(https?://\S+|\s/\S+\?\S+|/mcp/\S+)", re.IGNORECASE)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if record.exc_info:
                exc = record.exc_info[1]
                if isinstance(exc, BaseException):
                    # Replace rich traceback with type + locations only.
                    locs = exception_locations(exc)
                    record.msg = (
                        "unhandled_exception failure_type=%s locations=%s"
                    )
                    record.args = (type(exc).__name__, locs)
                record.exc_info = None
                record.exc_text = None
            # Redact absolute URLs / query-bearing paths from remaining args.
            args = record.args
            if isinstance(args, tuple):
                cleaned = []
                for arg in args:
                    if isinstance(arg, str) and (
                        "?" in arg or "://" in arg or "/mcp/" in arg
                    ):
                        cleaned.append(access_log_route(arg))
                    else:
                        cleaned.append(arg)
                record.args = tuple(cleaned)
            if isinstance(record.msg, str) and (
                "?" in record.msg or "://" in record.msg
            ):
                record.msg = self._TARGET_RE.sub(UNMATCHED_PATH, record.msg)
        except Exception:
            record.msg = "error_log_redacted"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
        return True


def install_access_log_privacy() -> None:
    """Idempotently attach privacy filters to uvicorn access/error loggers."""
    global _ACCESS_FILTER_INSTALLED, _ERROR_FILTER_INSTALLED
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, AccessLogStripQueryFilter) for f in access_logger.filters):
        access_logger.addFilter(AccessLogStripQueryFilter())
    _ACCESS_FILTER_INSTALLED = True

    error_logger = logging.getLogger("uvicorn.error")
    if not any(isinstance(f, UvicornErrorPrivacyFilter) for f in error_logger.filters):
        error_logger.addFilter(UvicornErrorPrivacyFilter())
    _ERROR_FILTER_INSTALLED = True


class HttpxQueryPrivacyFilter(logging.Filter):
    """Strip query strings from httpx/httpcore log lines (URL request targets)."""

    _URL_RE = re.compile(r"(https?://[^\s\"']+)", re.IGNORECASE)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, str) and ("?" in record.msg or "://" in record.msg):
                record.msg = self._URL_RE.sub(
                    lambda m: strip_url_query(m.group(1)) or UNMATCHED_PATH, record.msg
                )
            args = record.args
            if isinstance(args, tuple):
                cleaned = []
                for arg in args:
                    if isinstance(arg, str) and ("?" in arg or "://" in arg):
                        cleaned.append(strip_url_query(arg) or UNMATCHED_PATH)
                    else:
                        cleaned.append(arg)
                record.args = tuple(cleaned)
        except Exception:
            record.msg = "http_log_redacted"
            record.args = ()
        return True


def pin_noisy_library_loggers(*, min_level: int = logging.INFO) -> None:
    """Force botocore/httpx/mcp/… loggers to INFO+ on the hosted server."""
    for name in _NOISY_LIBRARY_LOGGERS:
        log = logging.getLogger(name)
        log.setLevel(min_level)
        # Strip query strings from any INFO URL lines these libraries emit.
        if not any(isinstance(f, HttpxQueryPrivacyFilter) for f in log.filters):
            log.addFilter(HttpxQueryPrivacyFilter())


def install_hosted_logging_privacy() -> None:
    """Access/error filters + noisy-library floor for the hosted HTTP server."""
    install_access_log_privacy()
    pin_noisy_library_loggers(min_level=logging.INFO)


def reset_access_log_privacy_for_tests() -> None:
    """Remove privacy filters installed by this module (tests only)."""
    global _ACCESS_FILTER_INSTALLED, _ERROR_FILTER_INSTALLED
    access_logger = logging.getLogger("uvicorn.access")
    access_logger.filters = [
        f for f in access_logger.filters if not isinstance(f, AccessLogStripQueryFilter)
    ]
    error_logger = logging.getLogger("uvicorn.error")
    error_logger.filters = [
        f for f in error_logger.filters if not isinstance(f, UvicornErrorPrivacyFilter)
    ]
    for name in _NOISY_LIBRARY_LOGGERS:
        log = logging.getLogger(name)
        log.filters = [
            f for f in log.filters if not isinstance(f, HttpxQueryPrivacyFilter)
        ]
    _ACCESS_FILTER_INSTALLED = False
    _ERROR_FILTER_INSTALLED = False
