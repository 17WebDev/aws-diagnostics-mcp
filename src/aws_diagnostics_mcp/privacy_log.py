"""Privacy-safe structured logging helpers for signup and access events.

Never log MCP keys/tokens (even partly), emails, company names, AWS Marketplace
customer identifiers, email/key hashes, full URL query strings, userinfo, path
secrets, submitted attribution values, or raw Host/Origin/Content-Type / tool
names that may carry private data. Logs stay useful via a random ``event_id``,
route, outcome, failure type, email domain type, exception type, and code
locations.

Redaction must never raise and must never break a request. A logging failure
fails closed to a fixed placeholder.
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
REDACTED = "[redacted]"
ATTR_HOST_OTHER = "other"

# Exact hosts that may appear in attribution logs (never path/query/userinfo).
_ALLOWLISTED_ATTR_HOSTS = frozenset(
    {
        "oneseventech.com",
        "www.oneseventech.com",
        "mcp.oneseventech.com",
    }
)

# Known hosted HTTP routes → stable access-log templates (no user-controlled segments).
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
_GLOBAL_REDACTION_INSTALLED = False
_ORIGINAL_HANDLER_HANDLE: Any = None

_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_OST_KEY_RE = re.compile(r"\bost_[A-Za-z0-9_\-]+\b")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+\S+")
_URL_RE = re.compile(r"(https?://[^\s\"'<>]+)", re.IGNORECASE)
_PATH_QUERY_RE = re.compile(r"(/[^\s\"']+\?[^\s\"']+)")
_MCP_PATH_RE = re.compile(r"/mcp/[^\s\"'/?]+", re.IGNORECASE)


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
                # Drop userinfo from netloc.
                host = parts.hostname or ""
                if parts.port:
                    netloc = f"{host}:{parts.port}"
                else:
                    netloc = host
                if parts.scheme and not netloc and not parts.path:
                    return INVALID_URL_PLACEHOLDER
                return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
            except ValueError:
                try:
                    scheme, _, rest = text.partition("://")
                    rest = rest.split("@")[-1]  # drop userinfo if present
                    pathish = rest.split("?", 1)[0].split("#", 1)[0]
                    return f"{scheme}://{pathish}" if pathish else INVALID_URL_PLACEHOLDER
                except Exception:
                    return INVALID_URL_PLACEHOLDER
        return text.split("?", 1)[0].split("#", 1)[0]
    except Exception:
        return INVALID_URL_PLACEHOLDER


def redact_url_like(value: Any) -> Any:
    """Strip query, fragment, userinfo, and path secrets from URL-like values.

    Handles ``str``, ``httpx.URL``, and other objects whose ``str()`` looks like
    a URL. Never raises.
    """
    try:
        if value is None:
            return value
        # httpx.URL (and similar) — prefer structured copy when available.
        mod = type(value).__module__ or ""
        name = type(value).__name__
        if mod.startswith("httpx") and name == "URL":
            try:
                cleaned = value.copy_with(
                    username=None, password=None, query=None, fragment=None
                )
            except Exception:
                cleaned = value
            try:
                path = str(getattr(cleaned, "path", "") or "/")
                safe_path = access_log_route(path)
                # Rebuild as a plain string so later formatting cannot revive secrets.
                scheme = str(getattr(cleaned, "scheme", "") or "https")
                host = str(getattr(cleaned, "host", None) or getattr(cleaned, "raw_host", "") or "")
                port = getattr(cleaned, "port", None)
                netloc = f"{host}:{port}" if port else host
                return f"{scheme}://{netloc}{safe_path}" if netloc else safe_path
            except Exception:
                return strip_url_query(str(cleaned)) or INVALID_URL_PLACEHOLDER

        if not isinstance(value, str):
            # urllib ParseResult / yarl etc.: stringify then redact.
            text = str(value)
        else:
            text = value
        if "://" not in text and "?" not in text and "/mcp/" not in text.lower():
            return value if isinstance(value, str) else text
        # Absolute URL → strip userinfo/query/fragment, then template the path.
        if "://" in text:
            stripped = strip_url_query(text)
            if stripped == INVALID_URL_PLACEHOLDER:
                return INVALID_URL_PLACEHOLDER
            try:
                parts = urlsplit(stripped)
                path = parts.path or "/"
                safe_path = access_log_route(path)
                host = parts.hostname or ""
                netloc = f"{host}:{parts.port}" if parts.port else host
                return urlunsplit((parts.scheme, netloc, safe_path, "", ""))
            except Exception:
                return access_log_route(stripped)
        # Relative path with query or /mcp/<secret>.
        return access_log_route(text)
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
        if decoded in {"/mcp", "/mcp/"}:
            return "/mcp"
        if decoded.startswith("/reports/"):
            return "/reports/[name]"
        for prefix, template in _KNOWN_ROUTE_TEMPLATES:
            if decoded == prefix or decoded == prefix + "/":
                return template
        return UNMATCHED_PATH
    except Exception:
        return UNMATCHED_PATH


def allowlisted_attr_host(value: str | None) -> str | None:
    """Return an exact allowlisted hostname, ``other``, or None.

    Only the fixed oneseventech.com host list is logged as-is. Any other
    parseable host becomes ``other`` (never the submitted subdomain/value).
    """
    if not value:
        return None
    try:
        text = strip_url_query(value)
        if not text or text == INVALID_URL_PLACEHOLDER:
            return None
        host = ""
        if "://" in text:
            try:
                host = (urlsplit(text).hostname or "").lower()
            except ValueError:
                return ATTR_HOST_OTHER
        else:
            # Bare hostname (no scheme) — treat as host candidate.
            candidate = text.split("/", 1)[0].split(":", 1)[0].strip().lower()
            if "." in candidate and " " not in candidate:
                host = candidate
            else:
                return None
        if not host:
            return None
        if host in _ALLOWLISTED_ATTR_HOSTS:
            return host
        return ATTR_HOST_OTHER
    except Exception:
        return ATTR_HOST_OTHER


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


def safe_failure_type(reason: Any) -> str:
    """Map a CRM/forward reason to a short failure_type with no private data."""
    try:
        text = str(reason or "").strip()
    except Exception:
        return "forward_failed"
    if not text:
        return "forward_failed"
    lower = text.lower()
    if "unverified" in lower or "non_work" in lower or "non-work" in lower:
        return "unverified_or_non_work_email"
    if "https" in lower:
        return "webhook_https_required"
    if "http" in lower and any(ch.isdigit() for ch in text):
        # e.g. "Webhook HTTP 503"
        digits = "".join(ch for ch in text if ch.isdigit())
        return f"webhook_http_{digits[:3]}" if digits else "webhook_http_error"
    if "timeout" in lower:
        return "webhook_timeout"
    if "failed" in lower:
        # Keep exception type token when present: "Webhook failed (ConnectError)."
        start = text.find("(")
        end = text.find(")")
        if 0 <= start < end:
            token = text[start + 1 : end].strip()
            if token and all(c.isalnum() or c in "._" for c in token):
                return f"webhook_failed_{token}"
        return "webhook_failed"
    # Unknown reason strings may embed PII — never pass them through.
    return "forward_failed"


def _redact_text(text: str) -> str:
    """Redact emails, keys, bearer tokens, URLs, and /mcp/<secret> path segments."""
    try:
        out = text
        out = _BEARER_RE.sub("Bearer [redacted]", out)
        out = _OST_KEY_RE.sub("[redacted-key]", out)
        out = _EMAIL_RE.sub("[redacted-email]", out)
        out = _URL_RE.sub(lambda m: str(redact_url_like(m.group(1))), out)
        out = _PATH_QUERY_RE.sub(lambda m: access_log_route(m.group(1)), out)
        out = _MCP_PATH_RE.sub("/mcp/[redacted]", out)
        return out
    except Exception:
        return REDACTED


def _redact_arg(arg: Any) -> Any:
    try:
        if arg is None or isinstance(arg, (int, float, bool)):
            return arg
        # URL-like objects first (httpx.URL etc.).
        mod = type(arg).__module__ or ""
        if mod.startswith("httpx") or mod.startswith("yarl"):
            return redact_url_like(arg)
        if isinstance(arg, str):
            # Header / tool-name style short tokens: if they look like emails/keys/URLs, redact.
            if (
                "?" in arg
                or "://" in arg
                or "@" in arg
                or arg.lower().startswith("ost_")
                or "/mcp/" in arg.lower()
                or arg.lower().startswith("bearer ")
            ):
                return _redact_text(arg)
            return arg
        if isinstance(arg, (list, tuple)):
            return type(arg)(_redact_arg(x) for x in arg)
        if isinstance(arg, dict):
            return {k: _redact_arg(v) for k, v in arg.items()}
        # Fallback: stringify URL-ish objects.
        text = str(arg)
        if "://" in text or "?" in text:
            return redact_url_like(arg)
        return arg
    except Exception:
        return REDACTED


def redact_log_record(record: logging.LogRecord) -> None:
    """Mutate a log record in place to remove private data. Never raises."""
    try:
        # Exception payloads: keep type + locations only.
        if record.exc_info:
            exc = record.exc_info[1] if len(record.exc_info) > 1 else None
            if isinstance(exc, BaseException):
                locs = exception_locations(exc)
                # Preserve a readable privacy-safe line; drop message/chain values.
                eid = new_event_id()
                record.msg = (
                    "unhandled_exception event_id=%s failure_type=%s locations=%s"
                )
                record.args = (eid, type(exc).__name__, locs)
            else:
                record.msg = "unhandled_exception"
                record.args = ()
            record.exc_info = None
            record.exc_text = None
        elif record.exc_text:
            record.exc_text = None

        if record.stack_info:
            record.stack_info = None

        # Message + args.
        if isinstance(record.msg, str):
            # Transport-security style lines embed rejected header values.
            lower_msg = record.msg.lower()
            if (
                "invalid host header" in lower_msg
                or "invalid origin header" in lower_msg
                or "invalid content-type" in lower_msg
                or "missing content-type" in lower_msg
                or "missing host header" in lower_msg
            ):
                record.msg = "transport_security_rejected"
                record.args = ()
            elif "tool '" in lower_msg and "not listed" in lower_msg:
                # mcp: "Tool '%s' not listed…" — drop the submitted name.
                record.msg = "tool_not_listed"
                record.args = ()
            else:
                record.msg = _redact_text(record.msg)

        args = record.args
        if isinstance(args, tuple):
            record.args = tuple(_redact_arg(a) for a in args)
        elif isinstance(args, dict):
            record.args = {k: _redact_arg(v) for k, v in args.items()}
        elif args is not None and not isinstance(args, (int, float, bool)):
            # Single mapping-style / unexpected args object.
            record.args = _redact_arg(args)
    except Exception:
        try:
            record.msg = "log_redacted"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        except Exception:
            pass


class AccessLogStripQueryFilter(logging.Filter):
    """Rewrite uvicorn access log paths to known route templates only."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            args = record.args
            if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
                safe = access_log_route(args[2])
                if safe != args[2]:
                    record.args = (*args[:2], safe, *args[3:])
            elif isinstance(args, dict) and "r" in args:
                try:
                    args["r"] = access_log_route(str(args.get("r") or ""))
                except Exception:
                    args["r"] = UNMATCHED_PATH
        except Exception:
            try:
                args = record.args
                if isinstance(args, tuple) and len(args) >= 3:
                    record.args = (*args[:2], UNMATCHED_PATH, *args[3:])
            except Exception:
                record.args = ()
                record.msg = "access_log_redacted"
        return True


class UvicornErrorPrivacyFilter(logging.Filter):
    """Strip exception messages / request lines that may contain secrets."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            redact_log_record(record)
        except Exception:
            record.msg = "error_log_redacted"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
            record.stack_info = None
        return True


class GlobalPrivacyFilter(logging.Filter):
    """Apply privacy redaction to every log record that reaches a handler."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            # Access logs: also map request-target to a known template.
            if record.name == "uvicorn.access":
                AccessLogStripQueryFilter().filter(record)
            redact_log_record(record)
        except Exception:
            try:
                record.msg = "log_redacted"
                record.args = ()
                record.exc_info = None
                record.exc_text = None
                record.stack_info = None
            except Exception:
                pass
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
    """Strip query/userinfo/path secrets from httpx/httpcore log lines."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            redact_log_record(record)
        except Exception:
            record.msg = "http_log_redacted"
            record.args = ()
        return True


def pin_noisy_library_loggers(*, min_level: int = logging.INFO) -> None:
    """Force botocore/httpx/mcp/… loggers to INFO+ on the hosted server."""
    for name in _NOISY_LIBRARY_LOGGERS:
        log = logging.getLogger(name)
        log.setLevel(min_level)
        if not any(isinstance(f, HttpxQueryPrivacyFilter) for f in log.filters):
            log.addFilter(HttpxQueryPrivacyFilter())


def install_global_log_privacy() -> None:
    """Redact every log record via Handler.handle — covers child loggers + late handlers.

    A redaction failure never propagates to the caller (logging must not break
    requests). Idempotent.
    """
    global _GLOBAL_REDACTION_INSTALLED, _ORIGINAL_HANDLER_HANDLE
    if _GLOBAL_REDACTION_INSTALLED and _ORIGINAL_HANDLER_HANDLE is not None:
        return

    _ORIGINAL_HANDLER_HANDLE = logging.Handler.handle

    def _privacy_handle(self: logging.Handler, record: logging.LogRecord) -> None:  # noqa: ANN001
        try:
            if record.name == "uvicorn.access":
                AccessLogStripQueryFilter().filter(record)
            redact_log_record(record)
        except Exception:
            try:
                record.msg = "log_redacted"
                record.args = ()
                record.exc_info = None
                record.exc_text = None
                record.stack_info = None
            except Exception:
                pass
        try:
            return _ORIGINAL_HANDLER_HANDLE(self, record)
        except Exception:
            # Logging must never break the request path.
            return None

    logging.Handler.handle = _privacy_handle  # type: ignore[method-assign]
    _GLOBAL_REDACTION_INSTALLED = True


def install_hosted_logging_privacy() -> None:
    """Access/error filters + noisy-library floor + global redaction for hosted HTTP."""
    install_access_log_privacy()
    pin_noisy_library_loggers(min_level=logging.INFO)
    install_global_log_privacy()


def reset_access_log_privacy_for_tests() -> None:
    """Remove privacy filters / global hook installed by this module (tests only)."""
    global _ACCESS_FILTER_INSTALLED, _ERROR_FILTER_INSTALLED, _GLOBAL_REDACTION_INSTALLED
    global _ORIGINAL_HANDLER_HANDLE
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
            f
            for f in log.filters
            if not isinstance(f, (HttpxQueryPrivacyFilter, GlobalPrivacyFilter))
        ]
    if _ORIGINAL_HANDLER_HANDLE is not None:
        logging.Handler.handle = _ORIGINAL_HANDLER_HANDLE  # type: ignore[method-assign]
        _ORIGINAL_HANDLER_HANDLE = None
    _GLOBAL_REDACTION_INSTALLED = False
    _ACCESS_FILTER_INSTALLED = False
    _ERROR_FILTER_INSTALLED = False
