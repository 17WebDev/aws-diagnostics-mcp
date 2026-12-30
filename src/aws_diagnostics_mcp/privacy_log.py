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

import copy
import logging
import re
import secrets
import traceback
from typing import Any
from urllib.parse import unquote, urlsplit, urlunsplit

try:
    from builtins import BaseExceptionGroup  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover — py<3.11
    BaseExceptionGroup = None  # type: ignore[misc, assignment]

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
# Request paths only — never package/traceback paths like ``…/mcp/server/x.py``.
_MCP_REQ_PATH_RE = re.compile(
    r"/mcp/(?!(?:server|shared|client|types)(?:/|\.py|\b))[^\s\"'/?]+",
    re.IGNORECASE,
)
_TRACEBACK_FILE_RE = re.compile(
    r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>\S+))?'
)
_LIFESPAN_FAILED_TYPES = frozenset(
    {"lifespan.startup.failed", "lifespan.shutdown.failed"}
)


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


def exception_privacy_summary(
    exc: BaseException, *, limit: int = 8
) -> list[dict[str, Any]]:
    """Summarize an exception and its causes/group members without messages.

    Each entry has ``role``, ``failure_type``, and ``locations`` only.
    """
    out: list[dict[str, Any]] = []
    seen: set[int] = set()

    def _add(err: BaseException, role: str) -> None:
        try:
            if id(err) in seen:
                return
            seen.add(id(err))
            out.append(
                {
                    "role": role,
                    "failure_type": type(err).__name__,
                    "locations": exception_locations(err, limit=limit),
                }
            )
            if BaseExceptionGroup is not None and isinstance(err, BaseExceptionGroup):
                for idx, sub in enumerate(getattr(err, "exceptions", ()) or ()):
                    if isinstance(sub, BaseException):
                        _add(sub, f"group[{idx}]")
            cause = err.__cause__
            if isinstance(cause, BaseException):
                _add(cause, "cause")
            elif (
                not getattr(err, "__suppress_context__", False)
                and isinstance(err.__context__, BaseException)
            ):
                _add(err.__context__, "context")
        except Exception:
            return

    _add(exc, "primary")
    return out


def locations_from_traceback_text(exc_text: str, *, limit: int = 8) -> list[str]:
    """Parse ``File "…", line N, in name`` frames from a preformatted traceback."""
    frames: list[str] = []
    try:
        for line in (exc_text or "").splitlines():
            match = _TRACEBACK_FILE_RE.match(line)
            if not match:
                continue
            func = match.group("func") or "?"
            frames.append(f"{match.group('path')}:{match.group('line')}:{func}")
        if limit and len(frames) > limit:
            frames = frames[-limit:]
    except Exception:
        return frames
    return frames


def failure_type_from_traceback_text(exc_text: str) -> str:
    """Extract the exception class name from the last line of a traceback string."""
    try:
        lines = [ln.strip() for ln in (exc_text or "").splitlines() if ln.strip()]
        if not lines:
            return "Exception"
        last = lines[-1]
        if ":" in last:
            token = last.split(":", 1)[0].strip()
        else:
            token = last.split()[0] if last.split() else "Exception"
        # Keep only a dotted identifier (e.g. ValueError / package.Error).
        if token and all(c.isalnum() or c in "._" for c in token):
            return token
    except Exception:
        pass
    return "Exception"


def safe_lifespan_failure_message(
    exc_text: str,
    *,
    phase: str,
    event_id: str | None = None,
    exc: BaseException | None = None,
) -> str:
    """Build a privacy-safe lifespan.startup/shutdown.failed log/ASGI message."""
    eid = event_id or new_event_id()
    if isinstance(exc, BaseException):
        summary = exception_privacy_summary(exc)
        etype = type(exc).__name__
        locs = exception_locations(exc)
        causes = summary[1:] if len(summary) > 1 else []
    else:
        etype = failure_type_from_traceback_text(exc_text)
        locs = locations_from_traceback_text(exc_text)
        causes = []
    phase_token = "startup" if "startup" in phase else "shutdown"
    if causes:
        return (
            f"lifespan_{phase_token}_failed event_id={eid} failure_type={etype} "
            f"locations={locs} causes={causes}"
        )
    return (
        f"lifespan_{phase_token}_failed event_id={eid} failure_type={etype} "
        f"locations={locs}"
    )


def log_exception_privacy(
    logger: logging.Logger,
    *,
    route: str,
    exc: BaseException,
    event_id: str | None = None,
) -> str:
    """Log exception type + route + code locations; never message or chain text."""
    eid = event_id or new_event_id()
    summary = exception_privacy_summary(exc)
    primary = summary[0] if summary else {
        "failure_type": type(exc).__name__,
        "locations": exception_locations(exc),
    }
    causes = summary[1:] if len(summary) > 1 else []
    if causes:
        logger.error(
            "unhandled_exception event_id=%s route=%s failure_type=%s "
            "locations=%s causes=%s",
            eid,
            route,
            primary.get("failure_type"),
            primary.get("locations"),
            causes,
        )
    else:
        logger.error(
            "unhandled_exception event_id=%s route=%s failure_type=%s locations=%s",
            eid,
            route,
            primary.get("failure_type"),
            primary.get("locations"),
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
    """Redact emails, keys, bearer tokens, URLs, and /mcp/<secret> request paths."""
    try:
        out = text
        out = _BEARER_RE.sub("Bearer [redacted]", out)
        out = _OST_KEY_RE.sub("[redacted-key]", out)
        out = _EMAIL_RE.sub("[redacted-email]", out)
        out = _URL_RE.sub(lambda m: str(redact_url_like(m.group(1))), out)
        out = _PATH_QUERY_RE.sub(lambda m: access_log_route(m.group(1)), out)
        # Request paths only — skips ``…/mcp/server/…`` traceback/package paths.
        out = _MCP_REQ_PATH_RE.sub("/mcp/[redacted]", out)
        return out
    except Exception:
        return REDACTED


def _redact_arg(arg: Any) -> Any:
    """Redact a single log argument. Preserves ordinary values (incl. namedtuples)."""
    try:
        if arg is None or isinstance(arg, (int, float, bool)):
            return arg
        # URL-like objects first (httpx.URL etc.).
        mod = type(arg).__module__ or ""
        if mod.startswith("httpx") or mod.startswith("yarl"):
            return redact_url_like(arg)
        if isinstance(arg, memoryview):
            arg = arg.tobytes()
        if isinstance(arg, (bytes, bytearray)):
            try:
                text = bytes(arg).decode("utf-8", errors="replace")
            except Exception:
                return b"[redacted]"
            # Only rewrite when the payload looks sensitive; keep ordinary bytes.
            if not any(
                tip in text
                for tip in ("@", "ost_", "://", "Bearer ", "/mcp/", "?")
            ) and not _EMAIL_RE.search(text):
                return arg
            return _redact_text(text).encode("utf-8", errors="replace")
        if isinstance(arg, str):
            # Preformatted traceback dumped as the message/arg (lifespan.failed).
            if arg.lstrip().startswith("Traceback (most recent call last):"):
                return safe_lifespan_failure_message(arg, phase="unknown")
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
        # namedtuple — redact fields via _replace; never collapse to [redacted].
        if isinstance(arg, tuple) and hasattr(arg, "_fields") and hasattr(arg, "_replace"):
            try:
                updates = {f: _redact_arg(getattr(arg, f)) for f in arg._fields}
                return arg._replace(**updates)
            except Exception:
                return arg
        if isinstance(arg, list):
            return [_redact_arg(x) for x in arg]
        if isinstance(arg, tuple):
            return tuple(_redact_arg(x) for x in arg)
        if isinstance(arg, dict):
            return {k: _redact_arg(v) for k, v in arg.items()}
        # Fallback: stringify URL-ish objects only.
        text = str(arg)
        if "://" in text or "?" in text:
            return redact_url_like(arg)
        return arg
    except Exception:
        return REDACTED


def _fail_closed_record(record: logging.LogRecord) -> None:
    """Replace a record with a fixed placeholder (never the original text)."""
    try:
        record.msg = "log_redacted"
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
    except Exception:
        pass


def redact_log_record(record: logging.LogRecord) -> None:
    """Mutate a log record in place to remove private data. Never raises."""
    try:
        # Exception payloads: keep type + locations (+ causes) only.
        if record.exc_info:
            exc = record.exc_info[1] if len(record.exc_info) > 1 else None
            if isinstance(exc, BaseException):
                eid = new_event_id()
                summary = exception_privacy_summary(exc)
                primary = summary[0] if summary else {
                    "failure_type": type(exc).__name__,
                    "locations": [],
                }
                causes = summary[1:] if len(summary) > 1 else []
                if causes:
                    record.msg = (
                        "unhandled_exception event_id=%s failure_type=%s "
                        "locations=%s causes=%s"
                    )
                    record.args = (
                        eid,
                        primary.get("failure_type"),
                        primary.get("locations"),
                        causes,
                    )
                else:
                    record.msg = (
                        "unhandled_exception event_id=%s failure_type=%s locations=%s"
                    )
                    record.args = (
                        eid,
                        primary.get("failure_type"),
                        primary.get("locations"),
                    )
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
            stripped = record.msg.lstrip()
            lower_msg = record.msg.lower()
            # Starlette → uvicorn lifespan.*.failed dumps a full traceback string.
            if stripped.startswith("Traceback (most recent call last):"):
                phase = "shutdown" if "shutdown" in lower_msg else (
                    "startup" if "startup" in lower_msg else "unknown"
                )
                # Heuristic: startup vs shutdown isn't in the traceback; caller
                # should replace ASGI messages. Still strip PII from the dump.
                record.msg = safe_lifespan_failure_message(
                    record.msg, phase=phase
                )
                record.args = ()
            elif (
                "invalid host header" in lower_msg
                or "invalid origin header" in lower_msg
                or "invalid content-type" in lower_msg
                or "missing content-type" in lower_msg
                or "missing host header" in lower_msg
            ):
                record.msg = "transport_security_rejected"
                record.args = ()
            elif "tool '" in lower_msg and "not listed" in lower_msg:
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
            record.args = _redact_arg(args)
    except Exception:
        _fail_closed_record(record)


def copy_and_redact_record(record: logging.LogRecord) -> logging.LogRecord:
    """Return a redacted shallow copy; never mutates the original. Never raises."""
    try:
        safe = copy.copy(record)
    except Exception:
        try:
            safe = logging.makeLogRecord(
                {k: v for k, v in record.__dict__.items() if k != "message"}
            )
        except Exception:
            # Absolute last resort — brand-new placeholder record.
            safe = logging.LogRecord(
                name=getattr(record, "name", "privacy"),
                level=getattr(record, "levelno", logging.ERROR),
                pathname=getattr(record, "pathname", __file__),
                lineno=getattr(record, "lineno", 0),
                msg="log_redacted",
                args=(),
                exc_info=None,
            )
            return safe
    try:
        # Access logs: map request-target before general redaction.
        if getattr(safe, "name", "") == "uvicorn.access":
            AccessLogStripQueryFilter().filter(safe)
        redact_log_record(safe)
    except Exception:
        _fail_closed_record(safe)
    return safe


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
    """Idempotently attach privacy filters to uvicorn access/error loggers.

    When ``install_global_log_privacy`` is also active, handlers still receive a
    redacted *copy*; these logger filters remain as defense-in-depth for call
    sites that only install access privacy.
    """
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
    """Force botocore/httpx/mcp/sse_starlette/… loggers to INFO+ on hosted HTTP."""
    for name in _NOISY_LIBRARY_LOGGERS:
        log = logging.getLogger(name)
        log.setLevel(min_level)
        if not any(isinstance(f, HttpxQueryPrivacyFilter) for f in log.filters):
            log.addFilter(HttpxQueryPrivacyFilter())


def install_global_log_privacy() -> None:
    """Redact every log record via Handler.handle — covers child loggers + late handlers.

    Handlers receive a redacted *copy*; the caller's record is left unchanged.
    Redaction failures fail closed to a placeholder and never propagate.
    Errors from the handler's own filters/emit behave like standard logging
    (they are not swallowed here).
    """
    global _GLOBAL_REDACTION_INSTALLED, _ORIGINAL_HANDLER_HANDLE
    if _GLOBAL_REDACTION_INSTALLED and _ORIGINAL_HANDLER_HANDLE is not None:
        return

    _ORIGINAL_HANDLER_HANDLE = logging.Handler.handle

    def _privacy_handle(self: logging.Handler, record: logging.LogRecord) -> None:  # noqa: ANN001
        try:
            safe = copy_and_redact_record(record)
        except Exception:
            # Absolute fail-closed: never hand the original record to emit.
            try:
                safe = logging.LogRecord(
                    name=getattr(record, "name", "privacy"),
                    level=getattr(record, "levelno", logging.ERROR),
                    pathname=getattr(record, "pathname", __file__),
                    lineno=int(getattr(record, "lineno", 0) or 0),
                    msg="log_redacted",
                    args=(),
                    exc_info=None,
                )
            except Exception:
                return None
        # Do not catch: filter/emit errors must surface like stock logging.
        return _ORIGINAL_HANDLER_HANDLE(self, safe)

    logging.Handler.handle = _privacy_handle  # type: ignore[method-assign]
    _GLOBAL_REDACTION_INSTALLED = True


def install_hosted_logging_privacy() -> None:
    """Access/error filters + noisy-library floor + global redaction for hosted HTTP."""
    install_access_log_privacy()
    # Keep sse_starlette off DEBUG: it dumps raw response bytes at DEBUG.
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
