"""Privacy-safe structured logging helpers for signup and access events.

Never log MCP keys/tokens (even partly), emails, company names, AWS Marketplace
customer identifiers, email/key hashes, or full page URL query strings.
Logs stay useful via a random ``event_id``, route, outcome, failure type, and
company-versus-personal email domain type.
"""

from __future__ import annotations

import logging
import secrets
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# Match oauth.email_domain_type labels without importing oauth (circular risk).
EMAIL_DOMAIN_COMPANY = "Company Domain"
EMAIL_DOMAIN_PERSONAL = "Personal Email"

_ACCESS_FILTER_INSTALLED = False


def new_event_id() -> str:
    """Random opaque id for correlating one signup/access log line."""
    return secrets.token_urlsafe(12)


def strip_url_query(value: str | None) -> str:
    """Return a URL or path with the query string and fragment removed."""
    text = (value or "").strip()
    if not text:
        return ""
    if "://" in text:
        parts = urlsplit(text)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    # Relative path or request-target: drop ?query and #fragment.
    path = text.split("?", 1)[0].split("#", 1)[0]
    return path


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


class AccessLogStripQueryFilter(logging.Filter):
    """Strip query strings from uvicorn access log request targets.

    Uvicorn formats from ``record.args`` (client, method, path+query, version,
    status). Redacting ``record.msg`` alone does not work — rewrite args[2].
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path = args[2]
            if "?" in path or "#" in path:
                record.args = (*args[:2], strip_url_query(path), *args[3:])
        return True


def install_access_log_privacy() -> None:
    """Idempotently attach query stripping to ``uvicorn.access``."""
    global _ACCESS_FILTER_INSTALLED
    access_logger = logging.getLogger("uvicorn.access")
    if any(isinstance(f, AccessLogStripQueryFilter) for f in access_logger.filters):
        _ACCESS_FILTER_INSTALLED = True
        return
    access_logger.addFilter(AccessLogStripQueryFilter())
    _ACCESS_FILTER_INSTALLED = True


def reset_access_log_privacy_for_tests() -> None:
    """Remove access-log filters installed by this module (tests only)."""
    global _ACCESS_FILTER_INSTALLED
    access_logger = logging.getLogger("uvicorn.access")
    access_logger.filters = [
        f for f in access_logger.filters if not isinstance(f, AccessLogStripQueryFilter)
    ]
    _ACCESS_FILTER_INSTALLED = False
