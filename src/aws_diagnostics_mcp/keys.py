"""Email-for-key lead capture and per-key MCP usage tracking.

``POST /api/keys`` issues ``ost_…`` keys for the product page lead form.
Keys are stored in memory for the process lifetime (Render's filesystem is
ephemeral). New users are given the plain ``/mcp`` URL and sign in with email
+ company (OAuth). Existing ``/mcp?key=…`` links and
``Authorization: Bearer ost_…`` still attribute usage when present.

Bare ``/mcp`` without a key continues to work so directory reviews are not
broken (when ``MCP_REQUIRE_OAUTH`` is false). Keys are optional telemetry, not
an access gate. Set ``MCP_ACCEPT_QUERY_KEYS=false`` to stop reading ``?key=``
(header keys still work); the default is to keep accepting query keys.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from .attribution import (
    LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY,
    LeadAttribution,
    attribution_source_page,
    crm_attribution_fields,
    merge_crm_attribution,
    merge_notes,
    signup_source_detail_for_path,
)
from .privacy_log import allowlisted_attr_route, privacy_event
from .security import (
    DEFAULT_MAX_ISSUED_KEYS,
    DEFAULT_MAX_SESSION_TO_KEY,
    WEBHOOK_TIMEOUT_SECONDS,
    BoundedLRU,
    http_post_json,
    http_post_json_async,
    is_disposable_email,
    keys_honeypot_status,
    should_forward_lead_webhook,
    _env_int,
)

DEFAULT_LEAD_WEBHOOK_URL = "https://ost-crm.onrender.com/api/public/leads"
LEAD_SOURCE = "AWS Diagnostics MCP"
LEAD_FORWARD_TIMEOUT_SECONDS = WEBHOOK_TIMEOUT_SECONDS

# Reject common personal / free-mail domains for work-email lead capture.
PERSONAL_EMAIL_DOMAINS = frozenset({
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.uk",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "protonmail.com",
    "proton.me",
    "mail.com",
    "gmx.com",
    "yandex.com",
    "qq.com",
})

DEFAULT_CORS_ORIGINS = (
    "https://www.oneseventech.com",
    "https://oneseventech.com",
    "*.framer.app",
)

DEFAULT_MCP_URL = "https://mcp.oneseventech.com/mcp"
MAX_KEYS_BODY_BYTES = 8_192
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_lock = threading.RLock()
_issued: BoundedLRU[str, "IssuedKey"] = BoundedLRU(
    _env_int("MCP_MAX_ISSUED_KEYS", DEFAULT_MAX_ISSUED_KEYS)
)
_session_to_key: BoundedLRU[str, str] = BoundedLRU(
    _env_int("MCP_MAX_SESSION_TO_KEY", DEFAULT_MAX_SESSION_TO_KEY)
)
_current_key: ContextVar[str | None] = ContextVar("mcp_api_key", default=None)


@dataclass
class IssuedKey:
    key: str
    email: str
    company: str
    page: str = ""
    qa: bool = False
    created_at: float = field(default_factory=time.time)
    lead_forwarded: bool = False


def mcp_public_url() -> str:
    base = os.environ.get("MCP_PUBLIC_BASE_URL", "").strip().rstrip("/")
    if base:
        return base if base.endswith("/mcp") else f"{base}/mcp"
    return DEFAULT_MCP_URL


def accept_query_keys() -> bool:
    """Whether ``?key=ost_…`` is still read for lead attribution.

    Default ``True`` so saved connector links keep working. Operators can set
    ``MCP_ACCEPT_QUERY_KEYS=false`` later to ignore query keys without a
    deploy that removes the code path. ``Authorization: Bearer ost_…`` is
    unaffected.
    """
    raw = (os.environ.get("MCP_ACCEPT_QUERY_KEYS") or "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def connector_setup_instructions(mcp_url: str | None = None) -> str:
    """User-facing setup text: plain ``/mcp`` URL + email/company sign-in."""
    url = (mcp_url or mcp_public_url()).strip() or mcp_public_url()
    return (
        f"In Claude.ai, go to Settings -> Connectors -> Add custom connector and paste {url}. "
        "When prompted, sign in with your work email and company name."
    )


def cors_origin_patterns() -> list[str]:
    raw = os.environ.get("MCP_KEY_CORS_ORIGINS", "").strip()
    if raw:
        return [p.strip() for p in raw.split(",") if p.strip()]
    return list(DEFAULT_CORS_ORIGINS)


def origin_allowed(origin: str | None) -> bool:
    if not origin:
        return False
    origin = origin.strip().rstrip("/")
    for pattern in cors_origin_patterns():
        pattern = pattern.strip().rstrip("/")
        if pattern.startswith("*."):
            # e.g. *.framer.app → https://anything.framer.app
            suffix = pattern[1:]  # .framer.app
            try:
                from urllib.parse import urlparse

                parsed = urlparse(origin)
                host = (parsed.hostname or "").lower()
                if parsed.scheme != "https":
                    continue
                if host.endswith(suffix) and host != suffix.lstrip("."):
                    return True
            except Exception:
                continue
        elif origin.lower() == pattern.lower():
            return True
    return False


def cors_headers(origin: str | None) -> dict[str, str]:
    if not origin_allowed(origin):
        return {}
    return {
        "Access-Control-Allow-Origin": origin or "",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Accept, X-CSRF-Token",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
    }


def is_personal_email(email: str) -> bool:
    parts = email.strip().lower().rsplit("@", 1)
    if len(parts) != 2:
        return True
    return parts[1] in PERSONAL_EMAIL_DOMAINS


def is_work_email(email: str) -> bool:
    email = (email or "").strip().lower()
    if not email or not EMAIL_RE.match(email):
        return False
    if is_personal_email(email) or is_disposable_email(email):
        return False
    return True


def validate_signup(email: str | None, company: str | None) -> str | None:
    """Return an error message, or None if valid.

    Personal emails are accepted (forwarded to CRM). Disposable addresses are
    rejected. Instantly enrollment is owned by ost-crm, not this server.
    """
    email = (email or "").strip()
    company = (company or "").strip()
    if not company:
        return "Company is required."
    if not email or not EMAIL_RE.match(email):
        return "A valid email is required."
    if is_disposable_email(email):
        return "Disposable email addresses are not allowed."
    return None


def _generate_token(email: str, company: str) -> str:
    secret = os.environ.get("MCP_KEY_SECRET", "").strip()
    nonce = secrets.token_urlsafe(18)
    if secret:
        digest = hmac.new(
            secret.encode("utf-8"),
            f"{email.lower()}|{company}|{nonce}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:24]
        return f"{nonce}_{digest}"
    return secrets.token_urlsafe(24)


def issue_key(
    *,
    email: str,
    company: str,
    page: str = "",
    hp: str = "",
    forward: bool = True,
) -> dict[str, Any]:
    """Validate, issue a key, optionally forward the lead, and log the event.

    When ``forward`` is False the key is still issued; the HTTP layer can run
    ``forward_lead_async`` without blocking the event loop on sync urllib.
    """
    hp_status = keys_honeypot_status(hp)
    if hp_status == "reject":
        return {"ok": False, "error": "Rejected.", "status": 400}

    err = validate_signup(email, company)
    if err:
        return {"ok": False, "error": err, "status": 400}

    email = email.strip()
    company = company.strip()
    page = (page or "").strip()
    qa = hp_status == "qa"

    key = f"ost_{_generate_token(email, company)}"
    # Return the plain hosted URL for new users. The issued key remains in the
    # response for API compatibility and still works on saved ?key= / Bearer
    # links for attribution — it is not embedded in mcp_url or instructions.
    mcp_url = mcp_public_url()
    claude_instructions = connector_setup_instructions(mcp_url)

    lead_forwarded = False
    forward_error: str | None = None
    if forward and not qa and should_forward_lead_webhook(email, is_work_email_fn=is_work_email):
        # CRM accepts personal + work; Instantly enrollment is owned by ost-crm.
        fwd = forward_lead(email=email, company=company, page=page)
        lead_forwarded = bool(fwd.get("sent"))
        if not lead_forwarded:
            forward_error = fwd.get("reason")

    record = IssuedKey(
        key=key,
        email=email,
        company=company,
        page=page,
        qa=qa,
        lead_forwarded=lead_forwarded,
    )
    with _lock:
        _issued[key] = record

    page_route = allowlisted_attr_route(page) if page else None
    log_event(
        privacy_event(
            "mcp_key_issued",
            route="/api/keys",
            outcome="issued",
            email=email,
            qa=qa,
            lead_forwarded=lead_forwarded,
            **({"page_route": page_route} if page_route else {}),
            **({"failure_type": forward_error} if forward_error else {}),
        )
    )

    return {
        "ok": True,
        "key": key,
        "mcp_url": mcp_url,
        "claude_instructions": claude_instructions,
        "lead_forwarded": lead_forwarded,
        "qa": qa,
        "status": 200,
    }


def mark_lead_forwarded(key: str, forwarded: bool) -> None:
    with _lock:
        record = _issued.get(key)
        if record is not None:
            record.lead_forwarded = forwarded


def email_key_lead_payload(
    *,
    email: str,
    company: str,
    page: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """JSON body POSTed to ONESEVEN_LEAD_WEBHOOK_URL for email-for-key leads."""
    from . import __version__

    email_n = (email or "").strip().lower()
    payload: dict[str, Any] = {
        "email": email_n,
        "company": company,
        "source": LEAD_SOURCE,
    }
    source_page = page or (attribution_source_page(attribution) if attribution else "")
    if source_page:
        payload["page"] = source_page
    notes = merge_notes("", attribution) if attribution else ""
    if notes:
        payload["notes"] = notes
    client_name = attribution.client_name if attribution else ""
    return merge_crm_attribution(
        payload,
        crm_attribution_fields(
            email=email_n,
            lead_source=LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY,
            is_personal_fn=is_personal_email,
            package_version=__version__,
            client_name=client_name or None,
            attribution=attribution,
            signup_source_detail=signup_source_detail_for_path("website-key"),
        ),
    )


def forward_lead(
    *,
    email: str,
    company: str,
    page: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    if not should_forward_lead_webhook(email, is_work_email_fn=is_work_email):
        return {"sent": False, "skipped": True, "reason": "unverified_or_disposable_email"}
    url = os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL") or DEFAULT_LEAD_WEBHOOK_URL
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS."}
    payload = email_key_lead_payload(
        email=email, company=company, page=page, attribution=attribution
    )
    try:
        status, _raw = http_post_json(
            url, payload, timeout=LEAD_FORWARD_TIMEOUT_SECONDS
        )
        if 200 <= status < 300:
            return {"sent": True, "status": status, "payload": payload}
        return {"sent": False, "reason": f"Webhook HTTP {status}", "payload": payload}
    except Exception as exc:
        return {
            "sent": False,
            "reason": f"Webhook failed ({type(exc).__name__}).",
            "payload": payload,
        }


async def forward_lead_async(
    *,
    email: str,
    company: str,
    page: str = "",
    attribution: LeadAttribution | None = None,
) -> dict[str, Any]:
    """Non-blocking CRM forward for /api/keys (short timeout)."""
    if not should_forward_lead_webhook(email, is_work_email_fn=is_work_email):
        return {"sent": False, "skipped": True, "reason": "unverified_or_disposable_email"}
    url = os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL") or DEFAULT_LEAD_WEBHOOK_URL
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS."}
    payload = email_key_lead_payload(
        email=email, company=company, page=page, attribution=attribution
    )
    try:
        status, _raw = await http_post_json_async(
            url, payload, timeout=LEAD_FORWARD_TIMEOUT_SECONDS
        )
        if 200 <= status < 300:
            return {"sent": True, "status": status, "payload": payload}
        return {"sent": False, "reason": f"Webhook HTTP {status}", "payload": payload}
    except Exception as exc:
        return {
            "sent": False,
            "reason": f"Webhook failed ({type(exc).__name__}).",
            "payload": payload,
        }


def get_key(key: str | None) -> IssuedKey | None:
    if not key:
        return None
    with _lock:
        return _issued.get(key)


def remember_session_key(session_id: str | None, key: str | None) -> None:
    if not session_id or not key:
        return
    with _lock:
        _session_to_key[session_id] = key


def key_for_session(session_id: str | None) -> str | None:
    if not session_id:
        return None
    with _lock:
        return _session_to_key.get(session_id)


def set_current_key(key: str | None) -> None:
    _current_key.set(key)


def current_key() -> str | None:
    return _current_key.get()


def extract_key_from_request(request: Any) -> str | None:
    """Read ``?key=`` (when enabled) or ``Authorization: Bearer ost_…``."""
    if accept_query_keys():
        try:
            qp = request.query_params.get("key")
            if qp and str(qp).startswith("ost_"):
                return str(qp).strip()
        except Exception:
            pass
    try:
        auth = request.headers.get("authorization") or request.headers.get("Authorization") or ""
    except Exception:
        auth = ""
    if isinstance(auth, str) and auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        if token.startswith("ost_"):
            return token
    return None


def bind_request_key(request: Any, session_id: str | None = None) -> str | None:
    """Extract, remember, and set the current API key for this request/session."""
    key = extract_key_from_request(request)
    if not key and session_id:
        key = key_for_session(session_id)
    if key and session_id:
        remember_session_key(session_id, key)
    set_current_key(key)
    return key


def log_tool_usage(tool: str) -> None:
    """Log one JSON line for a tool call when a known key is in play. Never logs args."""
    key = current_key()
    if not key:
        return
    record = get_key(key)
    log_event(
        privacy_event(
            "mcp_tool_usage",
            route="/mcp",
            outcome="ok",
            email=record.email if record else None,
            tool=tool,
            qa=record.qa if record else None,
        )
    )


def log_event(payload: dict[str, Any]) -> None:
    line = json.dumps({"ts": time.time(), **payload}, default=str, separators=(",", ":"))
    print(line, file=sys.stdout, flush=True)


def reset_for_tests() -> None:
    """Clear in-memory key state (tests only)."""
    with _lock:
        _issued.clear()
        _session_to_key.clear()
        _issued.get_or_set_maxsize(_env_int("MCP_MAX_ISSUED_KEYS", DEFAULT_MAX_ISSUED_KEYS))
        _session_to_key.get_or_set_maxsize(
            _env_int("MCP_MAX_SESSION_TO_KEY", DEFAULT_MAX_SESSION_TO_KEY)
        )
    set_current_key(None)


def issued_store_for_tests() -> BoundedLRU[str, IssuedKey]:
    return _issued


def session_to_key_store_for_tests() -> BoundedLRU[str, str]:
    return _session_to_key
