"""Lead source attribution helpers for email-for-key and OAuth sign-in.

Captures Referer, UTM params, landing page, OAuth client metadata, and
User-Agent; sanitizes/length-caps values; formats CRM ``page`` / ``notes``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

# Per-field and aggregate caps keep authorize POST + /api/keys under the 8 KiB body limit.
MAX_ATTR_FIELD_LEN = 256
MAX_URL_LEN = 512
MAX_UA_LEN = 256
MAX_NOTES_ATTR_LEN = 900
MAX_CLIENT_ID_LEN = 128
MAX_CLIENT_NAME_LEN = 128

UTM_KEYS = ("utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term")

# Query keys stripped from landing/referrer URLs before CRM storage.
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "code",
        "password",
        "secret",
        "authorization",
        "auth",
        "client_secret",
        "session",
        "session_id",
        "csrf",
        "csrf_token",
        "code_challenge",
        "code_verifier",
    }
)

# Hidden form field names used to preserve attribution across OAuth GET -> POST.
FORM_REFERRER = "attr_referrer"
FORM_LANDING = "attr_landing"
FORM_UA = "attr_ua"
FORM_CLIENT_ID = "attr_client_id"
FORM_CLIENT_NAME = "attr_client_name"

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class LeadAttribution:
    """Sanitized attribution metadata for CRM lead payloads."""

    referrer: str = ""
    landing_page: str = ""
    user_agent: str = ""
    client_id: str = ""
    client_name: str = ""
    utm_source: str = ""
    utm_medium: str = ""
    utm_campaign: str = ""
    utm_content: str = ""
    utm_term: str = ""
    # Explicit product-page path from the email-for-key client (not a full URL).
    page: str = ""

    def utms(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for key in UTM_KEYS:
            value = getattr(self, key)
            if value:
                out[key] = value
        return out

    def has_any(self) -> bool:
        return bool(
            self.referrer
            or self.landing_page
            or self.user_agent
            or self.client_id
            or self.client_name
            or self.page
            or self.utms()
        )


def sanitize_text(value: Any, *, max_len: int = MAX_ATTR_FIELD_LEN) -> str:
    """Strip control characters, collapse whitespace edges, and length-cap."""
    if value is None:
        return ""
    text = _CONTROL_RE.sub("", str(value)).strip()
    if len(text) > max_len:
        text = text[:max_len]
    return text


def sanitize_url(value: Any, *, max_len: int = MAX_URL_LEN) -> str:
    """Validate http(s) URL, strip userinfo/fragments/secrets, length-cap.

    Relative paths (``/foo?utm_source=x``) are allowed and treated as page paths.
    """
    text = sanitize_text(value, max_len=max_len)
    if not text:
        return ""
    # Relative product path (email-for-key ``page`` / landing).
    if text.startswith("/") and not text.startswith("//"):
        return _sanitize_relative_path(text, max_len=max_len)

    try:
        parsed = urlparse(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in {"http", "https"}:
            return ""
        if not parsed.netloc:
            return ""
        # Drop userinfo (user:pass@host). ``hostname`` can raise on bad IPv6.
        hostname = parsed.hostname or ""
        if not hostname:
            return ""
        netloc = hostname.lower()
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"

        query = _sanitize_query(parsed.query)
        cleaned = urlunparse((scheme, netloc, parsed.path or "", "", query, ""))
        if len(cleaned) > max_len:
            cleaned = cleaned[:max_len]
        return cleaned
    except Exception:
        # Malformed absolute URLs must never raise into signup handlers.
        return ""


def _sanitize_relative_path(path: str, *, max_len: int) -> str:
    if "?" in path:
        path_part, _, query = path.partition("?")
        query = _sanitize_query(query.split("#", 1)[0])
        out = path_part if not query else f"{path_part}?{query}"
    else:
        out = path.split("#", 1)[0]
    # Reject path traversal / weird schemes smuggled after slash.
    if "\\" in out or out.startswith("//"):
        return ""
    if len(out) > max_len:
        out = out[:max_len]
    return out


def _sanitize_query(query: str) -> str:
    if not query:
        return ""
    kept: list[tuple[str, str]] = []
    for key, value in parse_qsl(query, keep_blank_values=True):
        key_l = key.strip().lower()
        if key_l in _SENSITIVE_QUERY_KEYS:
            continue
        if key_l.startswith("utm_") and key_l not in UTM_KEYS:
            # Keep only the five standard UTM keys.
            continue
        safe_key = sanitize_text(key, max_len=64)
        safe_val = sanitize_text(value, max_len=MAX_ATTR_FIELD_LEN)
        if safe_key:
            kept.append((safe_key, safe_val))
    return urlencode(kept)


def extract_utms(mapping: Mapping[str, Any] | None) -> dict[str, str]:
    """Pull standard UTM keys from a query/form/JSON mapping."""
    if not mapping:
        return {}
    out: dict[str, str] = {}
    for key in UTM_KEYS:
        raw = mapping.get(key)
        if raw is None:
            continue
        value = sanitize_text(raw, max_len=MAX_ATTR_FIELD_LEN)
        if value:
            out[key] = value
    return out


def collect_attribution(
    *,
    headers: Mapping[str, str] | None = None,
    query: Mapping[str, Any] | None = None,
    form: Mapping[str, Any] | None = None,
    body: Mapping[str, Any] | None = None,
    landing_url: str | None = None,
    client_id: str | None = None,
    client_name: str | None = None,
    prefer_form: bool = False,
) -> LeadAttribution:
    """Build sanitized attribution from request parts.

    When ``prefer_form`` is True (OAuth POST), hidden form fields win over
    live headers so GET-captured Referer/UTMs survive the form submission.
    """
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    query = dict(query or {})
    form = dict(form or {})
    body = dict(body or {})

    def _first(*sources: Mapping[str, Any], key: str) -> Any:
        for src in sources:
            if key in src and src.get(key) not in (None, ""):
                return src.get(key)
        return None

    if prefer_form:
        referrer_raw = _first(form, body, query, key=FORM_REFERRER) or _first(
            form, body, query, key="referrer"
        )
        if not referrer_raw:
            referrer_raw = headers.get("referer") or headers.get("referrer")
        landing_raw = (
            _first(form, body, query, key=FORM_LANDING)
            or _first(form, body, query, key="landing")
            or _first(form, body, query, key="landing_page")
            or landing_url
        )
        ua_raw = _first(form, body, query, key=FORM_UA) or headers.get("user-agent")
        cid_raw = _first(form, body, query, key=FORM_CLIENT_ID) or client_id
        cname_raw = _first(form, body, query, key=FORM_CLIENT_NAME) or client_name
        utm_sources = (form, body, query)
    else:
        referrer_raw = (
            headers.get("referer")
            or headers.get("referrer")
            or _first(form, body, query, key=FORM_REFERRER)
            or _first(form, body, query, key="referrer")
        )
        landing_raw = (
            landing_url
            or _first(form, body, query, key=FORM_LANDING)
            or _first(form, body, query, key="landing")
            or _first(form, body, query, key="landing_page")
            or _first(body, query, key="page")
        )
        ua_raw = headers.get("user-agent") or _first(form, body, query, key=FORM_UA)
        cid_raw = client_id or _first(form, body, query, key=FORM_CLIENT_ID)
        cname_raw = client_name or _first(form, body, query, key=FORM_CLIENT_NAME)
        utm_sources = (query, body, form)

    utms: dict[str, str] = {}
    for src in utm_sources:
        for key, value in extract_utms(src).items():
            utms.setdefault(key, value)

    page_raw = _first(body, form, query, key="page")

    return LeadAttribution(
        referrer=sanitize_url(referrer_raw),
        landing_page=sanitize_url(landing_raw),
        user_agent=sanitize_text(ua_raw, max_len=MAX_UA_LEN),
        client_id=sanitize_text(cid_raw, max_len=MAX_CLIENT_ID_LEN),
        client_name=sanitize_text(cname_raw, max_len=MAX_CLIENT_NAME_LEN),
        page=sanitize_url(page_raw) if page_raw and str(page_raw).startswith("/") else sanitize_text(page_raw, max_len=MAX_ATTR_FIELD_LEN),
        utm_source=utms.get("utm_source", ""),
        utm_medium=utms.get("utm_medium", ""),
        utm_campaign=utms.get("utm_campaign", ""),
        utm_content=utms.get("utm_content", ""),
        utm_term=utms.get("utm_term", ""),
    )


def request_landing_url(
    *,
    scheme: str,
    host: str,
    path: str,
    query: Mapping[str, Any] | None = None,
) -> str:
    """Build a sanitized landing URL from the current request (authorize GET)."""
    scheme = (scheme or "https").lower()
    if scheme not in {"http", "https"}:
        scheme = "https"
    host = sanitize_text(host, max_len=253).lower()
    path = path or "/"
    if not path.startswith("/"):
        path = "/" + path
    q = ""
    if query:
        # Keep UTMs (+ non-sensitive non-OAuth params) on the landing URL.
        pairs: list[tuple[str, str]] = []
        for key, value in query.items():
            key_l = str(key).strip().lower()
            if key_l in _SENSITIVE_QUERY_KEYS:
                continue
            if key_l in {
                "client_id",
                "redirect_uri",
                "response_type",
                "code_challenge",
                "code_challenge_method",
                "state",
                "scope",
                "resource",
                "email",
                "company",
            }:
                continue
            if key_l.startswith("utm_") and key_l not in UTM_KEYS:
                continue
            pairs.append(
                (
                    sanitize_text(key, max_len=64),
                    sanitize_text(value, max_len=MAX_ATTR_FIELD_LEN),
                )
            )
        q = urlencode([(k, v) for k, v in pairs if k])
    raw = urlunparse((scheme, host, path, "", q, ""))
    return sanitize_url(raw)


def attribution_source_page(attr: LeadAttribution) -> str:
    """Best CRM ``page`` / Source Page value."""
    if attr.page:
        return attr.page
    if attr.landing_page:
        return attr.landing_page
    if attr.referrer:
        return attr.referrer
    return ""


def attribution_notes_suffix(attr: LeadAttribution) -> str:
    """Structured attribution summary for CRM ``notes`` (no leading prefix)."""
    if not attr.has_any():
        return ""
    parts: list[str] = []
    if attr.client_name or attr.client_id:
        if attr.client_name and attr.client_id:
            parts.append(f"client={attr.client_name} ({attr.client_id})")
        elif attr.client_name:
            parts.append(f"client={attr.client_name}")
        else:
            parts.append(f"client_id={attr.client_id}")
    if attr.referrer:
        parts.append(f"referrer={attr.referrer}")
    if attr.landing_page:
        parts.append(f"landing={attr.landing_page}")
    for key in UTM_KEYS:
        value = getattr(attr, key)
        if value:
            parts.append(f"{key}={value}")
    if attr.user_agent:
        parts.append(f"ua={attr.user_agent}")
    if attr.page and attr.page not in {attr.landing_page, attr.referrer}:
        parts.append(f"page={attr.page}")
    summary = "Attribution: " + "; ".join(parts)
    if len(summary) > MAX_NOTES_ATTR_LEN:
        summary = summary[: MAX_NOTES_ATTR_LEN - 3] + "..."
    return summary


def merge_notes(base: str, attr: LeadAttribution) -> str:
    """Append attribution summary to an existing notes string."""
    base = (base or "").rstrip()
    suffix = attribution_notes_suffix(attr)
    if not suffix:
        return base
    if not base:
        return suffix
    merged = f"{base} {suffix}"
    # Soft cap for whole notes field (CRM / Airtable friendly).
    max_notes = 2000
    if len(merged) > max_notes:
        merged = merged[: max_notes - 3] + "..."
    return merged


def attribution_form_fields(attr: LeadAttribution) -> dict[str, str]:
    """Hidden form fields to round-trip attribution on OAuth authorize POST."""
    fields: dict[str, str] = {}
    if attr.referrer:
        fields[FORM_REFERRER] = attr.referrer
    if attr.landing_page:
        fields[FORM_LANDING] = attr.landing_page
    if attr.user_agent:
        fields[FORM_UA] = attr.user_agent
    if attr.client_id:
        fields[FORM_CLIENT_ID] = attr.client_id
    if attr.client_name:
        fields[FORM_CLIENT_NAME] = attr.client_name
    for key in UTM_KEYS:
        value = getattr(attr, key)
        if value:
            fields[key] = value
    return fields


def headers_from_request(request: Any) -> dict[str, str]:
    """Normalize Starlette request headers to a plain str→str map."""
    try:
        return {str(k): str(v) for k, v in request.headers.items()}
    except Exception:
        return {}
