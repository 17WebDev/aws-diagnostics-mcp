"""Lead source attribution helpers for email-for-key and OAuth sign-in.

Captures Referer, UTM params, landing page, OAuth client metadata, and
User-Agent; sanitizes/length-caps values; formats CRM ``page`` / ``notes``.

Also provides CRM signup attribution fields (``product``, ``source`` companions
``lead_source`` / ``signup_source``, ``email_type``, ``is_internal_test``,
idempotency key) used across OAuth, email-for-key, CLI leads, Marketplace,
and report opt-in. Instantly enrollment is owned by ost-crm, not this server.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal, Mapping
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

# Per-field and aggregate caps keep authorize POST + /api/keys under the 8 KiB body limit.
MAX_ATTR_FIELD_LEN = 256
MAX_URL_LEN = 512
MAX_UA_LEN = 256
MAX_NOTES_ATTR_LEN = 900
MAX_CLIENT_ID_LEN = 128
MAX_CLIENT_NAME_LEN = 128

UTM_KEYS = ("utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term")

# Granular CRM lead_source values (owner-approved taxonomy). Keep existing
# ``source`` field values unchanged for CRM backward compatibility.
LEAD_SOURCE_PYPI_LOCAL_CLI = "pypi-local-cli"
LEAD_SOURCE_PYPI_HOSTED_BRIDGE = "pypi-hosted-bridge"
LEAD_SOURCE_HOSTED_OAUTH = "hosted-oauth"
LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY = "website-email-for-key"
LEAD_SOURCE_REPORT_OPT_IN = "report-opt-in"

LeadSource = Literal[
    "pypi-local-cli",
    "pypi-hosted-bridge",
    "hosted-oauth",
    "website-email-for-key",
    "report-opt-in",
]
EmailType = Literal["work", "personal"]

# Must match hosted_bridge.CLIENT_NAME (imported lazily to avoid cycles).
HOSTED_BRIDGE_CLIENT_NAME = "OneSeven Tech AWS Diagnostics MCP (PyPI CLI)"
HOSTED_BRIDGE_CLIENT_NAME_MARKERS = (
    HOSTED_BRIDGE_CLIENT_NAME.lower(),
    "aws diagnostics mcp (pypi cli)",
    "pypi cli",
)

INTERNAL_TEST_DOMAINS = frozenset(
    {
        "oneseventech.com",
        "17webdev.com",
    }
)
# Obvious throwaway / fixture domains that are not disposable-mail providers.
INTERNAL_TEST_EXTRA_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "test.com",
        "localhost",
        "invalid",
    }
)
_INTERNAL_LOCAL_PREFIXES = (
    "test@",
    "testing@",
    "fake@",
    "noreply@",
    "no-reply@",
    "donotreply@",
)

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


def normalize_email_for_crm(email: str) -> str:
    return (email or "").strip().lower()


def email_type_for_address(email: str, *, is_personal_fn: Any) -> EmailType:
    """Return ``personal`` or ``work`` for CRM ``email_type``."""
    email = normalize_email_for_crm(email)
    try:
        if bool(is_personal_fn(email)):
            return "personal"
    except Exception:
        pass
    return "work"


def is_internal_test_email(email: str) -> bool:
    """True for OneSeven / 17WebDev domains and obvious test addresses."""
    email = normalize_email_for_crm(email)
    if not email or "@" not in email:
        return False
    local, _, domain = email.partition("@")
    if domain in INTERNAL_TEST_DOMAINS or domain in INTERNAL_TEST_EXTRA_DOMAINS:
        return True
    if domain.endswith(".test") or domain.endswith(".local"):
        return True
    full = f"{local}@{domain}"
    if any(full.startswith(prefix) for prefix in _INTERNAL_LOCAL_PREFIXES):
        return True
    # Common fixture patterns: user+test@…, qa+…@…
    if "+test" in local or local.startswith("qa+") or local.endswith("+qa"):
        return True
    return False


def crm_idempotency_key(email: str, lead_source: str) -> str:
    """Stable idempotency key per email+lead_source for CRM dedupe.

    Does not replace path-specific retry caches (e.g. CLI in-flight store); it
    is a payload field the CRM can use to avoid duplicate records.
    """
    email = normalize_email_for_crm(email)
    source = sanitize_text(lead_source, max_len=64) or "unknown"
    digest = hashlib.sha256(f"{email}|{source}".encode("utf-8")).hexdigest()
    return f"crm-{digest[:32]}"


def detect_oauth_lead_source(
    *,
    client_name: str | None = None,
    user_agent: str | None = None,
) -> LeadSource:
    """Distinguish PyPI hosted-bridge OAuth from direct hosted connectors."""
    haystacks = [
        sanitize_text(client_name, max_len=MAX_CLIENT_NAME_LEN).lower(),
        sanitize_text(user_agent, max_len=MAX_UA_LEN).lower(),
    ]
    for text in haystacks:
        if not text:
            continue
        if any(marker in text for marker in HOSTED_BRIDGE_CLIENT_NAME_MARKERS):
            return LEAD_SOURCE_PYPI_HOSTED_BRIDGE
        if "hosted.bridge" in text or "hosted_bridge" in text:
            return LEAD_SOURCE_PYPI_HOSTED_BRIDGE
    return LEAD_SOURCE_HOSTED_OAUTH


# CRM routing: these signups land in the lead-magnets folder (not sales pipeline).
CRM_PRODUCT = "aws-diagnostics"
CRM_LEAD_CATEGORY = "lead_magnet"

# ost-crm ALL Leads "Signup Source" single-select labels (closed set).
SIGNUP_SOURCE_PYPI = "PyPI"
SIGNUP_SOURCE_LANDING_AWS = "Landing page (AWS)"
SIGNUP_SOURCE_CHATGPT = "ChatGPT/OpenAI"
SIGNUP_SOURCE_CLAUDE = "Claude Directory"
SIGNUP_SOURCE_ANTIGRAVITY = "Antigravity"
SIGNUP_SOURCE_GLAMA = "Glama"
SIGNUP_SOURCE_MCP_SO = "MCP.so"
SIGNUP_SOURCE_MCP_REGISTRY = "MCP Registry"
# Not a valid ost-crm Signup Source option — never send; keep in detail only.
SIGNUP_SOURCE_SMITHERY = "Smithery"
# Kept for tests/docs; do not send this to CRM — omit so ost-crm can infer.
SIGNUP_SOURCE_UNKNOWN = "Unknown"

MAX_SIGNUP_SOURCE_DETAIL_LEN = 512


def _attribution_haystack(
    *,
    referrer: str | None = None,
    landing_page: str | None = None,
    page: str | None = None,
    utm_source: str | None = None,
    utm_medium: str | None = None,
    utm_campaign: str | None = None,
    attribution: LeadAttribution | None = None,
) -> str:
    """Lowercased URL/UTM haystack used for directory Signup Source detection."""
    parts: list[str] = []
    if attribution is not None:
        parts.extend(
            [
                attribution.referrer,
                attribution.landing_page,
                attribution.page,
                attribution.utm_source,
                attribution.utm_medium,
                attribution.utm_campaign,
            ]
        )
    parts.extend(
        [
            referrer or "",
            landing_page or "",
            page or "",
            utm_source or "",
            utm_medium or "",
            utm_campaign or "",
        ]
    )
    return " ".join(sanitize_text(p, max_len=MAX_URL_LEN).lower() for p in parts if p)


def detect_directory_signup_source(
    *,
    referrer: str | None = None,
    landing_page: str | None = None,
    page: str | None = None,
    utm_source: str | None = None,
    utm_medium: str | None = None,
    utm_campaign: str | None = None,
    attribution: LeadAttribution | None = None,
) -> str | None:
    """Detect MCP directory Signup Source labels from referrer / UTM hints."""
    hay = _attribution_haystack(
        referrer=referrer,
        landing_page=landing_page,
        page=page,
        utm_source=utm_source,
        utm_medium=utm_medium,
        utm_campaign=utm_campaign,
        attribution=attribution,
    )
    if not hay.strip():
        return None
    if "glama.ai" in hay or re.search(r"\bglama\b", hay):
        return SIGNUP_SOURCE_GLAMA
    if "mcp.so" in hay:
        return SIGNUP_SOURCE_MCP_SO
    if (
        "registry.modelcontextprotocol.io" in hay
        or "modelcontextprotocol.io" in hay
        or "mcp-registry" in hay
        or "mcp registry" in hay
    ):
        return SIGNUP_SOURCE_MCP_REGISTRY
    # Smithery is not a CRM Signup Source option — detect via
    # ``attribution_mentions_smithery`` for signup_source_detail only.
    return None


def detect_client_signup_source(client_name: str | None) -> str | None:
    """Map OAuth / MCP client_name onto Signup Source labels."""
    client = sanitize_text(client_name or "", max_len=MAX_CLIENT_NAME_LEN).lower()
    if not client:
        return None
    if "chatgpt" in client or "openai" in client:
        return SIGNUP_SOURCE_CHATGPT
    if "claude" in client:
        return SIGNUP_SOURCE_CLAUDE
    if "antigravity" in client:
        return SIGNUP_SOURCE_ANTIGRAVITY
    if "glama" in client:
        return SIGNUP_SOURCE_GLAMA
    if "mcp.so" in client or client in {"mcpso", "mcp-so"}:
        return SIGNUP_SOURCE_MCP_SO
    # Smithery client names are not a CRM Signup Source option.
    if "registry" in client and ("mcp" in client or "modelcontextprotocol" in client):
        return SIGNUP_SOURCE_MCP_REGISTRY
    return None


def attribution_mentions_smithery(
    *,
    client_name: str | None = None,
    referrer: str | None = None,
    landing_page: str | None = None,
    page: str | None = None,
    utm_source: str | None = None,
    utm_medium: str | None = None,
    utm_campaign: str | None = None,
    attribution: LeadAttribution | None = None,
) -> bool:
    """True when Smithery appears in referrer/UTM/client hints (detail only)."""
    client = sanitize_text(client_name or "", max_len=MAX_CLIENT_NAME_LEN).lower()
    if attribution is not None and not client:
        client = sanitize_text(attribution.client_name, max_len=MAX_CLIENT_NAME_LEN).lower()
    if "smithery" in client:
        return True
    hay = _attribution_haystack(
        referrer=referrer,
        landing_page=landing_page,
        page=page,
        utm_source=utm_source,
        utm_medium=utm_medium,
        utm_campaign=utm_campaign,
        attribution=attribution,
    )
    return "smithery.ai" in hay or bool(re.search(r"\bsmithery\b", hay))


def signup_source_for_lead(
    *,
    lead_source: str | None = None,
    client_name: str | None = None,
    referrer: str | None = None,
    landing_page: str | None = None,
    page: str | None = None,
    utm_source: str | None = None,
    utm_medium: str | None = None,
    utm_campaign: str | None = None,
    attribution: LeadAttribution | None = None,
) -> str | None:
    """Map lead hints onto ost-crm Signup Source labels.

    Directory referrers/UTMs win over lead_source defaults so a website-key
    signup referred by Glama/MCP.so/etc. keeps the directory label. Smithery is
    never returned (CRM rejects it); fall through to client detection or omit.
    Returns ``None`` when unknown so callers can omit the field and let ost-crm
    infer.
    """
    directory = detect_directory_signup_source(
        referrer=referrer,
        landing_page=landing_page,
        page=page,
        utm_source=utm_source,
        utm_medium=utm_medium,
        utm_campaign=utm_campaign,
        attribution=attribution,
    )
    if directory and directory != SIGNUP_SOURCE_SMITHERY:
        return directory

    ls = sanitize_text(lead_source or "", max_len=64).lower()
    # When the only directory signal is Smithery, prefer client labels over
    # lead_source defaults so Claude/ChatGPT are not overridden by an invalid
    # Smithery Signup Source.
    if attribution_mentions_smithery(
        client_name=client_name,
        referrer=referrer,
        landing_page=landing_page,
        page=page,
        utm_source=utm_source,
        utm_medium=utm_medium,
        utm_campaign=utm_campaign,
        attribution=attribution,
    ):
        client = detect_client_signup_source(client_name)
        if client and client != SIGNUP_SOURCE_SMITHERY:
            return client
        # No usable client label — omit rather than send Smithery/Unknown.
        if ls in {LEAD_SOURCE_PYPI_LOCAL_CLI, LEAD_SOURCE_PYPI_HOSTED_BRIDGE}:
            return SIGNUP_SOURCE_PYPI
        if ls == LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY:
            return SIGNUP_SOURCE_LANDING_AWS
        return None

    if ls in {LEAD_SOURCE_PYPI_LOCAL_CLI, LEAD_SOURCE_PYPI_HOSTED_BRIDGE}:
        return SIGNUP_SOURCE_PYPI
    if ls == LEAD_SOURCE_WEBSITE_EMAIL_FOR_KEY:
        return SIGNUP_SOURCE_LANDING_AWS

    client = detect_client_signup_source(client_name)
    if client == SIGNUP_SOURCE_SMITHERY:
        return None
    return client


def signup_source_detail_for_path(
    path: str,
    *,
    client_name: str | None = None,
    runtime_mode: str | None = None,
) -> str:
    """Stable per-path CRM ``signup_source_detail`` value."""
    path_n = sanitize_text(path, max_len=64).lower()
    client = sanitize_text(client_name or "", max_len=MAX_CLIENT_NAME_LEN) or "unknown"
    if path_n in {"hosted-oauth", "oauth"}:
        return sanitize_text(f"hosted-oauth:{client}", max_len=MAX_SIGNUP_SOURCE_DETAIL_LEN)
    if path_n in {"pypi-register", "pypi-cli", "cli"}:
        mode = sanitize_text(runtime_mode or "", max_len=32).lower() or "unknown"
        if mode not in {"local", "default"}:
            mode = "unknown"
        return sanitize_text(
            f"pypi-register:{mode}:{client}",
            max_len=MAX_SIGNUP_SOURCE_DETAIL_LEN,
        )
    if path_n in {"website-key", "website-email-for-key"}:
        return "website-key"
    if path_n in {"report-opt-in", "report"}:
        return "report-opt-in"
    if path_n in {"aws-marketplace", "marketplace"}:
        return "aws-marketplace"
    return sanitize_text(path_n or "unknown", max_len=MAX_SIGNUP_SOURCE_DETAIL_LEN)


def crm_attribution_fields(
    *,
    email: str,
    lead_source: str,
    is_personal_fn: Any,
    package_version: str | None = None,
    client_name: str | None = None,
    signup_source: str | None = None,
    signup_source_detail: str | None = None,
    attribution: LeadAttribution | None = None,
    omit_signup_source_when_unknown: bool = True,
) -> dict[str, Any]:
    """Extra CRM JSON fields (additive; does not replace existing keys).

    Always includes ``product`` and ``lead_source``. Includes ``signup_source``
    only when it resolves to a known label (never sends ``Unknown``), so ost-crm
    can still infer Glama / MCP.so / MCP Registry from referrer when we cannot.
    Always includes ``signup_source_detail`` when provided.
    """
    email_n = normalize_email_for_crm(email)
    email_type = email_type_for_address(email_n, is_personal_fn=is_personal_fn)
    cname = sanitize_text(client_name, max_len=MAX_CLIENT_NAME_LEN) if client_name else ""
    if attribution is not None and not cname:
        cname = sanitize_text(attribution.client_name, max_len=MAX_CLIENT_NAME_LEN)
    if signup_source is None:
        signup = signup_source_for_lead(
            lead_source=lead_source,
            client_name=cname or None,
            attribution=attribution,
        )
    else:
        signup = sanitize_text(signup_source, max_len=64) or None
    # Never send Unknown or Smithery — CRM rejects Smithery as a single-select.
    if omit_signup_source_when_unknown and signup in {
        SIGNUP_SOURCE_UNKNOWN,
        SIGNUP_SOURCE_SMITHERY,
    }:
        signup = None
    detail = sanitize_text(signup_source_detail or "", max_len=MAX_SIGNUP_SOURCE_DETAIL_LEN)
    if attribution_mentions_smithery(client_name=cname or None, attribution=attribution):
        if "smithery" not in detail.lower():
            detail = f"{detail};smithery" if detail else "smithery"
        detail = sanitize_text(detail, max_len=MAX_SIGNUP_SOURCE_DETAIL_LEN)
    fields: dict[str, Any] = {
        "lead_source": lead_source,
        "email_type": email_type,
        "idempotency_key": crm_idempotency_key(email_n, lead_source),
        "is_internal_test": is_internal_test_email(email_n),
        "product": CRM_PRODUCT,
        "lead_category": CRM_LEAD_CATEGORY,
    }
    if signup:
        fields["signup_source"] = signup
    if detail:
        fields["signup_source_detail"] = detail
    if attribution is not None and attribution.referrer:
        fields.setdefault("referrer", attribution.referrer)
    ver = sanitize_text(package_version, max_len=32) if package_version else ""
    if ver:
        fields["package_version"] = ver
    if cname:
        fields["client_name"] = cname
    return fields


def merge_crm_attribution(payload: dict[str, Any], extra: Mapping[str, Any]) -> dict[str, Any]:
    """Merge attribution extras without overwriting existing payload keys."""
    out = dict(payload)
    for key, value in extra.items():
        if key not in out:
            out[key] = value
    return out
