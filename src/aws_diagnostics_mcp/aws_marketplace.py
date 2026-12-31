"""AWS Marketplace SaaS fulfillment URL helpers.

Handles the Marketplace redirect (``x-amzn-marketplace-token``), ``ResolveCustomer``,
short-lived signed marketplace context, SCMP outreach opt-in, and CRM lead tagging.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from . import keys, oauth
from .privacy_log import privacy_event
from .security import (
    HONEYPOT_FIELD,
    CSRF_FORM_FIELD,
    WEBHOOK_TIMEOUT_SECONDS,
    BoundedLRU,
    http_post_json_async,
    should_forward_lead_webhook,
    _env_int,
)

logger = logging.getLogger(__name__)

MARKETPLACE_TOKEN_FIELD = "x-amzn-marketplace-token"
MARKETPLACE_CONTEXT_FIELD = "marketplace_context"
OUTREACH_OPT_IN_FIELD = "outreach_opt_in"
LEAD_SOURCE = "aws_marketplace"
ONBOARDING_PAGE = "https://www.oneseventech.com/mcp/aws-diagnostics"
DEFAULT_MARKETPLACE_REGION = "us-east-1"
CONTEXT_TTL_SECONDS = 900  # 15 minutes
MAX_FULFILLMENT_BODY_BYTES = 8_192
DEFAULT_MAX_MARKETPLACE_CONTEXTS = 4_096

# Fulfillment forms POST to this same origin (no off-site redirect). Keep
# form-action 'self' here; /oauth/authorize omits form-action for OAuth redirects.
FULFILLMENT_SECURITY_HEADERS: dict[str, str] = {
    **oauth.AUTHORIZE_SECURITY_HEADERS,
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
}

_lock = threading.RLock()
_contexts: BoundedLRU[str, dict[str, Any]] = BoundedLRU(
    _env_int("MCP_MAX_MARKETPLACE_CONTEXTS", DEFAULT_MAX_MARKETPLACE_CONTEXTS)
)


class MarketplaceTokenError(Exception):
    """Buyer-facing ResolveCustomer failure (never include secrets/tracebacks)."""

    def __init__(self, message: str, *, status_code: int = 400, code: str = "token_error") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True)
class MarketplaceCustomer:
    customer_identifier: str
    customer_aws_account_id: str
    product_code: str

    def as_dict(self) -> dict[str, str]:
        return {
            "CustomerIdentifier": self.customer_identifier,
            "CustomerAWSAccountId": self.customer_aws_account_id,
            "ProductCode": self.product_code,
        }


def html_escape(value: str | None) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def marketplace_region() -> str:
    return (
        os.environ.get("AWS_MARKETPLACE_REGION")
        or os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION")
        or DEFAULT_MARKETPLACE_REGION
    ).strip() or DEFAULT_MARKETPLACE_REGION


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + pad)


def _signing_secret() -> bytes:
    return oauth.signing_secret()


def _purge_expired_contexts(now: float | None = None) -> None:
    now = time.time() if now is None else now
    expired = [
        key for key, row in _contexts.items() if float(row.get("expires_at", 0)) <= now
    ]
    for key in expired:
        _contexts.pop(key, None)


def store_marketplace_context(customer: MarketplaceCustomer) -> str:
    """Persist marketplace customer fields server-side and return a signed handle.

    The signed handle alone cannot be forged into different CustomerIdentifier /
    CustomerAWSAccountId / ProductCode values: verification requires both a valid
    HMAC and a matching short-lived LRU entry.
    """
    now = time.time()
    context_id = secrets.token_urlsafe(24)
    expires_at = now + CONTEXT_TTL_SECONDS
    record = {
        "context_id": context_id,
        "CustomerIdentifier": customer.customer_identifier,
        "CustomerAWSAccountId": customer.customer_aws_account_id,
        "ProductCode": customer.product_code,
        "expires_at": expires_at,
        "iat": now,
        "consumed": False,
    }
    with _lock:
        _purge_expired_contexts(now)
        _contexts[context_id] = record

    payload = {
        "cid": context_id,
        "CustomerIdentifier": customer.customer_identifier,
        "CustomerAWSAccountId": customer.customer_aws_account_id,
        "ProductCode": customer.product_code,
        "exp": int(expires_at),
        "iat": int(now),
    }
    body = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    sig = _b64url_encode(
        hmac.new(_signing_secret(), body.encode("ascii"), hashlib.sha256).digest()
    )
    return f"{body}.{sig}"


def load_marketplace_context(token: str | None, *, consume: bool = False) -> MarketplaceCustomer | None:
    """Validate a signed marketplace context handle against the server-side store."""
    if not token or "." not in token:
        return None
    try:
        body, sig = token.split(".", 1)
        expected = _b64url_encode(
            hmac.new(_signing_secret(), body.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
        context_id = str(payload.get("cid") or "").strip()
        if not context_id:
            return None
        exp = int(payload.get("exp") or 0)
        if exp and exp < int(time.time()):
            return None

        with _lock:
            _purge_expired_contexts()
            row = _contexts.get(context_id)
            if row is None:
                return None
            if float(row.get("expires_at", 0)) <= time.time():
                _contexts.pop(context_id, None)
                return None
            if bool(row.get("consumed")):
                return None
            # Binding check: signed claims must match the server-side record.
            for field in ("CustomerIdentifier", "CustomerAWSAccountId", "ProductCode"):
                if str(payload.get(field) or "") != str(row.get(field) or ""):
                    return None
            if consume:
                row["consumed"] = True
                # Keep briefly so concurrent double-submit sees consumed=True.
                _contexts.move_to_end(context_id)
            customer = MarketplaceCustomer(
                customer_identifier=str(row["CustomerIdentifier"]),
                customer_aws_account_id=str(row["CustomerAWSAccountId"]),
                product_code=str(row["ProductCode"]),
            )
        return customer
    except Exception:
        return None


def resolve_customer(registration_token: str) -> MarketplaceCustomer:
    """Call Marketplace Metering ``ResolveCustomer`` (blocking — run off the event loop)."""
    token = (registration_token or "").strip()
    if not token:
        raise MarketplaceTokenError(
            "Missing AWS Marketplace registration token.",
            status_code=400,
            code="missing_token",
        )

    try:
        client = boto3.client("meteringmarketplace", region_name=marketplace_region())
        response = client.resolve_customer(RegistrationToken=token)
    except ClientError as exc:
        err = (exc.response or {}).get("Error") or {}
        code = str(err.get("Code") or type(exc).__name__)
        raise _map_resolve_error(code) from None
    except BotoCoreError:
        raise MarketplaceTokenError(
            "Unable to reach AWS Marketplace right now. Please try again shortly.",
            status_code=503,
            code="marketplace_unavailable",
        ) from None
    except Exception as exc:
        from .privacy_log import log_exception_privacy

        log_exception_privacy(
            logger, route="/aws-marketplace/fulfillment", exc=exc
        )
        raise MarketplaceTokenError(
            "Unable to verify your AWS Marketplace subscription right now.",
            status_code=502,
            code="resolve_failed",
        ) from None

    customer_identifier = str(response.get("CustomerIdentifier") or "").strip()
    customer_aws_account_id = str(response.get("CustomerAWSAccountId") or "").strip()
    product_code = str(response.get("ProductCode") or "").strip()
    if not customer_identifier or not customer_aws_account_id or not product_code:
        raise MarketplaceTokenError(
            "AWS Marketplace returned an incomplete customer record.",
            status_code=502,
            code="incomplete_customer",
        )
    return MarketplaceCustomer(
        customer_identifier=customer_identifier,
        customer_aws_account_id=customer_aws_account_id,
        product_code=product_code,
    )


def _map_resolve_error(code: str) -> MarketplaceTokenError:
    normalized = (code or "").strip()
    if normalized in {"InvalidTokenException", "InvalidParameterException"}:
        return MarketplaceTokenError(
            "This AWS Marketplace registration token is invalid. Return to AWS Marketplace and subscribe again.",
            status_code=400,
            code="invalid_token",
        )
    if normalized == "ExpiredTokenException":
        return MarketplaceTokenError(
            "This AWS Marketplace registration token has expired. Return to AWS Marketplace and subscribe again.",
            status_code=400,
            code="expired_token",
        )
    if normalized == "DisabledApiException":
        return MarketplaceTokenError(
            "AWS Marketplace fulfillment is temporarily disabled for this product.",
            status_code=503,
            code="disabled_api",
        )
    if normalized in {"ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"}:
        return MarketplaceTokenError(
            "AWS Marketplace is rate-limiting requests. Please wait a moment and try again.",
            status_code=429,
            code="throttled",
        )
    if normalized in {"AccessDeniedException", "UnauthorizedOperation", "UnrecognizedClientException"}:
        return MarketplaceTokenError(
            "This server is not authorized to resolve AWS Marketplace customers.",
            status_code=503,
            code="access_denied",
        )
    return MarketplaceTokenError(
        "Unable to verify your AWS Marketplace subscription. Please try again or contact support.",
        status_code=400,
        code="resolve_error",
    )


def outreach_opt_in_from_form(value: str | None) -> bool:
    """Checkbox values: only explicit opt-in counts (unchecked fields are absent)."""
    raw = (value or "").strip().lower()
    return raw in {"1", "true", "yes", "on", "checked"}


def marketplace_lead_payload(
    *,
    email: str,
    company: str,
    customer: MarketplaceCustomer,
    outreach_opt_in: bool,
) -> dict[str, Any]:
    email = (email or "").strip().lower()
    company = (company or "").strip()
    return {
        "email": email,
        "company": company,
        "source": LEAD_SOURCE,
        "page": "/aws-marketplace/fulfillment",
        "CustomerIdentifier": customer.customer_identifier,
        "CustomerAWSAccountId": customer.customer_aws_account_id,
        "ProductCode": customer.product_code,
        "outreach_opt_in": bool(outreach_opt_in),
        "tags": ["AWS Diagnostics MCP", LEAD_SOURCE],
        "notes": (
            f"[aws_marketplace] SaaS fulfillment onboarding. "
            f"CustomerIdentifier={customer.customer_identifier}; "
            f"CustomerAWSAccountId={customer.customer_aws_account_id}; "
            f"ProductCode={customer.product_code}; "
            f"outreach_opt_in={bool(outreach_opt_in)}."
        ),
    }


async def forward_marketplace_lead_async(
    *,
    email: str,
    company: str,
    customer: MarketplaceCustomer,
    outreach_opt_in: bool,
    webhook_url: str | None = None,
) -> dict[str, Any]:
    """Non-blocking CRM forward with Marketplace SCMP fields."""
    if not should_forward_lead_webhook(email, is_work_email_fn=keys.is_work_email):
        return {"sent": False, "skipped": True, "reason": "unverified_or_non_work_email"}
    url = webhook_url or os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL") or keys.DEFAULT_LEAD_WEBHOOK_URL
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS."}
    payload = marketplace_lead_payload(
        email=email,
        company=company,
        customer=customer,
        outreach_opt_in=outreach_opt_in,
    )
    log_marketplace_event(
        privacy_event(
            "marketplace_lead_forward",
            route="/aws-marketplace/fulfillment",
            outcome="forward",
            email=email,
            source=LEAD_SOURCE,
            outreach_opt_in=outreach_opt_in,
        )
    )
    try:
        status, _raw = await http_post_json_async(
            url, payload, timeout=WEBHOOK_TIMEOUT_SECONDS
        )
        if 200 <= status < 300:
            return {"sent": True, "status": status, "payload": payload}
        return {"sent": False, "reason": f"Webhook HTTP {status}", "payload": payload}
    except Exception as exc:
        logger.warning("Marketplace lead webhook failed: %s", type(exc).__name__)
        return {
            "sent": False,
            "reason": f"Webhook failed ({type(exc).__name__}).",
            "payload": payload,
        }


async def forward_marketplace_instantly_async(
    *,
    email: str,
    company: str,
    customer: MarketplaceCustomer,
    outreach_opt_in: bool,
) -> dict[str, Any]:
    """Forward to Instantly only when the buyer explicitly opted into outreach."""
    if not outreach_opt_in:
        log_marketplace_event(
            privacy_event(
                "marketplace_instantly_skipped",
                route="/aws-marketplace/fulfillment",
                outcome="skipped",
                failure_type="outreach_opt_in_false",
                email=email,
            )
        )
        return {"sent": False, "skipped": True, "reason": "outreach_opt_in_false"}
    # Reuse OAuth Instantly helper (work-email gated); never blocks onboarding.
    result = await oauth.forward_instantly_lead_async(email, company)
    if isinstance(result, dict):
        result = dict(result)
        result["CustomerIdentifier"] = customer.customer_identifier
        result["outreach_opt_in"] = True
    return result


def log_marketplace_event(payload: dict[str, Any]) -> None:
    line = json.dumps({"ts": time.time(), **payload}, default=str, separators=(",", ":"))
    print(line, file=sys.stdout, flush=True)


def render_fallback_page() -> str:
    """GET /aws-marketplace/fulfillment — clean explanation when opened without a token."""
    onboard = html_escape(ONBOARDING_PAGE)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AWS Marketplace Fulfillment | OneSeven Tech</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: #07080c; color: #f4f5f7; padding: 32px 16px;
    }}
    .card {{
      max-width: 480px; width: 100%; background: #12141c; border: 1px solid #2a2f3d;
      border-radius: 16px; padding: 28px; box-shadow: 0 24px 80px rgba(0,0,0,0.45);
    }}
    .brand {{ font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: #60f4d0; font-weight: 600; }}
    h1 {{ margin: 14px 0 8px; font-size: 22px; }}
    p {{ margin: 0 0 14px; color: #9aa3b5; font-size: 14px; line-height: 1.55; }}
    a {{ color: #6c80fc; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">OneSeven Tech</div>
    <h1>AWS Marketplace SaaS onboarding</h1>
    <p>This URL is the fulfillment endpoint for AWS Marketplace SaaS subscribers.
      It is opened automatically after you subscribe in AWS Marketplace and is not meant to be visited directly.</p>
    <p>To connect without Marketplace, continue on our main onboarding page and sign in with your email and company.</p>
    <p><a href="{onboard}">Go to AWS Diagnostics MCP onboarding</a></p>
  </main>
</body>
</html>"""


def render_error_page(message: str, *, title: str = "Marketplace onboarding error") -> str:
    safe = html_escape(message)
    safe_title = html_escape(title)
    onboard = html_escape(ONBOARDING_PAGE)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{safe_title} | OneSeven Tech</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: #07080c; color: #f4f5f7; padding: 32px 16px;
    }}
    .card {{
      max-width: 480px; width: 100%; background: #12141c; border: 1px solid #2a2f3d;
      border-radius: 16px; padding: 28px; box-shadow: 0 24px 80px rgba(0,0,0,0.45);
    }}
    .brand {{ font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: #60f4d0; font-weight: 600; }}
    h1 {{ margin: 14px 0 8px; font-size: 22px; }}
    p {{ margin: 0 0 14px; color: #9aa3b5; font-size: 14px; line-height: 1.55; }}
    a {{ color: #6c80fc; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">OneSeven Tech</div>
    <h1>{safe_title}</h1>
    <p>{safe}</p>
    <p><a href="{onboard}">Return to AWS Diagnostics MCP onboarding</a></p>
  </main>
</body>
</html>"""


def render_onboarding_page(
    *,
    marketplace_context: str,
    csrf_token: str,
    email: str = "",
    company: str = "",
    errors: list[str] | None = None,
    outreach_opt_in: bool = False,
) -> str:
    """Post-ResolveCustomer onboarding form (work email + company + SCMP opt-in)."""
    err_html = ""
    if errors:
        items = "".join(f"<li>{html_escape(e)}</li>" for e in errors)
        err_html = f'<ul class="errors" role="alert">{items}</ul>'

    checked = " checked" if outreach_opt_in else ""
    honeypot_html = (
        f'<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden;">'
        f'<label for="{html_escape(HONEYPOT_FIELD)}">Website</label>'
        f'<input id="{html_escape(HONEYPOT_FIELD)}" name="{html_escape(HONEYPOT_FIELD)}" type="text" '
        f'tabindex="-1" autocomplete="off" value="" />'
        f"</div>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Complete AWS Marketplace onboarding | OneSeven Tech</title>
  <style>
    :root {{
      --bg: #07080c; --panel: #12141c; --ink: #f4f5f7; --muted: #9aa3b5;
      --line: #2a2f3d; --accent: #6c80fc; --mint: #60f4d0; --input: #0c0e14;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; min-height: 100vh;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      color: var(--ink);
      background:
        radial-gradient(1200px 600px at 10% -10%, rgba(108,128,252,0.22), transparent 55%),
        radial-gradient(900px 500px at 100% 0%, rgba(96,244,208,0.12), transparent 50%),
        var(--bg);
      display: flex; align-items: center; justify-content: center; padding: 32px 16px;
    }}
    .card {{
      width: 100%; max-width: 460px;
      background: linear-gradient(180deg, #161925 0%, var(--panel) 100%);
      border: 1px solid var(--line); border-radius: 16px; padding: 32px 28px 28px;
      box-shadow: 0 24px 80px rgba(0,0,0,0.45);
    }}
    .brand {{ font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: var(--mint); font-weight: 600; margin-bottom: 14px; }}
    h1 {{ margin: 0 0 8px; font-size: 24px; line-height: 1.25; }}
    .sub {{ margin: 0 0 24px; color: var(--muted); font-size: 14px; line-height: 1.5; }}
    label {{ display: block; font-size: 13px; font-weight: 600; margin: 0 0 6px; }}
    input[type="email"], input[type="text"] {{
      width: 100%; border: 1px solid var(--line); background: var(--input); color: var(--ink);
      border-radius: 10px; padding: 12px 14px; font-size: 15px; margin-bottom: 16px; outline: none;
    }}
    input:focus {{ border-color: var(--accent); box-shadow: 0 0 0 3px rgba(108,128,252,0.25); }}
    .optin {{
      display: flex; gap: 10px; align-items: flex-start; margin: 4px 0 18px;
      color: var(--muted); font-size: 13px; line-height: 1.45;
    }}
    .optin input {{ margin-top: 3px; }}
    button {{
      width: 100%; border: 0; border-radius: 999px; padding: 13px 18px; font-size: 15px;
      font-weight: 650; color: #fff; background: linear-gradient(90deg, var(--accent), #4f63e0); cursor: pointer;
    }}
    .errors {{
      list-style: none; margin: 0 0 16px; padding: 12px 14px; border-radius: 10px;
      background: rgba(249,112,102,0.12); border: 1px solid rgba(249,112,102,0.35);
      color: #fecaca; font-size: 13px;
    }}
    .footnote {{ margin: 18px 0 0; font-size: 12px; color: var(--muted); text-align: center; line-height: 1.45; }}
    a {{ color: var(--accent); }}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">OneSeven Tech</div>
    <h1>Finish Marketplace onboarding</h1>
    <p class="sub">Your AWS Marketplace subscription was verified. Enter your work email and company to get the hosted MCP URL and sign-in instructions.</p>
    {err_html}
    <form method="post" action="/aws-marketplace/fulfillment" autocomplete="on">
      <input type="hidden" name="{html_escape(MARKETPLACE_CONTEXT_FIELD)}" value="{html_escape(marketplace_context)}" />
      <input type="hidden" name="{html_escape(CSRF_FORM_FIELD)}" value="{html_escape(csrf_token)}" />
      {honeypot_html}
      <label for="email">Work Email</label>
      <input id="email" name="email" type="email" required placeholder="you@company.com" value="{html_escape(email)}" />
      <label for="company">Company Name</label>
      <input id="company" name="company" type="text" required placeholder="Acme Corp" value="{html_escape(company)}" />
      <label class="optin" for="{html_escape(OUTREACH_OPT_IN_FIELD)}">
        <input id="{html_escape(OUTREACH_OPT_IN_FIELD)}" name="{html_escape(OUTREACH_OPT_IN_FIELD)}" type="checkbox" value="1"{checked} />
        <span>I agree to be contacted by OneSeven Tech about AWS Diagnostics MCP and related products. (Optional — unchecked by default for AWS SCMP Buyer Data compliance.)</span>
      </label>
      <button type="submit">Get hosted MCP URL</button>
    </form>
    <p class="footnote">By continuing you agree to OneSeven Tech’s
      <a href="https://www.oneseventech.com/privacy-policy" target="_blank" rel="noopener">Privacy Policy</a>
      and <a href="https://www.oneseventech.com/terms" target="_blank" rel="noopener">Terms</a>.
    </p>
  </main>
</body>
</html>"""


def render_success_page(*, mcp_url: str, claude_instructions: str, email: str) -> str:
    safe_url = html_escape(mcp_url)
    safe_instructions = html_escape(claude_instructions)
    _ = email  # kept for call-site compatibility; not shown (and never put in URLs)
    onboard = html_escape(ONBOARDING_PAGE)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Marketplace onboarding complete | OneSeven Tech</title>
  <style>
    body {{
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      font-family: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
      background: #07080c; color: #f4f5f7; padding: 32px 16px;
    }}
    .card {{
      max-width: 520px; width: 100%; background: #12141c; border: 1px solid #2a2f3d;
      border-radius: 16px; padding: 28px; box-shadow: 0 24px 80px rgba(0,0,0,0.45);
    }}
    .brand {{ font-size: 12px; letter-spacing: 0.14em; text-transform: uppercase; color: #60f4d0; font-weight: 600; }}
    h1 {{ margin: 14px 0 8px; font-size: 22px; }}
    p {{ margin: 0 0 14px; color: #9aa3b5; font-size: 14px; line-height: 1.55; }}
    code {{
      display: block; word-break: break-all; background: #0c0e14; border: 1px solid #2a2f3d;
      border-radius: 10px; padding: 12px 14px; color: #f4f5f7; font-size: 13px; margin: 0 0 14px;
    }}
    a {{ color: #6c80fc; }}
  </style>
</head>
<body>
  <main class="card">
    <div class="brand">OneSeven Tech</div>
    <h1>You are ready to connect</h1>
    <p>Hosted MCP URL (sign in with your email and company when your client prompts you):</p>
    <code>{safe_url}</code>
    <p>{safe_instructions}</p>
    <p><a href="{onboard}">Product page</a></p>
  </main>
</body>
</html>"""


def reset_for_tests() -> None:
    with _lock:
        _contexts.clear()
        _contexts.get_or_set_maxsize(
            _env_int("MCP_MAX_MARKETPLACE_CONTEXTS", DEFAULT_MAX_MARKETPLACE_CONTEXTS)
        )


def contexts_store_for_tests() -> BoundedLRU[str, dict[str, Any]]:
    return _contexts
