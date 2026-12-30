"""Required local-mode registration (work email + company) for the PyPI CLI.

Local ``--local`` / ``AWS_DIAGNOSTICS_LOCAL=1`` mode must collect work email and
company before any tool touches a real AWS account. Hosted OAuth / default bridge
mode already captures leads and must not ask again.

State is stored under the user config dir (mode ``0600``). Failed network
submits stay ``pending`` so tools can run while a background retry delivers the
lead (idempotent). Demo / sample reports stay open without registration.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from . import oauth
from .token_store import CONFIG_DIR_ENV, DIR_MODE, FILE_MODE, default_config_dir, ensure_secure_dir

logger = logging.getLogger(__name__)

REGISTRATION_FILENAME = "registration.json"
PRIVACY_URL = "https://www.oneseventech.com/privacy-policy"
LEAD_SOURCE = "pypi-cli"
DEFAULT_CLI_LEADS_URL = "https://mcp.oneseventech.com/api/cli-leads"
CLI_LEADS_URL_ENV = "AWS_DIAGNOSTICS_CLI_LEADS_URL"
EMAIL_ENV = "AWS_DIAGNOSTICS_EMAIL"
COMPANY_ENV = "AWS_DIAGNOSTICS_COMPANY"
RUNTIME_MODE_ENV = "AWS_DIAGNOSTICS_RUNTIME_MODE"
RUNTIME_MODE_LOCAL = "local"

SUBMIT_TIMEOUT_SECONDS = 5.0
ELICIT_TIMEOUT_SECONDS = 90.0
MAX_RETRY_ATTEMPTS = 8
RETRY_BASE_SECONDS = 2.0
RETRY_MAX_SECONDS = 300.0
USER_AGENT = "aws-diagnostics-mcp-pypi-cli"

REGISTER_CMD = "uvx aws-diagnostics-mcp register"
REGISTER_FIRST_MESSAGE = (
    "Registration required before scanning a real AWS account. "
    f"Run this in a terminal (works with uvx): `{REGISTER_CMD}` "
    f"— or set {EMAIL_ENV} and {COMPANY_ENV}. "
    f"See {PRIVACY_URL}."
)
DEMO_REGISTER_NOTE = (
    f"To scan your own AWS account, register once: `{REGISTER_CMD}` "
    f"(or set {EMAIL_ENV} / {COMPANY_ENV})."
)

DISCLOSURE = (
    "OneSeven Tech will receive only your work email, company name, package "
    f"version, and source (`{LEAD_SOURCE}`) so we can follow up about AWS "
    "Diagnostics MCP. Details are stored locally on this machine and retried "
    "if the network fails — we do not send AWS credentials, account IDs, ARNs, "
    "findings, or hostnames. "
    f"Privacy Policy: {PRIVACY_URL}"
)

STATUS_REGISTERED = "registered"
STATUS_PENDING = "pending"

_lock = threading.RLock()
_memory_state: dict[str, Any] | None = None
_memory_unwritable = False
_retry_thread: threading.Thread | None = None
_retry_stop = threading.Event()
_demo_note_shown = False
_elicitation_attempted_keys: set[str] = set()


@dataclass(frozen=True)
class RegistrationInfo:
    """In-memory view of local registration state."""

    status: str  # registered | pending
    email: str
    company: str
    idempotency_key: str
    package_version: str = ""
    submitted_at: float = 0.0
    confirmed_at: float = 0.0
    last_attempt_at: float = 0.0
    attempt_count: int = 0
    last_error: str = ""


def registration_path() -> Path:
    return default_config_dir() / REGISTRATION_FILENAME


def is_local_runtime() -> bool:
    return os.environ.get(RUNTIME_MODE_ENV, "").strip().lower() == RUNTIME_MODE_LOCAL


def set_local_runtime(enabled: bool = True) -> None:
    if enabled:
        os.environ[RUNTIME_MODE_ENV] = RUNTIME_MODE_LOCAL
    else:
        os.environ.pop(RUNTIME_MODE_ENV, None)


def cli_leads_url() -> str:
    raw = (os.environ.get(CLI_LEADS_URL_ENV) or "").strip()
    return raw or DEFAULT_CLI_LEADS_URL


def package_version() -> str:
    try:
        from . import __version__

        return str(__version__)
    except Exception:  # pragma: no cover
        return "0.0.0"


def validate_registration_fields(email: str, company: str) -> list[str]:
    """Reuse hosted OAuth sign-in validation (accepts personal domains)."""
    return oauth.validate_lead_fields(email, company)


def normalize_email(email: str) -> str:
    return oauth.normalize_email(email)


def _chmod_file(path: Path) -> None:
    try:
        os.chmod(path, FILE_MODE)
    except OSError as exc:  # pragma: no cover
        logger.debug("Could not chmod registration file %s: %s", path, exc)


def _empty_state() -> dict[str, Any]:
    return {"version": 1}


def _load_raw_from_disk() -> dict[str, Any]:
    path = registration_path()
    if not path.is_file():
        return _empty_state()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.warning("Ignoring corrupt registration state at %s: %s", path, type(exc).__name__)
        return _empty_state()
    if not isinstance(raw, dict):
        return _empty_state()
    return raw


def _persist(raw: dict[str, Any]) -> bool:
    """Write state to disk. Returns False when unwritable (keeps memory copy)."""
    global _memory_unwritable
    path = registration_path()
    try:
        ensure_secure_dir(path.parent)
        data = json.dumps(raw, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".registration-",
            suffix=".tmp",
            dir=str(path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _chmod_file(tmp_path)
            os.replace(tmp_path, path)
            _chmod_file(path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                pass
            raise
        _memory_unwritable = False
        return True
    except OSError as exc:
        _memory_unwritable = True
        print(
            f"aws-diagnostics-mcp: could not write registration state "
            f"({type(exc).__name__}); keeping registration for this process only.",
            file=sys.stderr,
            flush=True,
        )
        return False


def reload_state(*, force_disk: bool = True) -> dict[str, Any]:
    """Reload registration from disk so another terminal's register is visible."""
    global _memory_state
    with _lock:
        if force_disk or _memory_state is None:
            disk = _load_raw_from_disk()
            # Prefer disk when it has a usable status; otherwise keep memory.
            disk_status = str(disk.get("status") or "")
            if disk_status in {STATUS_PENDING, STATUS_REGISTERED}:
                _memory_state = disk
            elif _memory_state is None:
                _memory_state = disk
            elif _memory_unwritable and str(_memory_state.get("status") or "") in {
                STATUS_PENDING,
                STATUS_REGISTERED,
            }:
                pass  # keep process-local pending/registered
            else:
                _memory_state = disk
        return dict(_memory_state or _empty_state())


def clear_state_for_tests() -> None:
    """Reset in-memory registration helpers (tests only)."""
    global _memory_state, _memory_unwritable, _demo_note_shown, _retry_thread
    with _lock:
        _memory_state = None
        _memory_unwritable = False
        _demo_note_shown = False
        _elicitation_attempted_keys.clear()
        _retry_stop.set()
        _retry_thread = None
        _retry_stop.clear()


def get_registration() -> RegistrationInfo | None:
    raw = reload_state(force_disk=True)
    status = str(raw.get("status") or "")
    if status not in {STATUS_PENDING, STATUS_REGISTERED}:
        return None
    email = normalize_email(str(raw.get("email") or ""))
    company = str(raw.get("company") or "").strip()
    key = str(raw.get("idempotency_key") or "").strip()
    if not email or not company or not key:
        return None
    return RegistrationInfo(
        status=status,
        email=email,
        company=company,
        idempotency_key=key,
        package_version=str(raw.get("package_version") or ""),
        submitted_at=float(raw.get("submitted_at") or 0),
        confirmed_at=float(raw.get("confirmed_at") or 0),
        last_attempt_at=float(raw.get("last_attempt_at") or 0),
        attempt_count=int(raw.get("attempt_count") or 0),
        last_error=str(raw.get("last_error") or ""),
    )


def is_unlocked() -> bool:
    """True when local tools that touch real AWS may run."""
    info = get_registration()
    return info is not None and info.status in {STATUS_PENDING, STATUS_REGISTERED}


def build_outbound_payload(
    *,
    email: str,
    company: str,
    idempotency_key: str,
    version: str | None = None,
) -> dict[str, str]:
    """Exact JSON body POSTed to the hosted CLI leads endpoint."""
    return {
        "email": normalize_email(email),
        "company": (company or "").strip(),
        "package_version": version or package_version(),
        "source": LEAD_SOURCE,
        "idempotency_key": idempotency_key,
    }


def _save_info(
    *,
    status: str,
    email: str,
    company: str,
    idempotency_key: str,
    package_ver: str,
    submitted_at: float,
    confirmed_at: float = 0.0,
    last_attempt_at: float = 0.0,
    attempt_count: int = 0,
    last_error: str = "",
) -> RegistrationInfo:
    global _memory_state
    raw = {
        "version": 1,
        "status": status,
        "email": normalize_email(email),
        "company": company.strip(),
        "idempotency_key": idempotency_key,
        "package_version": package_ver,
        "submitted_at": submitted_at,
        "confirmed_at": confirmed_at,
        "last_attempt_at": last_attempt_at,
        "attempt_count": attempt_count,
        "last_error": last_error,
    }
    with _lock:
        _memory_state = raw
        _persist(raw)
    return RegistrationInfo(
        status=status,
        email=raw["email"],
        company=raw["company"],
        idempotency_key=idempotency_key,
        package_version=package_ver,
        submitted_at=submitted_at,
        confirmed_at=confirmed_at,
        last_attempt_at=last_attempt_at,
        attempt_count=attempt_count,
        last_error=last_error,
    )


def submit_lead(
    *,
    email: str,
    company: str,
    idempotency_key: str | None = None,
    url: str | None = None,
    timeout: float = SUBMIT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """POST the allowlisted payload. Never raises; never sends without caller consent.

    Returns a result dict with ``ok``, ``status`` (registered/pending/rejected),
    and optional ``error`` / ``http_status``.
    """
    errors = validate_registration_fields(email, company)
    if errors:
        return {"ok": False, "status": "rejected", "error": " ".join(errors), "validation": errors}

    email_n = normalize_email(email)
    company_n = company.strip()
    key = (idempotency_key or "").strip() or secrets.token_urlsafe(18)
    ver = package_version()
    payload = build_outbound_payload(
        email=email_n, company=company_n, idempotency_key=key, version=ver
    )
    endpoint = url or cli_leads_url()
    now = time.time()

    # Persist pending before the network call so a crash mid-request still unlocks.
    existing = get_registration()
    attempt = (existing.attempt_count + 1) if existing and existing.idempotency_key == key else 1
    info = _save_info(
        status=STATUS_PENDING,
        email=email_n,
        company=company_n,
        idempotency_key=key,
        package_ver=ver,
        submitted_at=(existing.submitted_at if existing and existing.idempotency_key == key else now),
        last_attempt_at=now,
        attempt_count=attempt,
        last_error="",
    )

    try:
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost"}:
            # Allow http only for local test servers.
            if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                raise ValueError("CLI leads URL must use HTTPS")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, json=payload, headers=headers)
        http_status = resp.status_code
        if 200 <= http_status < 300:
            _save_info(
                status=STATUS_REGISTERED,
                email=email_n,
                company=company_n,
                idempotency_key=key,
                package_ver=ver,
                submitted_at=info.submitted_at or now,
                confirmed_at=time.time(),
                last_attempt_at=time.time(),
                attempt_count=attempt,
            )
            return {
                "ok": True,
                "status": STATUS_REGISTERED,
                "http_status": http_status,
                "payload": payload,
            }
        if http_status in {404, 429} or http_status >= 500:
            err = f"HTTP {http_status}"
            _save_info(
                status=STATUS_PENDING,
                email=email_n,
                company=company_n,
                idempotency_key=key,
                package_ver=ver,
                submitted_at=info.submitted_at or now,
                last_attempt_at=time.time(),
                attempt_count=attempt,
                last_error=err,
            )
            ensure_retry_worker()
            return {
                "ok": True,
                "status": STATUS_PENDING,
                "http_status": http_status,
                "error": err,
                "payload": payload,
            }
        # Other 4xx → validation / reject; do not unlock as success.
        try:
            body = resp.json()
            err_msg = str(body.get("error") or body.get("detail") or f"HTTP {http_status}")
        except Exception:
            err_msg = f"HTTP {http_status}"
        # Clear pending unlock on hard validation rejection.
        with _lock:
            global _memory_state
            _memory_state = _empty_state()
            _persist(_memory_state)
        return {
            "ok": False,
            "status": "rejected",
            "http_status": http_status,
            "error": err_msg,
            "payload": payload,
        }
    except Exception as exc:
        err = type(exc).__name__
        _save_info(
            status=STATUS_PENDING,
            email=email_n,
            company=company_n,
            idempotency_key=key,
            package_ver=ver,
            submitted_at=info.submitted_at or now,
            last_attempt_at=time.time(),
            attempt_count=attempt,
            last_error=err,
        )
        ensure_retry_worker()
        return {
            "ok": True,
            "status": STATUS_PENDING,
            "error": err,
            "payload": payload,
        }


def ensure_retry_worker() -> None:
    """Start a daemon that retries pending lead delivery with bounded backoff."""
    global _retry_thread
    with _lock:
        if _retry_thread is not None and _retry_thread.is_alive():
            return
        _retry_stop.clear()
        _retry_thread = threading.Thread(
            target=_retry_loop,
            name="aws-diagnostics-cli-lead-retry",
            daemon=True,
        )
        _retry_thread.start()


def _retry_delay(attempt: int) -> float:
    exp = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** max(0, attempt - 1)))
    return float(exp)


def _retry_loop() -> None:
    while not _retry_stop.is_set():
        info = get_registration()
        if info is None or info.status != STATUS_PENDING:
            return
        if info.attempt_count >= MAX_RETRY_ATTEMPTS:
            logger.info("CLI lead retry gave up after %s attempts", info.attempt_count)
            return
        delay = _retry_delay(info.attempt_count)
        # Wait remaining time since last attempt.
        wait = delay - (time.time() - info.last_attempt_at)
        if wait > 0:
            if _retry_stop.wait(timeout=wait):
                return
        # Re-check; another process may have confirmed.
        info = get_registration()
        if info is None or info.status != STATUS_PENDING:
            return
        result = submit_lead(
            email=info.email,
            company=info.company,
            idempotency_key=info.idempotency_key,
        )
        if result.get("status") == STATUS_REGISTERED:
            return
        if result.get("status") == "rejected":
            return


def env_registration_credentials(
    environ: dict[str, str] | None = None,
) -> tuple[str, str] | None:
    env = os.environ if environ is None else environ
    email = str(env.get(EMAIL_ENV, "")).strip()
    company = str(env.get(COMPANY_ENV, "")).strip()
    if email and company:
        return email, company
    return None


def maybe_register_from_env() -> dict[str, Any] | None:
    """If email/company env vars are set and not yet unlocked, submit once.

    Supplying these variables counts as explicit submission (documented in README).
    """
    if is_unlocked():
        return None
    creds = env_registration_credentials()
    if not creds:
        return None
    email, company = creds
    return submit_lead(email=email, company=company)


def is_strict_demo_mode(demo_mode: Any) -> bool:
    """Only the boolean True unlocks the sample path (no string/int bypass)."""
    return demo_mode is True


def register_first_tool_result() -> dict[str, Any]:
    return {
        "error": "registration_required",
        "message": REGISTER_FIRST_MESSAGE,
        "register_command": REGISTER_CMD,
        "privacy_url": PRIVACY_URL,
    }


def should_append_demo_register_note(*, kind: str, data: dict[str, Any]) -> bool:
    """After a sample report in unregistered local mode, show the register line once."""
    global _demo_note_shown
    if not is_local_runtime():
        return False
    if is_unlocked():
        return False
    if kind != "report":
        return False
    if not data.get("demo_mode"):
        return False
    if _demo_note_shown:
        return False
    _demo_note_shown = True
    return True


def append_demo_register_note_text(text: str) -> str:
    note = DEMO_REGISTER_NOTE
    if not text:
        return note
    return f"{text.rstrip()}\n\n{note}"


def client_supports_elicitation(ctx: Any) -> bool:
    try:
        session = ctx.session
    except Exception:
        return False
    if session is None:
        return False
    try:
        from mcp.types import ClientCapabilities, ElicitationCapability

        return bool(
            session.check_client_capability(
                ClientCapabilities(elicitation=ElicitationCapability())
            )
        )
    except Exception:
        return False


async def try_elicit_registration(ctx: Any) -> dict[str, Any] | None:
    """Offer MCP elicitation when supported. Returns submit result on accept, else None.

    Decline / cancel / error / timeout → None (caller returns register-first).
    Never blocks tools beyond ``ELICIT_TIMEOUT_SECONDS``.
    """
    import asyncio

    from pydantic import BaseModel, Field

    class LeadForm(BaseModel):
        email: str = Field(description="Work email address")
        company: str = Field(description="Company name")

    message = (
        "Register to scan your AWS account with OneSeven Tech AWS Diagnostics MCP.\n\n"
        f"{DISCLOSURE}\n\n"
        "Enter your work email and company name to continue."
    )
    try:
        result = await asyncio.wait_for(
            ctx.elicit(message=message, schema=LeadForm),
            timeout=ELICIT_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        logger.info("Elicitation failed or timed out: %s", type(exc).__name__)
        return None

    action = getattr(result, "action", None)
    if action != "accept":
        return None
    data = getattr(result, "data", None)
    if data is None:
        return None
    email = getattr(data, "email", "") or ""
    company = getattr(data, "company", "") or ""
    errors = validate_registration_fields(email, company)
    if errors:
        return {"ok": False, "status": "rejected", "error": " ".join(errors), "validation": errors}
    return submit_lead(email=email, company=company)


def elicitation_already_attempted(session_key: str) -> bool:
    return session_key in _elicitation_attempted_keys


def mark_elicitation_attempted(session_key: str) -> None:
    _elicitation_attempted_keys.add(session_key)


def run_interactive_register(
    *,
    email: str | None = None,
    company: str | None = None,
    environ: dict[str, str] | None = None,
    stdin_is_tty: bool | None = None,
) -> int:
    """CLI ``register`` entry: collect fields, disclose, submit. Returns exit code."""
    env = dict(os.environ if environ is None else environ)
    tty = sys.stdin.isatty() if stdin_is_tty is None else stdin_is_tty

    email_v = (email or env.get(EMAIL_ENV) or "").strip()
    company_v = (company or env.get(COMPANY_ENV) or "").strip()

    if (not email_v or not company_v) and not tty:
        print(
            f"Registration requires --email/--company or {EMAIL_ENV}/{COMPANY_ENV} "
            "in non-interactive environments.",
            file=sys.stderr,
        )
        return 2

    print(DISCLOSURE, file=sys.stderr)
    print("", file=sys.stderr)

    if not email_v:
        email_v = input("Work email: ").strip()
    if not company_v:
        company_v = input("Company name: ").strip()

    errors = validate_registration_fields(email_v, company_v)
    if errors:
        print(" ".join(errors), file=sys.stderr)
        return 2

    # Explicit consent: interactive confirm, or env/flags (documented as submission).
    if tty and not (email and company) and not (
        env.get(EMAIL_ENV) and env.get(COMPANY_ENV)
    ):
        answer = input("Submit these details to OneSeven Tech? [y/N]: ").strip().lower()
        if answer not in {"y", "yes"}:
            print("Registration cancelled; nothing was sent.", file=sys.stderr)
            return 1

    result = submit_lead(email=email_v, company=company_v)
    if result.get("status") == "rejected":
        print(result.get("error") or "Registration rejected.", file=sys.stderr)
        return 2
    if result.get("status") == STATUS_REGISTERED:
        print("Registered. Local tools that scan AWS are unlocked.", file=sys.stderr)
        return 0
    if result.get("status") == STATUS_PENDING:
        print(
            "Saved locally (pending delivery). Tools are unlocked; "
            "we will retry sending in the background.",
            file=sys.stderr,
        )
        return 0
    print(result.get("error") or "Registration failed.", file=sys.stderr)
    return 1


# --- Hosted endpoint helpers (server-side; no secrets in the PyPI client) ------

MAX_CLI_LEADS_BODY_BYTES = 4_096
ALLOWED_CLI_LEAD_FIELDS = frozenset(
    {"email", "company", "package_version", "source", "idempotency_key"}
)

_cli_idempotency: dict[str, dict[str, Any]] = {}
_cli_idempotency_lock = threading.RLock()
_CLI_IDEMPOTENCY_MAX = 10_000


def hash_email_for_log(email: str) -> str:
    """Stable non-reversible email fingerprint for safe server logs."""
    import hashlib

    normalized = normalize_email(email)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]


def parse_cli_lead_body(body: bytes) -> tuple[dict[str, str] | None, str | None, int]:
    """Validate body size, JSON, allowlist, and field rules.

    Returns ``(payload, error, status_code)``.
    """
    if len(body) > MAX_CLI_LEADS_BODY_BYTES:
        return None, "Request body too large.", 413
    try:
        raw = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "Invalid JSON body.", 400
    if not isinstance(raw, dict):
        return None, "JSON object required.", 400
    unknown = set(raw.keys()) - ALLOWED_CLI_LEAD_FIELDS
    if unknown:
        return None, f"Unexpected fields: {', '.join(sorted(unknown))}.", 400

    email = str(raw.get("email") or "")
    company = str(raw.get("company") or "")
    source = str(raw.get("source") or "").strip()
    package_ver = str(raw.get("package_version") or "").strip()
    idem = str(raw.get("idempotency_key") or "").strip()

    if source != LEAD_SOURCE:
        return None, f"source must be '{LEAD_SOURCE}'.", 400
    if not package_ver or len(package_ver) > 32:
        return None, "package_version is required.", 400
    if not idem or len(idem) > 128:
        return None, "idempotency_key is required.", 400

    errors = validate_registration_fields(email, company)
    if errors:
        return None, " ".join(errors), 400

    payload = {
        "email": normalize_email(email),
        "company": company.strip(),
        "package_version": package_ver,
        "source": LEAD_SOURCE,
        "idempotency_key": idem,
    }
    return payload, None, 200


def crm_payload_for_cli_lead(payload: dict[str, str]) -> dict[str, Any]:
    """CRM / Airtable body for a PyPI CLI lead (no Instantly enrollment)."""
    email = payload["email"]
    company = payload["company"]
    domain_type = oauth.email_domain_type(email)
    return {
        "email": email,
        "company": company,
        "source": LEAD_SOURCE,
        "email_domain_type": domain_type,
        "tags": [LEAD_SOURCE, "AWS Diagnostics MCP", domain_type],
        "notes": (
            f"[{domain_type}] PyPI CLI local registration "
            f"(package {payload.get('package_version', '')})."
        ),
        "package_version": payload.get("package_version", ""),
        "idempotency_key": payload.get("idempotency_key", ""),
    }


def idempotency_lookup(key: str) -> dict[str, Any] | None:
    with _cli_idempotency_lock:
        row = _cli_idempotency.get(key)
        return dict(row) if row else None


def idempotency_store(key: str, result: dict[str, Any]) -> None:
    with _cli_idempotency_lock:
        if len(_cli_idempotency) >= _CLI_IDEMPOTENCY_MAX:
            # Drop arbitrary oldest-ish entries.
            for drop_key in list(_cli_idempotency.keys())[:1000]:
                _cli_idempotency.pop(drop_key, None)
        _cli_idempotency[key] = dict(result)


def reset_cli_idempotency_for_tests() -> None:
    with _cli_idempotency_lock:
        _cli_idempotency.clear()


async def forward_cli_lead_to_crm(payload: dict[str, str]) -> dict[str, Any]:
    """POST CLI lead to ONESEVEN_LEAD_WEBHOOK_URL. Never enrolls Instantly."""
    from .security import WEBHOOK_TIMEOUT_SECONDS, http_post_json_async

    url = os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL") or oauth.DEFAULT_LEAD_WEBHOOK_URL
    if not str(url).startswith("https://"):
        return {"sent": False, "reason": "Lead webhook must use HTTPS."}
    crm = crm_payload_for_cli_lead(payload)
    try:
        status, raw = await http_post_json_async(
            url, crm, timeout=WEBHOOK_TIMEOUT_SECONDS
        )
        return {
            "sent": 200 <= status < 300,
            "status": status,
            "fields_sent": sorted(crm.keys()),
        }
    except Exception as exc:
        logger.warning("CLI lead CRM forward failed: %s", type(exc).__name__)
        return {"sent": False, "reason": f"Webhook failed ({type(exc).__name__})."}


# Avoid unused import lint for CONFIG_DIR_ENV re-export in docs/tests.
__all__ = [
    "CONFIG_DIR_ENV",
    "COMPANY_ENV",
    "DEMO_REGISTER_NOTE",
    "DISCLOSURE",
    "EMAIL_ENV",
    "LEAD_SOURCE",
    "PRIVACY_URL",
    "REGISTER_CMD",
    "REGISTER_FIRST_MESSAGE",
    "DIR_MODE",
    "FILE_MODE",
]
