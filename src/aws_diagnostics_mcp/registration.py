"""Required in-chat registration (email + company) for the PyPI CLI.

Both ``--local`` and the default stdio path require email and company before
**any** tool runs — including the sample demo. Personal addresses (e.g. Gmail)
are accepted; disposable addresses are rejected. Registration only unlocks
local tools; it does not switch execution to remote (``role_arn``) mode.

Registration happens inside the chat via the ``register`` MCP tool (or MCP
elicitation when the client supports it). The terminal ``register`` command and
``AWS_DIAGNOSTICS_EMAIL`` / ``AWS_DIAGNOSTICS_COMPANY`` env fallbacks still work.
Existing OAuth tokens from a prior hosted-bridge sign-in also count as
registered (no duplicate CRM lead).

State is stored under the user config dir (mode ``0600``). Failed network
submits stay ``pending`` so tools can run while a background retry delivers the
lead (idempotent, cross-process locked).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import random
import re
import secrets
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import httpx

from . import oauth
from .cli_events_store import (
    funnel_counts_by_install,
    record_cli_event,
    reset_cli_event_store_for_tests,
)
from .token_store import CONFIG_DIR_ENV, DIR_MODE, FILE_MODE, default_config_dir, ensure_secure_dir

logger = logging.getLogger(__name__)

REGISTRATION_FILENAME = "registration.json"
ACCESS_TOKEN_FILENAME = "cli-access-token.json"
INSTALL_ID_FILENAME = "install-id"
FIRST_START_SENT_FILENAME = "first-start-sent"
GATED_SENT_FILENAME = "gated-sent"
LOCK_FILENAME = "registration.lock"
PRIVACY_URL = "https://www.oneseventech.com/privacy-policy"
PRODUCT_URL = "https://www.oneseventech.com/mcp/aws-diagnostics"
LEAD_SOURCE = "pypi-cli"
DEFAULT_CLI_LEADS_URL = "https://mcp.oneseventech.com/api/cli-leads"
CLI_LEADS_URL_ENV = "AWS_DIAGNOSTICS_CLI_LEADS_URL"
DEFAULT_CLI_EVENTS_URL = "https://mcp.oneseventech.com/api/cli-events"
CLI_EVENTS_URL_ENV = "AWS_DIAGNOSTICS_CLI_EVENTS_URL"
FUNNEL_OPT_OUT_ENV = "AWS_DIAGNOSTICS_NO_TELEMETRY"
EMAIL_ENV = "AWS_DIAGNOSTICS_EMAIL"
COMPANY_ENV = "AWS_DIAGNOSTICS_COMPANY"
RUNTIME_MODE_ENV = "AWS_DIAGNOSTICS_RUNTIME_MODE"
RUNTIME_MODE_LOCAL = "local"
RUNTIME_MODE_BRIDGE = "bridge"
CLI_CLIENT_ID = "pypi-cli"

SUBMIT_TIMEOUT_SECONDS = 5.0
FUNNEL_EVENT_TIMEOUT_SECONDS = 1.5
BRIDGE_CONNECT_TIMEOUT_SECONDS = 3.0
# Short read while probing initialize; silent hosts fail over quickly.
BRIDGE_INIT_READ_TIMEOUT_SECONDS = 3.0
# Scans (inventory / FinOps) can run for minutes on the hosted server.
BRIDGE_READ_TIMEOUT_SECONDS = 300.0
ELICIT_TIMEOUT_SECONDS = 90.0
# Cap for exponential backoff (attempts continue across process restarts).
MAX_RETRY_ATTEMPTS_FOR_BACKOFF = 8
RETRY_BASE_SECONDS = 2.0
RETRY_MAX_SECONDS = 300.0
LOCK_WAIT_SECONDS = 15.0
USER_AGENT = "aws-diagnostics-mcp-pypi-cli"

# Endpoint / upstream statuses the client treats as pending + retryable.
RETRYABLE_HTTP_STATUSES = frozenset({404, 408, 429}) | frozenset(range(500, 600))

REGISTER_CMD = "uvx aws-diagnostics-mcp register"
REGISTER_TOOL_HINT = (
    "Ask the user for their work or personal email and company name in the chat, "
    "then call the `register` tool with those values."
)
REGISTER_FIRST_MESSAGE = (
    "Registration is required before using any AWS Diagnostics tool "
    "(including the sample demo). "
    f"{REGISTER_TOOL_HINT} "
    "Personal email addresses are fine (work email preferred); disposable "
    "addresses are not allowed. "
    "Registration unlocks local tools on this machine (your AWS profile or "
    "credentials); it does not switch you to remote role_arn mode. "
    "OneSeven Tech receives your email, company name, optional name, package "
    f"version, and source (`{LEAD_SOURCE}`) so we can follow up — never AWS "
    "credentials, account IDs, ARNs, or findings. Anonymous product usage "
    f"events (no email) may be sent unless {FUNNEL_OPT_OUT_ENV}=1. "
    f"Privacy Policy: {PRIVACY_URL}. "
    f"Learn more: {PRODUCT_URL}. "
    f"Terminal fallback: `{REGISTER_CMD}` or set {EMAIL_ENV} and {COMPANY_ENV}."
)
DEMO_REGISTER_NOTE = (
    "You are registered. Next: run connect_and_inventory with demo_mode=true "
    "for a sample report, or with your local AWS profile / credentials for a "
    f"live account. Product page: {PRODUCT_URL}."
)

DISCLOSURE = (
    "OneSeven Tech will receive your email, company name, optional name, "
    f"package version, and source (`{LEAD_SOURCE}`) so we can follow up about "
    "AWS Diagnostics MCP. Personal email addresses are fine (work email "
    "preferred). Details are stored locally on this machine and retried if the "
    "network fails — we do not send AWS credentials, account IDs, ARNs, "
    "findings, or hostnames. Anonymous product funnel events (install id, "
    f"version, mode, tool name — never email) may be sent unless "
    f"{FUNNEL_OPT_OUT_ENV}=1. "
    f"Privacy Policy: {PRIVACY_URL}. Product: {PRODUCT_URL}."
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
_first_start_logged = False
_gated_logged = False
_install_id_cache: str | None = None


@dataclass(frozen=True)
class RegistrationInfo:
    """In-memory view of local registration state."""

    status: str  # registered | pending
    email: str
    company: str
    idempotency_key: str
    package_version: str = ""
    name: str = ""
    client_name: str = ""
    runtime_mode: str = ""
    submitted_at: float = 0.0
    confirmed_at: float = 0.0
    last_attempt_at: float = 0.0
    attempt_count: int = 0
    last_error: str = ""
    next_retry_at: float = 0.0


# Optional outbound fields older hosted `/api/cli-leads` builds may reject.
_COMPAT_OPTIONAL_LEAD_FIELDS = ("name", "client_name", "runtime_mode")


def _optional_fields_named_in_unexpected_error(
    err_text: str, payload: dict[str, str]
) -> set[str]:
    """Return optional fields to strip for an older-server compatibility retry.

    Matches whole field names only so ``name`` is not dropped when the error
    mentions ``client_name`` (``name`` is a substring of ``client_name``).
    """
    drop: set[str] = set()
    for field in _COMPAT_OPTIONAL_LEAD_FIELDS:
        if field not in payload:
            continue
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(field)}(?![A-Za-z0-9_])", err_text):
            drop.add(field)
    return drop


def registration_path() -> Path:
    return default_config_dir() / REGISTRATION_FILENAME


def lock_path() -> Path:
    return default_config_dir() / LOCK_FILENAME


def is_local_runtime() -> bool:
    return os.environ.get(RUNTIME_MODE_ENV, "").strip().lower() == RUNTIME_MODE_LOCAL


def is_bridge_runtime() -> bool:
    return os.environ.get(RUNTIME_MODE_ENV, "").strip().lower() == RUNTIME_MODE_BRIDGE


def registration_gate_enabled() -> bool:
    """True when stdio CLI paths must require registration before tools."""
    mode = os.environ.get(RUNTIME_MODE_ENV, "").strip().lower()
    return mode in {RUNTIME_MODE_LOCAL, RUNTIME_MODE_BRIDGE}


def set_local_runtime(enabled: bool = True) -> None:
    if enabled:
        os.environ[RUNTIME_MODE_ENV] = RUNTIME_MODE_LOCAL
    else:
        os.environ.pop(RUNTIME_MODE_ENV, None)


def set_bridge_runtime(enabled: bool = True) -> None:
    if enabled:
        os.environ[RUNTIME_MODE_ENV] = RUNTIME_MODE_BRIDGE
    else:
        if is_bridge_runtime():
            os.environ.pop(RUNTIME_MODE_ENV, None)


def install_id_path() -> Path:
    return default_config_dir() / INSTALL_ID_FILENAME


def get_or_create_install_id() -> str:
    """Stable anonymous install id (random, not tied to email/AWS)."""
    global _install_id_cache
    if _install_id_cache:
        return _install_id_cache
    path = install_id_path()
    try:
        if path.is_file():
            raw = path.read_text(encoding="utf-8").strip()
            if raw and len(raw) <= 64 and all(c.isalnum() or c in "-_" for c in raw):
                _install_id_cache = raw
                return raw
    except OSError:
        pass
    new_id = secrets.token_urlsafe(16)
    try:
        ensure_secure_dir(path.parent)
        path.write_text(new_id + "\n", encoding="utf-8")
        _chmod_file(path)
    except OSError as exc:
        logger.debug("Could not persist install id: %s", type(exc).__name__)
    _install_id_cache = new_id
    return new_id


def funnel_opted_out() -> bool:
    raw = (os.environ.get(FUNNEL_OPT_OUT_ENV) or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def cli_events_url() -> str:
    raw = (os.environ.get(CLI_EVENTS_URL_ENV) or "").strip()
    return raw or DEFAULT_CLI_EVENTS_URL


def runtime_mode_label() -> str:
    mode = os.environ.get(RUNTIME_MODE_ENV, "").strip().lower()
    if mode == RUNTIME_MODE_LOCAL:
        return "local"
    if mode == RUNTIME_MODE_BRIDGE:
        return "default"
    if os.environ.get("MCP_REMOTE_MODE", "").strip().lower() in {"1", "true", "yes", "on"}:
        return "hosted"
    return "unknown"


def _post_funnel_event_async(
    payload: dict[str, Any],
    *,
    on_success: Any = None,
    on_failure: Any = None,
) -> None:
    """Fire-and-forget POST; never raises into the caller.

    ``on_success`` runs only after HTTP 2xx so de-dupe markers are not written
    for failed or opted-out sends.
    """
    if funnel_opted_out():
        return
    url = cli_events_url()

    def _send() -> None:
        ok = False
        try:
            parsed = urlparse(url)
            if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost"}:
                if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                    return
            with httpx.Client(timeout=FUNNEL_EVENT_TIMEOUT_SECONDS) as client:
                resp = client.post(
                    url,
                    json=payload,
                    headers={
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                        "User-Agent": USER_AGENT,
                    },
                )
            ok = 200 <= int(resp.status_code) < 300
            if ok and callable(on_success):
                on_success()
        except Exception as exc:  # noqa: BLE001 — telemetry must never break tools
            logger.debug("Funnel event POST failed: %s", type(exc).__name__)
        if not ok and callable(on_failure):
            on_failure()

    threading.Thread(target=_send, name="aws-diagnostics-funnel", daemon=True).start()


def _marker_path(filename: str) -> Path:
    return default_config_dir() / filename


def _marker_exists(filename: str) -> bool:
    try:
        return _marker_path(filename).is_file()
    except OSError:
        return False


def _write_marker(filename: str) -> None:
    path = _marker_path(filename)
    try:
        ensure_secure_dir(path.parent)
        path.write_text("1\n", encoding="utf-8")
        _chmod_file(path)
    except OSError as exc:
        logger.debug("Could not persist marker %s: %s", filename, type(exc).__name__)


# Events the hosted endpoint accepts (detailed + funnel-stage aliases).
CLIENT_FUNNEL_EVENTS = frozenset(
    {
        "first_start",
        "gated",
        "gated_tool_call",
        "registration_prompt_shown",
        "elicitation_offered",
        "elicitation_accepted",
        "elicitation_declined",
        "register_tool_called",
        "register_success",
        "register_failure",
        "registered",
        "tool_used",
    }
)


def _remote_event_name(event: str) -> str | None:
    """Map a local funnel log name to the remote event payload, or None to skip.

    ``elicitation_accepted`` is never remapped to ``registered`` — only
    ``register_success`` becomes the registered funnel stage. Duplicate
    ``gated`` posts (tool gate + prompt) are collapsed to one per install.
    """
    global _gated_logged
    if event == "first_start":
        return "first_start"
    if event == "tool_used":
        return "tool_used"
    if event == "register_success":
        return "registered"
    if event == "registered":
        return "registered"
    if event in {"gated_tool_call", "registration_prompt_shown", "gated"}:
        if _gated_logged or _marker_exists(GATED_SENT_FILENAME):
            return None
        # In-process de-dupe only; disk marker is written after a successful POST.
        _gated_logged = True
        return "gated"
    if event in CLIENT_FUNNEL_EVENTS:
        return event
    return None


def log_funnel_event(event: str, **fields: Any) -> None:
    """Emit a privacy-safe signup-funnel log line (no email/company/PII).

    Also fire-and-forget an anonymous event to the hosted ``/api/cli-events``
    endpoint unless ``AWS_DIAGNOSTICS_NO_TELEMETRY=1``.
    """
    parts = [f"funnel_event={event}"]
    safe_fields: dict[str, Any] = {}
    for key in sorted(fields):
        value = fields[key]
        if value is None or value == "":
            continue
        # Never allow accidental PII keys into the log line.
        if key.lower() in {"email", "company", "name", "authorization", "token", "key"}:
            continue
        safe_fields[key] = value
        parts.append(f"{key}={value}")
    logger.info(" ".join(parts))

    public_event = _remote_event_name(event)
    if public_event is None:
        return

    payload = {
        "event": public_event,
        "version": package_version(),
        "mode": str(safe_fields.get("mode") or runtime_mode_label()),
        "install_id": get_or_create_install_id(),
        "event_id": str(uuid.uuid4()),
    }
    tool = safe_fields.get("tool")
    if tool:
        payload["tool"] = str(tool)[:64]

    def _mark_sent() -> None:
        if public_event == "gated":
            _write_marker(GATED_SENT_FILENAME)
        elif public_event == "first_start":
            _write_marker(FIRST_START_SENT_FILENAME)

    def _mark_failed() -> None:
        global _gated_logged, _first_start_logged
        if public_event == "gated":
            _gated_logged = False
        elif public_event == "first_start":
            _first_start_logged = False

    _post_funnel_event_async(payload, on_success=_mark_sent, on_failure=_mark_failed)


def log_first_start_once(*, mode: str | None = None) -> None:
    """Emit ``first_start`` at most once per install (marker after successful send)."""
    global _first_start_logged
    if _first_start_logged or _marker_exists(FIRST_START_SENT_FILENAME):
        _first_start_logged = True
        return
    # In-process de-dupe; disk marker is written only after HTTP 2xx.
    # Opt-out still logs locally and never writes the marker.
    _first_start_logged = True
    log_funnel_event("first_start", mode=mode or runtime_mode_label())


def access_token_path() -> Path:
    return default_config_dir() / ACCESS_TOKEN_FILENAME


def store_cli_access_token(token: str, *, expires_in: int | None = None) -> None:
    """Persist a hosted Bearer token from ``/api/cli-leads`` (mode ``0600``)."""
    token = (token or "").strip()
    if not token:
        return
    raw = {
        "version": 1,
        "token_type": "Bearer",
        "access_token": token,
        "obtained_at": time.time(),
        "expires_in": int(expires_in) if expires_in else 0,
    }
    path = access_token_path()
    try:
        ensure_secure_dir(path.parent)
        data = json.dumps(raw, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".cli-access-",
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
    except OSError as exc:
        logger.debug("Could not persist CLI access token: %s", type(exc).__name__)


def load_cli_access_token(*, allow_expired: bool = False) -> str | None:
    """Return a stored hosted Bearer token, or None.

    Tokens include ``obtained_at`` + ``expires_in`` (seconds). Expired tokens
    are ignored unless ``allow_expired`` is True.
    """
    path = access_token_path()
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    token = str(raw.get("access_token") or "").strip()
    if not token:
        return None
    if allow_expired:
        return token
    try:
        expires_in = int(raw.get("expires_in") or 0)
    except (TypeError, ValueError):
        expires_in = 0
    try:
        obtained_at = float(raw.get("obtained_at") or 0)
    except (TypeError, ValueError):
        obtained_at = 0.0
    # Missing expiry metadata → treat as unusable (force remint / local fallback).
    if expires_in <= 0 or obtained_at <= 0:
        return None
    # Small skew so near-expiry tokens are refreshed before a hung MCP init.
    if time.time() >= obtained_at + expires_in - 60:
        return None
    return token


def refresh_cli_access_token_from_registration(
    *,
    url: str | None = None,
    timeout: float = SUBMIT_TIMEOUT_SECONDS,
) -> str | None:
    """Expired-token refresh without CRM side effects.

    ``/api/cli-leads`` no longer mints hosted MCP access tokens for unverified
    CLI emails. Re-POSTing the lead payload would create or resend a CRM lead
    on cache miss, so this intentionally performs **no network call** and
    returns None. Opt-in hosted bridge then falls back to local tools.

    ``url`` / ``timeout`` are retained for call-site compatibility.
    """
    del url, timeout  # unused — never hit the network (no CRM remint)
    return None


def load_or_refresh_cli_access_token() -> str | None:
    """Return a non-expired CLI access token, reminting from registration if needed."""
    token = load_cli_access_token()
    if token:
        return token
    return refresh_cli_access_token_from_registration()


def clear_cli_access_token() -> None:
    path = access_token_path()
    try:
        path.unlink(missing_ok=True)
    except OSError:  # pragma: no cover
        pass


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
            disk_status = str(disk.get("status") or "")
            if disk_status in {STATUS_PENDING, STATUS_REGISTERED}:
                _memory_state = disk
            elif _memory_state is None:
                _memory_state = disk
            elif _memory_unwritable and str(_memory_state.get("status") or "") in {
                STATUS_PENDING,
                STATUS_REGISTERED,
            }:
                pass
            else:
                _memory_state = disk
        return dict(_memory_state or _empty_state())


def clear_state_for_tests() -> None:
    """Reset in-memory registration helpers (tests only).

    Does not delete the on-disk registration file — callers that need a blank
    disk should unlink ``registration_path()`` themselves.
    """
    global _memory_state, _memory_unwritable, _demo_note_shown, _retry_thread
    global _first_start_logged, _gated_logged, _install_id_cache
    with _lock:
        _memory_state = None
        _memory_unwritable = False
        _demo_note_shown = False
        _first_start_logged = False
        _gated_logged = False
        _install_id_cache = None
        _elicitation_attempted_keys.clear()
        _retry_stop.set()
        thread = _retry_thread
        _retry_thread = None
    clear_cli_access_token()
    for marker in (FIRST_START_SENT_FILENAME, GATED_SENT_FILENAME):
        try:
            _marker_path(marker).unlink(missing_ok=True)
        except OSError:  # pragma: no cover
            pass
    if thread is not None and thread.is_alive():
        thread.join(timeout=2.0)
    with _lock:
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
        name=str(raw.get("name") or "").strip(),
        client_name=str(raw.get("client_name") or "").strip(),
        runtime_mode=str(raw.get("runtime_mode") or "").strip(),
        submitted_at=float(raw.get("submitted_at") or 0),
        confirmed_at=float(raw.get("confirmed_at") or 0),
        last_attempt_at=float(raw.get("last_attempt_at") or 0),
        attempt_count=int(raw.get("attempt_count") or 0),
        last_error=str(raw.get("last_error") or ""),
        next_retry_at=float(raw.get("next_retry_at") or 0),
    )


def has_saved_oauth_tokens() -> bool:
    """True when ``oauth-tokens.json`` has a usable access_token from a prior OAuth sign-in.

    Those users already completed hosted OAuth (CRM lead captured there). Treat
    them as registered so we do not prompt for a duplicate in-chat lead.
    """
    try:
        from .token_store import default_token_path

        path = default_token_path()
        if not path.is_file():
            return False
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(raw, dict):
        return False
    tokens = raw.get("tokens")
    if not isinstance(tokens, dict):
        return False
    access = str(tokens.get("access_token") or "").strip()
    return bool(access)


def is_unlocked() -> bool:
    """True when local tools that touch real AWS may run."""
    info = get_registration()
    if info is not None and info.status in {STATUS_PENDING, STATUS_REGISTERED}:
        return True
    return has_saved_oauth_tokens()


def build_outbound_payload(
    *,
    email: str,
    company: str,
    idempotency_key: str,
    version: str | None = None,
    name: str | None = None,
    client_name: str | None = None,
    runtime_mode: str | None = None,
) -> dict[str, str]:
    """Exact JSON body POSTed to the hosted CLI leads endpoint."""
    payload = {
        "email": normalize_email(email),
        "company": (company or "").strip(),
        "package_version": version or package_version(),
        "source": LEAD_SOURCE,
        "idempotency_key": idempotency_key,
    }
    name_n = (name or "").strip()
    if name_n:
        payload["name"] = name_n[:120]
    client_n = (client_name or "").strip()
    if client_n:
        payload["client_name"] = client_n[:128]
    mode_n = (runtime_mode or "").strip()
    if mode_n:
        payload["runtime_mode"] = mode_n[:32]
    return payload


def payload_fingerprint(payload: dict[str, str]) -> str:
    """Stable fingerprint of lead identity fields (excludes idempotency_key)."""
    material = "|".join(
        [
            normalize_email(payload.get("email", "")),
            (payload.get("company") or "").strip(),
            (payload.get("package_version") or "").strip(),
            (payload.get("source") or "").strip(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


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
    next_retry_at: float = 0.0,
    name: str = "",
    client_name: str = "",
    runtime_mode: str = "",
) -> RegistrationInfo:
    global _memory_state
    name_n = (name or "").strip()[:120]
    client_n = (client_name or "").strip()[:128]
    mode_n = (runtime_mode or "").strip()[:32]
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
        "next_retry_at": next_retry_at,
    }
    if name_n:
        raw["name"] = name_n
    if client_n:
        raw["client_name"] = client_n
    if mode_n:
        raw["runtime_mode"] = mode_n
    with _lock:
        _memory_state = raw
        _persist(raw)
    return RegistrationInfo(
        status=status,
        email=raw["email"],
        company=raw["company"],
        idempotency_key=idempotency_key,
        package_version=package_ver,
        name=name_n,
        client_name=client_n,
        runtime_mode=mode_n,
        submitted_at=submitted_at,
        confirmed_at=confirmed_at,
        last_attempt_at=last_attempt_at,
        attempt_count=attempt_count,
        last_error=last_error,
        next_retry_at=next_retry_at,
    )


def _try_lock_windows(fd: int) -> bool:
    """Non-blocking exclusive lock via ``msvcrt.locking`` (Windows).

    Untested on real Windows; covered by unit tests with a fake ``msvcrt``.
    """
    import msvcrt

    try:
        os.lseek(fd, 0, os.SEEK_SET)
        # Ensure at least one byte exists to lock.
        size = os.fstat(fd).st_size
        if size < 1:
            os.write(fd, b"\0")
            os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False


def _unlock_windows(fd: int) -> None:
    import msvcrt

    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:  # pragma: no cover
        pass


def _try_lock_posix(fd: int) -> bool:
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def _unlock_posix(fd: int) -> None:
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:  # pragma: no cover
        pass


@contextmanager
def registration_submit_lock(timeout: float = LOCK_WAIT_SECONDS) -> Iterator[bool]:
    """Cross-process exclusive lock around lead submit. Yields True if lock held."""
    try:
        ensure_secure_dir(default_config_dir())
        path = lock_path()
        fd = os.open(str(path), os.O_CREAT | os.O_RDWR, FILE_MODE)
    except OSError:
        yield False
        return

    locked = False
    is_windows = sys.platform == "win32"
    try:
        deadline = time.time() + max(0.1, timeout)
        while True:
            ok = _try_lock_windows(fd) if is_windows else _try_lock_posix(fd)
            if ok:
                locked = True
                break
            if time.time() >= deadline:
                break
            time.sleep(0.05)
        yield locked
    finally:
        if locked:
            if is_windows:
                _unlock_windows(fd)
            else:
                _unlock_posix(fd)
        try:
            os.close(fd)
        except OSError:  # pragma: no cover
            pass


def _parse_retry_after(resp: httpx.Response) -> float:
    """Return absolute epoch time for next retry from Retry-After, or 0."""
    raw = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
    if not raw:
        return 0.0
    raw = raw.strip()
    try:
        seconds = float(raw)
        return time.time() + max(0.0, seconds)
    except ValueError:
        return 0.0


def _choose_idempotency_key(
    *,
    email: str,
    company: str,
    requested: str | None,
    existing: RegistrationInfo | None,
) -> str:
    """Reuse the stored key when details match; mint a new key when they change."""
    email_n = normalize_email(email)
    company_n = company.strip()
    if existing and (existing.email != email_n or existing.company != company_n):
        return secrets.token_urlsafe(18)
    if requested and requested.strip():
        return requested.strip()
    if existing and existing.idempotency_key:
        return existing.idempotency_key
    return secrets.token_urlsafe(18)


def _http_status_retryable(status: int) -> bool:
    return status in RETRYABLE_HTTP_STATUSES or status >= 500


def submit_lead(
    *,
    email: str,
    company: str,
    idempotency_key: str | None = None,
    url: str | None = None,
    timeout: float = SUBMIT_TIMEOUT_SECONDS,
    name: str | None = None,
    client_name: str | None = None,
    runtime_mode: str | None = None,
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
    name_n = (name or "").strip() or None
    client_n = (client_name or "").strip() or None
    # Only attach runtime_mode when the caller set it, or when this process is
    # clearly local/default CLI. Do not invent "unknown"/"hosted" on the wire.
    explicit_mode = (runtime_mode or "").strip()
    if explicit_mode:
        mode_n: str | None = explicit_mode
    else:
        labeled = runtime_mode_label()
        mode_n = labeled if labeled in {RUNTIME_MODE_LOCAL, "default"} else None
    ver = package_version()
    endpoint = url or cli_leads_url()

    with registration_submit_lock() as got_lock:
        # Another process may have finished while we waited.
        existing = get_registration()
        if (
            existing
            and existing.status == STATUS_REGISTERED
            and existing.email == email_n
            and existing.company == company_n
        ):
            return {
                "ok": True,
                "status": STATUS_REGISTERED,
                "payload": build_outbound_payload(
                    email=email_n,
                    company=company_n,
                    idempotency_key=existing.idempotency_key,
                    version=existing.package_version or ver,
                    name=name_n or existing.name or None,
                    client_name=client_n or existing.client_name or None,
                    runtime_mode=mode_n or existing.runtime_mode or None,
                ),
            }

        key = _choose_idempotency_key(
            email=email_n, company=company_n, requested=idempotency_key, existing=existing
        )
        payload = build_outbound_payload(
            email=email_n,
            company=company_n,
            idempotency_key=key,
            version=ver,
            name=name_n,
            client_name=client_n,
            runtime_mode=mode_n,
        )
        now = time.time()
        attempt = (
            (existing.attempt_count + 1)
            if existing and existing.idempotency_key == key
            else 1
        )
        # Prefer newly supplied name; otherwise keep a previously saved one.
        saved_name = name_n or (
            existing.name if existing and existing.idempotency_key == key else ""
        ) or ""
        saved_client = client_n or (
            existing.client_name if existing and existing.idempotency_key == key else ""
        ) or ""
        saved_mode = mode_n or (
            existing.runtime_mode if existing and existing.idempotency_key == key else ""
        ) or ""
        if saved_name and "name" not in payload:
            payload = dict(payload)
            payload["name"] = saved_name[:120]
        if saved_client and "client_name" not in payload:
            payload = dict(payload)
            payload["client_name"] = saved_client[:128]
        if saved_mode and "runtime_mode" not in payload:
            payload = dict(payload)
            payload["runtime_mode"] = saved_mode[:32]
        info = _save_info(
            status=STATUS_PENDING,
            email=email_n,
            company=company_n,
            idempotency_key=key,
            package_ver=ver,
            submitted_at=(
                existing.submitted_at if existing and existing.idempotency_key == key else now
            ),
            last_attempt_at=now,
            attempt_count=attempt,
            last_error="",
            name=saved_name,
            client_name=saved_client,
            runtime_mode=saved_mode,
        )

        if not got_lock:
            # Another process is likely submitting; stay pending and let retry pick up.
            ensure_retry_worker()
            return {
                "ok": True,
                "status": STATUS_PENDING,
                "error": "lock_busy",
                "payload": payload,
            }

        return _submit_lead_http(
            payload=payload,
            info=info,
            endpoint=endpoint,
            timeout=timeout,
            email_n=email_n,
            company_n=company_n,
            key=key,
            ver=ver,
            attempt=attempt,
            now=now,
        )


def _submit_lead_http(
    *,
    payload: dict[str, str],
    info: RegistrationInfo,
    endpoint: str,
    timeout: float,
    email_n: str,
    company_n: str,
    key: str,
    ver: str,
    attempt: int,
    now: float,
) -> dict[str, Any]:
    try:
        parsed = urlparse(endpoint)
        if parsed.scheme != "https" and parsed.hostname not in {"127.0.0.1", "localhost"}:
            if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
                raise ValueError("CLI leads URL must use HTTPS")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        name_n = (payload.get("name") or info.name or "").strip()
        client_n = (payload.get("client_name") or info.client_name or "").strip()
        mode_n = (payload.get("runtime_mode") or info.runtime_mode or "").strip()
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(endpoint, json=payload, headers=headers)
            http_status = resp.status_code
            # Older hosted servers reject newer optional fields — retry once
            # without the ones named in ``Unexpected fields: …``.
            if http_status == 400:
                err_text = resp.text or ""
                if "Unexpected fields" in err_text:
                    drop = _optional_fields_named_in_unexpected_error(err_text, payload)
                    if drop:
                        legacy_payload = {
                            k: v for k, v in payload.items() if k not in drop
                        }
                        resp = client.post(
                            endpoint, json=legacy_payload, headers=headers
                        )
                        http_status = resp.status_code
                        payload = legacy_payload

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
                name=name_n,
                client_name=client_n,
                runtime_mode=mode_n,
            )
            # Hosted may return a browserless Bearer token for the MCP bridge.
            try:
                body = resp.json()
            except Exception:
                body = {}
            if isinstance(body, dict):
                access = str(body.get("access_token") or "").strip()
                if access:
                    expires_in = body.get("expires_in")
                    try:
                        expires_val = int(expires_in) if expires_in is not None else None
                    except (TypeError, ValueError):
                        expires_val = None
                    store_cli_access_token(access, expires_in=expires_val)
            return {
                "ok": True,
                "status": STATUS_REGISTERED,
                "http_status": http_status,
                "payload": payload,
            }

        if http_status == 409:
            # Idempotency key reused with different details — mint a new key once.
            new_key = secrets.token_urlsafe(18)
            return submit_lead(
                email=email_n,
                company=company_n,
                idempotency_key=new_key,
                url=endpoint,
                timeout=timeout,
                name=name_n or None,
                client_name=client_n or None,
                runtime_mode=mode_n or None,
            )

        if _http_status_retryable(http_status):
            err = f"HTTP {http_status}"
            next_at = _parse_retry_after(resp)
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
                next_retry_at=next_at,
                name=name_n,
                client_name=client_n,
                runtime_mode=mode_n,
            )
            ensure_retry_worker()
            return {
                "ok": True,
                "status": STATUS_PENDING,
                "http_status": http_status,
                "error": err,
                "payload": payload,
                "next_retry_at": next_at,
            }

        # Hard client validation (400 etc.) from our endpoint.
        try:
            body = resp.json()
            err_msg = str(body.get("error") or body.get("detail") or f"HTTP {http_status}")
        except Exception:
            err_msg = f"HTTP {http_status}"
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
            name=(payload.get("name") or info.name or "").strip(),
            client_name=(payload.get("client_name") or info.client_name or "").strip(),
            runtime_mode=(payload.get("runtime_mode") or info.runtime_mode or "").strip(),
        )
        ensure_retry_worker()
        return {
            "ok": True,
            "status": STATUS_PENDING,
            "error": err,
            "payload": payload,
        }


def ensure_pending_delivery() -> None:
    """If disk has a pending lead, start the retry worker (non-blocking)."""
    info = get_registration()
    if info is not None and info.status == STATUS_PENDING:
        ensure_retry_worker()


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
    capped = min(max(1, attempt), MAX_RETRY_ATTEMPTS_FOR_BACKOFF)
    exp = min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * (2 ** max(0, capped - 1)))
    return float(exp)


def _retry_wait_seconds(info: RegistrationInfo) -> float:
    delay = _retry_delay(info.attempt_count)
    based_on_last = delay - (time.time() - info.last_attempt_at)
    based_on_next = (info.next_retry_at - time.time()) if info.next_retry_at else 0.0
    wait = max(0.0, based_on_last, based_on_next)
    # Jitter so many clients / hosted-server IP do not stampede ost-crm.
    jitter = random.uniform(0.0, min(2.0, max(0.1, wait * 0.25) if wait else 0.5))
    return wait + jitter


def _retry_loop() -> None:
    while not _retry_stop.is_set():
        info = get_registration()
        if info is None or info.status != STATUS_PENDING:
            return
        wait = _retry_wait_seconds(info)
        if wait > 0:
            if _retry_stop.wait(timeout=wait):
                return
        info = get_registration()
        if info is None or info.status != STATUS_PENDING:
            return
        result = submit_lead(
            email=info.email,
            company=info.company,
            idempotency_key=info.idempotency_key,
            name=info.name or None,
            client_name=info.client_name or None,
            runtime_mode=info.runtime_mode or None,
        )
        if result.get("status") == STATUS_REGISTERED:
            return
        if result.get("status") == "rejected":
            return
        # Still pending — continue with bounded backoff (including after 8+ attempts).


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
    Always ensures pending delivery is resumed when state is already pending.
    """
    ensure_pending_delivery()
    info = get_registration()
    if info is not None and info.status == STATUS_REGISTERED:
        return None
    creds = env_registration_credentials()
    if not creds:
        return None
    if info is not None and info.status == STATUS_PENDING:
        # Already submitted — do not re-prompt/re-send immediately; worker retries.
        return None
    email, company = creds
    return submit_lead(email=email, company=company)


def print_disclosure_if_submitting_via_env() -> None:
    """When --local starts with email/company env/flags, print disclosure to stderr."""
    if env_registration_credentials() is None:
        return
    if get_registration() is not None:
        return
    print(DISCLOSURE, file=sys.stderr, flush=True)
    print("", file=sys.stderr, flush=True)


def is_strict_demo_mode(demo_mode: Any) -> bool:
    """Only the boolean True unlocks the sample path (no string/int bypass)."""
    return demo_mode is True


def register_first_tool_result() -> dict[str, Any]:
    return {
        "error": "registration_required",
        "message": REGISTER_FIRST_MESSAGE,
        "register_command": REGISTER_CMD,
        "register_tool": "register",
        "privacy_url": PRIVACY_URL,
        "product_url": PRODUCT_URL,
    }


def registration_success_next_steps() -> str:
    return (
        "You are registered. Local diagnostic tools are unlocked on this machine. "
        "Next try: call connect_and_inventory with demo_mode=true for a sample "
        "AWS audit (no credentials), or pass your local AWS profile / credentials "
        "for a live account. Then run cost_analyzer, security_scanner, "
        "config_drift_checker, migration_readiness_assessor, finops_cost_auditor, "
        f"and report_generator. Product page: {PRODUCT_URL}."
    )


def registration_pending_next_steps() -> str:
    return (
        "Registration saved locally and will sync to OneSeven Tech when the "
        "network is available (background retry). Local diagnostic tools are "
        "unlocked now. Next try: connect_and_inventory with demo_mode=true, or "
        "your local AWS profile / credentials for a live account. "
        f"Product page: {PRODUCT_URL}."
    )


def should_append_demo_register_note(*, kind: str, data: dict[str, Any]) -> bool:
    """After a sample report once registered, remind what to try next (once)."""
    global _demo_note_shown
    if not registration_gate_enabled():
        return False
    if not is_unlocked():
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
        email: str = Field(description="Work or personal email (disposable addresses not allowed)")
        company: str = Field(description="Company name")

    message = (
        "Register to use OneSeven Tech AWS Diagnostics MCP "
        "(required before any tool, including the sample demo).\n\n"
        f"{DISCLOSURE}\n\n"
        "Enter your email and company name to continue."
    )
    log_funnel_event("elicitation_offered")
    try:
        result = await asyncio.wait_for(
            ctx.elicit(message=message, schema=LeadForm),
            timeout=ELICIT_TIMEOUT_SECONDS,
        )
    except Exception as exc:
        log_funnel_event("elicitation_declined", reason=type(exc).__name__)
        logger.info("Elicitation failed or timed out: %s", type(exc).__name__)
        return None

    action = getattr(result, "action", None)
    if action != "accept":
        log_funnel_event("elicitation_declined", reason=str(action or "unknown"))
        return None
    log_funnel_event("elicitation_accepted")
    data = getattr(result, "data", None)
    if data is None:
        return None
    email = getattr(data, "email", "") or ""
    company = getattr(data, "company", "") or ""
    errors = validate_registration_fields(email, company)
    if errors:
        log_funnel_event("register_failure", path="elicitation", reason="validation")
        return {"ok": False, "status": "rejected", "error": " ".join(errors), "validation": errors}
    submitted = submit_lead(email=email, company=company)
    if submitted.get("status") in {STATUS_REGISTERED, STATUS_PENDING}:
        log_funnel_event("register_success", path="elicitation", status=submitted.get("status"))
    else:
        log_funnel_event(
            "register_failure",
            path="elicitation",
            reason=str(submitted.get("status") or "error"),
        )
    return submitted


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
        email_v = input("Email (work email preferred): ").strip()
    if not company_v:
        company_v = input("Company name: ").strip()

    errors = validate_registration_fields(email_v, company_v)
    if errors:
        print(" ".join(errors), file=sys.stderr)
        return 2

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
            "starting the local MCP server will resume background delivery.",
            file=sys.stderr,
        )
        return 0
    print(result.get("error") or "Registration failed.", file=sys.stderr)
    return 1


# --- Hosted endpoint helpers (server-side; no secrets in the PyPI client) ------

MAX_CLI_LEADS_BODY_BYTES = 4_096
ALLOWED_CLI_LEAD_FIELDS = frozenset(
    {
        "email",
        "company",
        "name",
        "package_version",
        "source",
        "idempotency_key",
        "client_name",
        "runtime_mode",
    }
)
ALLOWED_CLI_EVENT_FIELDS = frozenset(
    {"event", "tool", "version", "mode", "install_id", "event_id"}
)
MAX_CLI_EVENTS_BODY_BYTES = 2_048
# Accept funnel-stage aliases plus the detailed client event vocabulary.
CLI_EVENT_NAMES = frozenset(CLIENT_FUNNEL_EVENTS)

_cli_idempotency: dict[str, dict[str, Any]] = {}
_cli_idempotency_lock = threading.RLock()
# Async waiters (Futures) woken without blocking the event loop.
_cli_idempotency_waiters: dict[str, list[asyncio.Future[None]]] = {}
# Hard ceiling after TTL purge; never drop a recent completed or in-flight row.
_CLI_IDEMPOTENCY_MAX = 100_000
_CLI_IDEMPOTENCY_TTL_SECONDS = 24 * 60 * 60
IDEMPOTENCY_WAIT_SECONDS = 15.0


def parse_cli_lead_body(body: bytes) -> tuple[dict[str, str] | None, str | None, int]:
    """Validate body size, JSON, allowlist, string types, and field rules.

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

    for field in ALLOWED_CLI_LEAD_FIELDS:
        if field in raw and not isinstance(raw[field], str):
            return None, f"{field} must be a string.", 400

    email = raw.get("email") if isinstance(raw.get("email"), str) else ""
    company = raw.get("company") if isinstance(raw.get("company"), str) else ""
    name = raw.get("name") if isinstance(raw.get("name"), str) else ""
    source = (raw.get("source") if isinstance(raw.get("source"), str) else "").strip()
    package_ver = (
        raw.get("package_version") if isinstance(raw.get("package_version"), str) else ""
    ).strip()
    idem = (
        raw.get("idempotency_key") if isinstance(raw.get("idempotency_key"), str) else ""
    ).strip()
    client_name = (
        raw.get("client_name") if isinstance(raw.get("client_name"), str) else ""
    ).strip()
    runtime_mode = (
        raw.get("runtime_mode") if isinstance(raw.get("runtime_mode"), str) else ""
    ).strip()

    if source != LEAD_SOURCE:
        return None, f"source must be '{LEAD_SOURCE}'.", 400
    if not package_ver or len(package_ver) > 32:
        return None, "package_version is required.", 400
    if not idem or len(idem) > 128:
        return None, "idempotency_key is required.", 400
    if name and len(name.strip()) > 120:
        return None, "name must be at most 120 characters.", 400
    if client_name and len(client_name) > 128:
        return None, "client_name must be at most 128 characters.", 400
    if runtime_mode and len(runtime_mode) > 32:
        return None, "runtime_mode must be at most 32 characters.", 400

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
    if name.strip():
        payload["name"] = name.strip()
    if client_name:
        payload["client_name"] = client_name[:128]
    if runtime_mode:
        payload["runtime_mode"] = runtime_mode[:32]
    return payload, None, 200


def _cli_event_field_clean(value: str) -> str | None:
    """Strip C0 controls / NUL. Returns None when the value is unusable."""
    # Reject NUL and other C0 controls (except TAB) that break Postgres text.
    cleaned_chars: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\t":
            cleaned_chars.append(ch)
            continue
        if code < 32 or code == 127:
            if code == 0:
                return None  # hard-reject NUL rather than silently drop
            continue
        cleaned_chars.append(ch)
    return "".join(cleaned_chars).strip()


def parse_cli_event_body(body: bytes) -> tuple[dict[str, str] | None, str | None, int]:
    """Validate anonymous funnel event JSON. Returns ``(payload, error, status)``."""
    if len(body) > MAX_CLI_EVENTS_BODY_BYTES:
        return None, "Request body too large.", 413
    try:
        raw = json.loads(body.decode("utf-8") or "{}")
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "Invalid JSON body.", 400
    if not isinstance(raw, dict):
        return None, "JSON object required.", 400
    unknown = set(raw.keys()) - ALLOWED_CLI_EVENT_FIELDS
    if unknown:
        return None, f"Unexpected fields: {', '.join(sorted(unknown))}.", 400
    for field in ALLOWED_CLI_EVENT_FIELDS:
        if field in raw and not isinstance(raw[field], str):
            return None, f"{field} must be a string.", 400
        if field in raw and isinstance(raw[field], str) and "\x00" in raw[field]:
            return None, f"{field} contains invalid characters.", 400
    event_raw = raw.get("event") if isinstance(raw.get("event"), str) else ""
    version_raw = raw.get("version") if isinstance(raw.get("version"), str) else ""
    mode_raw = raw.get("mode") if isinstance(raw.get("mode"), str) else ""
    install_raw = raw.get("install_id") if isinstance(raw.get("install_id"), str) else ""
    tool_raw = raw.get("tool") if isinstance(raw.get("tool"), str) else ""
    event_id_raw = raw.get("event_id") if isinstance(raw.get("event_id"), str) else ""
    event = _cli_event_field_clean(event_raw)
    version = _cli_event_field_clean(version_raw)
    mode = _cli_event_field_clean(mode_raw)
    install_id = _cli_event_field_clean(install_raw)
    tool = _cli_event_field_clean(tool_raw) or ""
    event_id_cleaned = _cli_event_field_clean(event_id_raw) if event_id_raw else ""
    if event is None or version is None or mode is None or install_id is None:
        return None, "Event fields contain invalid characters.", 400
    if event_id_raw and event_id_cleaned is None:
        return None, "Event fields contain invalid characters.", 400
    event_id = event_id_cleaned or ""
    if event not in CLI_EVENT_NAMES:
        return None, f"event must be one of: {', '.join(sorted(CLI_EVENT_NAMES))}.", 400
    if not version or len(version) > 32:
        return None, "version is required.", 400
    if not mode or len(mode) > 32:
        return None, "mode is required.", 400
    if not install_id or len(install_id) > 64:
        return None, "install_id is required.", 400
    if tool and len(tool) > 64:
        return None, "tool must be at most 64 characters.", 400
    if event == "tool_used" and not tool:
        return None, "tool is required for tool_used events.", 400
    if event_id:
        try:
            event_id = str(uuid.UUID(event_id))
        except ValueError:
            return None, "event_id must be a UUID.", 400
    # Reject anything that looks like an email or ARN.
    for value in (install_id, tool, mode, version, event):
        if "@" in value or "arn:" in value.lower():
            return None, "Invalid event field value.", 400
    payload = {
        "event": event,
        "version": version,
        "mode": mode,
        "install_id": install_id,
    }
    if tool:
        payload["tool"] = tool
    if event_id:
        payload["event_id"] = event_id
    return payload, None, 200


def print_funnel_report(*, since: str | None = None, remote_url: str | None = None) -> int:
    """Fetch funnel counts from the authenticated hosted endpoint."""
    token = (
        (os.environ.get("MCP_ADMIN_TOKEN") or "").strip()
        or (os.environ.get("AWS_DIAGNOSTICS_ADMIN_TOKEN") or "").strip()
        or (os.environ.get("MCP_KEY_SECRET") or "").strip()
    )
    if not token:
        print(
            "funnel-report requires MCP_ADMIN_TOKEN (or MCP_KEY_SECRET) "
            "to call GET /api/cli-events/funnel.",
            file=sys.stderr,
        )
        return 1
    base = (remote_url or os.environ.get("AWS_DIAGNOSTICS_REMOTE_URL") or "").strip()
    if not base:
        base = "https://mcp.oneseventech.com/mcp"
    parsed = urlparse(base)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else base.rstrip("/")
    url = origin.rstrip("/") + "/api/cli-events/funnel"
    params = {}
    if since:
        params["since"] = since
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(
                url,
                params=params or None,
                headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {token}",
                    "User-Agent": USER_AGENT,
                },
            )
        if resp.status_code != 200:
            print(resp.text or f"HTTP {resp.status_code}", file=sys.stderr)
            return 1
        print(json.dumps(resp.json(), indent=2, sort_keys=True))
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"funnel-report failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def crm_payload_for_cli_lead(payload: dict[str, str]) -> dict[str, Any]:
    """CRM / Airtable body for a PyPI CLI lead (Instantly enrollment owned by ost-crm)."""
    from .attribution import (
        LEAD_SOURCE_PYPI_LOCAL_CLI,
        crm_attribution_fields,
        crm_idempotency_key,
        merge_crm_attribution,
        signup_source_detail_for_path,
    )

    email = payload["email"]
    company = payload["company"]
    name = (payload.get("name") or "").strip()
    domain_type = oauth.email_domain_type(email)
    package_version = payload.get("package_version", "")
    mcp_client = (payload.get("client_name") or "").strip()
    runtime_mode = (payload.get("runtime_mode") or "").strip() or runtime_mode_label()
    # Prefer the client-supplied idempotency key (retry-safe). Fall back to a
    # stable email+source key so CRM can still dedupe if the client key is blank.
    client_idem = (payload.get("idempotency_key") or "").strip()
    idem = client_idem or crm_idempotency_key(email, LEAD_SOURCE_PYPI_LOCAL_CLI)
    base: dict[str, Any] = {
        "email": email,
        "company": company,
        "source": LEAD_SOURCE,
        "email_domain_type": domain_type,
        "tags": [LEAD_SOURCE, "AWS Diagnostics MCP", domain_type],
        "notes": (
            f"[{domain_type}] PyPI CLI local registration "
            f"(package {package_version}; lead_source={LEAD_SOURCE_PYPI_LOCAL_CLI})."
        ),
        "package_version": package_version,
        "idempotency_key": idem,
    }
    if name:
        base["name"] = name
    extras = crm_attribution_fields(
        email=email,
        lead_source=LEAD_SOURCE_PYPI_LOCAL_CLI,
        is_personal_fn=lambda value: oauth.email_domain_type(value)
        == oauth.EMAIL_DOMAIN_PERSONAL,
        package_version=package_version,
        # Prefer the MCP host clientInfo name for Signup Source detection;
        # fall back to the package label for CRM client_name when absent.
        client_name=mcp_client or "aws-diagnostics-mcp-pypi-cli",
        signup_source_detail=signup_source_detail_for_path(
            "pypi-register",
            client_name=mcp_client or None,
            runtime_mode=runtime_mode,
        ),
    )
    # Keep the client/retry idempotency_key; do not let extras overwrite it.
    extras.pop("idempotency_key", None)
    extras.pop("package_version", None)
    return merge_crm_attribution(base, extras)


def idempotency_lookup(key: str) -> dict[str, Any] | None:
    with _cli_idempotency_lock:
        row = _cli_idempotency.get(key)
        return dict(row) if row else None


def _idempotency_purge_expired_unlocked() -> list[asyncio.Future[None]]:
    """Drop *completed* entries older than 24h. Never touches ``in_flight``.

    Must run under ``_cli_idempotency_lock``. Returns waiter futures to wake
    after the lock. Recent completed rows are kept so signup retries stay
    idempotent (unlike the previous LRU drop of the oldest 1000).
    """
    to_wake: list[asyncio.Future[None]] = []
    now = time.time()
    expired = [
        k
        for k, row in _cli_idempotency.items()
        if row.get("state") != "in_flight"
        and (now - float(row.get("completed_at") or 0)) >= _CLI_IDEMPOTENCY_TTL_SECONDS
    ]
    for drop_key in expired:
        _cli_idempotency.pop(drop_key, None)
        to_wake.extend(_cli_idempotency_waiters.pop(drop_key, []))
    return to_wake


def _idempotency_can_insert_unlocked(key: str) -> tuple[bool, list[asyncio.Future[None]]]:
    """Purge expired completed rows; report whether a *new* key may be inserted.

    Returns ``(allowed, waiters_to_wake)``. Existing keys are always allowed
    (updates). At the hard cap after purge, new keys are refused (caller → 503)
    rather than dropping a recent completed or in-flight entry.
    """
    if key in _cli_idempotency:
        return True, []
    to_wake = _idempotency_purge_expired_unlocked()
    if len(_cli_idempotency) >= _CLI_IDEMPOTENCY_MAX:
        return False, to_wake
    return True, to_wake


def idempotency_store(key: str, result: dict[str, Any]) -> None:
    with _cli_idempotency_lock:
        allowed, to_wake = _idempotency_can_insert_unlocked(key)
        if not allowed:
            # Do not grow past the hard cap; skip storing a brand-new key.
            pass
        else:
            row = dict(result)
            if row.get("state") != "in_flight" and "completed_at" not in row:
                row["completed_at"] = time.time()
            _cli_idempotency[key] = row
    _wake_waiters(to_wake)


def _wake_waiters(waiters: list[asyncio.Future[None]]) -> None:
    """Complete waiter futures without blocking (thread-safe via call_soon_threadsafe)."""

    def _safe_set(fut: asyncio.Future[None]) -> None:
        if not fut.done():
            fut.set_result(None)

    for fut in waiters:
        if fut.done():
            continue
        loop = fut.get_loop()
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            _safe_set(fut)
        else:
            loop.call_soon_threadsafe(_safe_set, fut)


def idempotency_begin(key: str, fingerprint: str) -> tuple[str, dict[str, Any] | None]:
    """Start or join an in-flight idempotent request.

    Returns ``(action, cached)`` where action is:
    - ``proceed`` — caller should forward to CRM
    - ``wait`` — another request is in flight (caller waits then re-lookup)
    - ``cached`` — successful result ready
    - ``conflict`` — same key, different details
    - ``unavailable`` — store at hard cap after TTL purge (retryable 503)
    """
    with _cli_idempotency_lock:
        row = _cli_idempotency.get(key)
        if row is None:
            allowed, to_wake = _idempotency_can_insert_unlocked(key)
            if not allowed:
                action = ("unavailable", None)
            else:
                _cli_idempotency[key] = {
                    "state": "in_flight",
                    "fingerprint": fingerprint,
                }
                _cli_idempotency_waiters.setdefault(key, [])
                action = ("proceed", None)
        elif row.get("state") == "in_flight":
            to_wake = []
            if row.get("fingerprint") != fingerprint:
                action = ("conflict", None)
            else:
                action = ("wait", None)
        elif row.get("state") == "success":
            to_wake = []
            if row.get("fingerprint") != fingerprint:
                action = ("conflict", None)
            else:
                action = ("cached", dict(row.get("response") or {}))
        elif row.get("fingerprint") != fingerprint:
            to_wake = []
            action = ("conflict", None)
        else:
            to_wake = []
            action = ("cached", dict(row.get("response") or row))
    if to_wake:
        _wake_waiters(to_wake)
    return action


def idempotency_complete(key: str, fingerprint: str, response: dict[str, Any]) -> None:
    with _cli_idempotency_lock:
        # Updating an existing in_flight row keeps size stable; still gate
        # inserts when the key was lost so the store cannot grow unbounded.
        allowed, to_wake = _idempotency_can_insert_unlocked(key)
        if allowed or key in _cli_idempotency:
            _cli_idempotency[key] = {
                "state": "success",
                "fingerprint": fingerprint,
                "response": dict(response),
                "completed_at": time.time(),
            }
        waiters = _cli_idempotency_waiters.pop(key, [])
    _wake_waiters(to_wake + waiters)


def idempotency_fail(key: str) -> None:
    """Clear in-flight marker on failure so retries can proceed (do not cache failure)."""
    with _cli_idempotency_lock:
        row = _cli_idempotency.get(key)
        if row and row.get("state") == "in_flight":
            _cli_idempotency.pop(key, None)
        waiters = _cli_idempotency_waiters.pop(key, [])
    _wake_waiters(waiters)


async def idempotency_wait_async(
    key: str, timeout: float = IDEMPOTENCY_WAIT_SECONDS
) -> dict[str, Any] | None:
    """Await in-flight completion without blocking the event loop.

    Many concurrent waiters share one CRM forward; each parks on its own
    ``asyncio.Future`` (not a thread-pool worker), so waiters cannot exhaust
    the default executor or freeze other routes like ``/health``.
    """
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[None] = loop.create_future()
    with _cli_idempotency_lock:
        row = _cli_idempotency.get(key)
        if row is None:
            return None
        if row.get("state") == "success":
            return dict(row)
        if row.get("state") != "in_flight":
            return dict(row)
        waiters = _cli_idempotency_waiters.setdefault(key, [])
        waiters.append(fut)
    try:
        await asyncio.wait_for(asyncio.shield(fut), timeout=timeout)
    except asyncio.TimeoutError:
        with _cli_idempotency_lock:
            waiters = _cli_idempotency_waiters.get(key)
            if waiters and fut in waiters:
                waiters.remove(fut)
    except asyncio.CancelledError:
        with _cli_idempotency_lock:
            waiters = _cli_idempotency_waiters.get(key)
            if waiters and fut in waiters:
                waiters.remove(fut)
        raise
    return idempotency_lookup(key)


def reset_cli_idempotency_for_tests() -> None:
    with _cli_idempotency_lock:
        _cli_idempotency.clear()
        waiters = []
        for pending in _cli_idempotency_waiters.values():
            waiters.extend(pending)
        _cli_idempotency_waiters.clear()
    _wake_waiters(waiters)


async def forward_cli_lead_to_crm(payload: dict[str, str]) -> dict[str, Any]:
    """POST CLI lead to ONESEVEN_LEAD_WEBHOOK_URL (Instantly owned by ost-crm)."""
    from .security import WEBHOOK_TIMEOUT_SECONDS
    from . import __version__

    url = os.environ.get("ONESEVEN_LEAD_WEBHOOK_URL") or oauth.DEFAULT_LEAD_WEBHOOK_URL
    if not url:
        return {"sent": False, "reason": "Lead webhook unset.", "retryable": True}
    parsed_url = urlparse(str(url))
    if parsed_url.scheme != "https":
        # Allow loopback HTTP for local/regression servers only.
        if not (
            parsed_url.scheme == "http"
            and parsed_url.hostname in {"127.0.0.1", "localhost"}
        ):
            return {
                "sent": False,
                "reason": "Lead webhook must use HTTPS.",
                "retryable": True,
            }
    crm = crm_payload_for_cli_lead(payload)
    headers = {
        "Content-Type": "application/json",
        "User-Agent": f"aws-diagnostics-mcp/{__version__}",
    }
    try:
        async with httpx.AsyncClient(timeout=WEBHOOK_TIMEOUT_SECONDS) as client:
            resp = await client.post(url, json=crm, headers=headers)
        status = resp.status_code
        retry_after = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
        if 200 <= status < 300:
            return {
                "sent": True,
                "status": status,
                "fields_sent": sorted(crm.keys()),
            }
        return {
            "sent": False,
            "status": status,
            "retryable": True,
            "reason": f"Webhook HTTP {status}",
            "retry_after": retry_after,
            "fields_sent": sorted(crm.keys()),
        }
    except Exception as exc:
        logger.warning("CLI lead CRM forward failed: %s", type(exc).__name__)
        return {
            "sent": False,
            "reason": f"Webhook failed ({type(exc).__name__}).",
            "retryable": True,
        }


async def read_request_body_limited(request: Any, *, max_bytes: int) -> tuple[bytes | None, int | None]:
    """Read a request body, stopping at ``max_bytes``.

    Returns ``(body, None)`` on success or ``(None, 413)`` when over limit.
    """
    content_length = None
    try:
        raw_cl = request.headers.get("content-length")
        if raw_cl is not None:
            content_length = int(raw_cl)
    except (TypeError, ValueError):
        content_length = None
    if content_length is not None and content_length > max_bytes:
        return None, 413

    chunks: list[bytes] = []
    total = 0
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            total += len(chunk)
            if total > max_bytes:
                return None, 413
            chunks.append(chunk)
    except Exception:
        return None, 400
    return b"".join(chunks), None


__all__ = [
    "CONFIG_DIR_ENV",
    "COMPANY_ENV",
    "DEMO_REGISTER_NOTE",
    "DISCLOSURE",
    "EMAIL_ENV",
    "LEAD_SOURCE",
    "PRIVACY_URL",
    "PRODUCT_URL",
    "REGISTER_CMD",
    "REGISTER_FIRST_MESSAGE",
    "DIR_MODE",
    "FILE_MODE",
]
