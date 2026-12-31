"""Real-uvicorn subprocess regression for signup/access log privacy.

Starts the hosted Streamable HTTP app under uvicorn (subprocess), hits every
signup route (success + failure) plus malformed request-targets, path-embedded
keys, attribution probes, and an intentional 500. Asserts unique fake values
never appear in the child's complete stdout/stderr (including URL-encoded forms).

CRM is a local dummy webhook only. AWS ResolveCustomer and Instantly are mocked
inside the launcher. Never runs ``tests/test_oauth_browser_csp.py``.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, urlencode

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = Path(__file__).resolve().parent / "_privacy_uvicorn_launcher.py"

# Unique fakes for this module — must never appear in server logs.
UV_EMAIL = "uv.privacy.work.7722@acme-uv-privacy.example"
UV_PERSONAL = "uv.privacy.personal.7722@gmail.com"
UV_COMPANY = "UV Privacy Leakcheck Corp 7722"
UV_CUSTOMER = "cust-UV-PRIVACY-7722"
UV_ACCOUNT = "772200007722"
UV_PRODUCT = "prod-UV-PRIVACY-7722"
UV_KEY = "ost_uv_privacy_never_log_7722_abcdef"
UV_UTM_EMAIL = "utm-leak-7722@evil.example"
DUMMY_MARKERS = (
    UV_EMAIL,
    UV_PERSONAL,
    UV_COMPANY,
    UV_CUSTOMER,
    UV_ACCOUNT,
    UV_KEY,
    UV_UTM_EMAIL,
    "Bearer ost_",
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _CrmHandler(BaseHTTPRequestHandler):
    payloads: list[dict[str, Any]] = []

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            body = {}
        type(self).payloads.append(body if isinstance(body, dict) else {})
        data = b'{"ok":true,"lead_id":"UV-CRM"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


def _self_signed_ssl_context() -> tuple[ssl.SSLContext, tempfile.TemporaryDirectory]:
    """Create a throwaway self-signed cert for the local HTTPS CRM mock."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    tmp = tempfile.TemporaryDirectory(prefix="uv-crm-tls-")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = Path(tmp.name) / "cert.pem"
    key_path = Path(tmp.name) / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    return ctx, tmp


@pytest.fixture(scope="module")
def crm_server():
    _CrmHandler.payloads = []
    port = _free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", port), _CrmHandler)
    ssl_ctx, tmp = _self_signed_ssl_context()
    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, name="uv-crm", daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{port}/leads", _CrmHandler
    httpd.shutdown()
    thread.join(timeout=5)
    tmp.cleanup()


@pytest.fixture(scope="module")
def uvicorn_proc(crm_server, tmp_path_factory):
    crm_url, crm_handler = crm_server
    cfg = tmp_path_factory.mktemp("uv-privacy-cfg")
    port = _free_port()
    env = os.environ.copy()
    env.update(
        {
            # Plain HTTP loopback dummy CRM. Launcher patches signup HTTPS checks to
            # match CLI's loopback allowance so forwards actually hit this mock.
            "ONESEVEN_LEAD_WEBHOOK_URL": crm_url,
            "MCP_KEY_SECRET": "uv-privacy-signing-secret-for-pytest",
            "MCP_PUBLIC_BASE_URL": "https://mcp.oneseventech.com",
            "MCP_REMOTE_MODE": "1",
            "MCP_REQUIRE_OAUTH": "false",
            "MCP_KEY_CORS_ORIGINS": "https://www.oneseventech.com,https://oneseventech.com",
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "PRIVACY_TEST_HOST": "127.0.0.1",
            "PRIVACY_TEST_PORT": str(port),
            "PRIVACY_TEST_CUSTOMER_ID": UV_CUSTOMER,
            "PRIVACY_TEST_ACCOUNT_ID": UV_ACCOUNT,
            "PRIVACY_TEST_PRODUCT_CODE": UV_PRODUCT,
            "PRIVACY_TEST_BOOM_EMAIL": UV_EMAIL,
            "PRIVACY_TEST_BOOM_KEY": UV_KEY,
            "PRIVACY_TEST_BOOM_COMPANY": UV_COMPANY,
            "INSTANTLY_API_KEY": "uv-instantly-key-not-for-logs",
            "INSTANTLY_CAMPAIGN_ID": "uv-campaign-7722",
            "PYTHONPATH": str(REPO_ROOT / "src")
            + os.pathsep
            + env.get("PYTHONPATH", ""),
        }
    )
    # Ensure Instantly is configured so forward paths run (still mocked).
    proc = subprocess.Popen(
        [sys.executable, str(LAUNCHER)],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    ready = False
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read() if proc.stdout else ""
            raise AssertionError(f"uvicorn launcher exited early:\n{out}")
        try:
            with httpx.Client(timeout=0.5) as client:
                if client.get(f"{base}/health").status_code == 200:
                    ready = True
                    break
        except Exception:
            time.sleep(0.05)
    if not ready:
        proc.terminate()
        out = proc.stdout.read() if proc.stdout else ""
        raise AssertionError(f"uvicorn not ready:\n{out}")

    yield base, proc, crm_handler

    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _encoded_forms(value: str) -> list[str]:
    """Plain + single/double percent-encoded forms to search for in logs."""
    forms = {value, quote(value, safe=""), quote_plus(value)}
    once = quote(value, safe="")
    forms.add(quote(once, safe=""))
    return [f for f in forms if f]


def _assert_clean(blob: str, *, context: str) -> None:
    lower = blob.lower()
    for marker in DUMMY_MARKERS:
        for form in _encoded_forms(marker):
            assert form.lower() not in lower, f"{context}: found {form!r}"
    assert "ost_" not in lower, f"{context}: ost_ key material in logs"
    assert UV_CUSTOMER.lower() not in lower
    assert "authorization=bearer" not in lower


def test_uvicorn_signup_routes_and_access_logs_are_private(uvicorn_proc) -> None:
    base, proc, crm_handler = uvicorn_proc
    from aws_diagnostics_mcp.security import CSRF_COOKIE_NAME, CSRF_FORM_FIELD
    import secrets

    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        # --- Key form: disposable failure + personal success + work success ---
        fail_keys = client.post(
            f"{base}/api/keys",
            json={
                "email": "uv.privacy.disposable.7722@mailinator.com",
                "company": UV_COMPANY,
                "page": f"/mcp/{UV_KEY}",
                "hp": "",
            },
            headers={"Origin": "https://www.oneseventech.com"},
        )
        assert fail_keys.status_code == 400

        personal_keys = client.post(
            f"{base}/api/keys",
            json={
                "email": UV_PERSONAL,
                "company": UV_COMPANY,
                "page": "/mcp/aws-diagnostics",
                "hp": "",
            },
            headers={"Origin": "https://www.oneseventech.com"},
        )
        assert personal_keys.status_code == 200, personal_keys.text
        assert personal_keys.json()["ok"] is True

        ok_keys = client.post(
            f"{base}/api/keys",
            json={
                "email": UV_EMAIL,
                "company": UV_COMPANY,
                "page": "/mcp/aws-diagnostics",
                "hp": "",
                "utm_term": UV_UTM_EMAIL,
            },
            headers={"Origin": "https://www.oneseventech.com"},
        )
        assert ok_keys.status_code == 200, ok_keys.text
        key_body = ok_keys.json()
        assert key_body["ok"] is True
        issued = key_body["key"]
        assert issued.startswith("ost_")
        assert UV_EMAIL not in json.dumps(key_body) or "key" in key_body
        # User-facing response uses the plain /mcp URL (no key in the link).
        assert key_body["mcp_url"].endswith("/mcp")
        assert "key=" not in key_body["mcp_url"]
        assert issued not in key_body["mcp_url"]
        assert issued not in key_body.get("claude_instructions", "")

        # Legacy personalized URL as access-log probe (query still accepted).
        client.post(f"{base}/mcp?key={issued}", content=b"{}")
        # Key embedded in path (and encoded forms).
        client.get(f"{base}/mcp/{issued}")
        client.get(f"{base}/mcp/{quote(issued, safe='')}")
        double = quote(quote(issued, safe=""), safe="")
        client.get(f"{base}/mcp/{double}")

        # Malformed absolute-form request-targets (must still get an HTTP response).
        for target in (
            f"http://[bad/path?email={UV_EMAIL}",
            f"http://[::1/mcp?key={issued}",
            f"http://[bad/mcp?key={issued}",
        ):
            raw = (
                f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            ).encode()
            with socket.create_connection(("127.0.0.1", int(base.rsplit(":", 1)[-1])), timeout=5) as sock:
                sock.sendall(raw)
                sock.settimeout(5)
                chunks = []
                try:
                    while True:
                        data = sock.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                except socket.timeout:
                    pass
            resp_raw = b"".join(chunks)
            assert resp_raw.startswith(b"HTTP/1."), (
                f"no HTTP response for {target!r}: {resp_raw[:200]!r}"
            )
            # main returns 404; a privacy regression must not turn these into 500 / hang.
            status_line = resp_raw.split(b"\r\n", 1)[0]
            assert b" 500 " not in status_line, status_line
            assert b" 404 " in status_line or b" 400 " in status_line, status_line

        # --- OAuth authorize: malformed page attr (must be 302, not 500) ---
        reg = client.post(
            f"{base}/oauth/register",
            json={
                "client_name": "UV Privacy Client",
                "redirect_uris": ["http://127.0.0.1:8765/callback"],
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code == 201, reg.text
        client_id = reg.json()["client_id"]
        from aws_diagnostics_mcp import oauth as oauth_mod

        challenge = oauth_mod.pkce_challenge_s256(secrets.token_urlsafe(64))
        csrf = secrets.token_urlsafe(32)

        # Failure: invalid email
        fail_auth = client.post(
            f"{base}/oauth/authorize",
            content=urlencode(
                {
                    "client_id": client_id,
                    "redirect_uri": "http://127.0.0.1:8765/callback",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "email": "not-an-email",
                    "company": UV_COMPANY,
                    CSRF_FORM_FIELD: csrf,
                }
            ),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": f"{CSRF_COOKIE_NAME}={csrf}",
            },
        )
        assert fail_auth.status_code == 400

        csrf = secrets.token_urlsafe(32)
        ok_auth = client.post(
            f"{base}/oauth/authorize",
            content=urlencode(
                {
                    "client_id": client_id,
                    "redirect_uri": "http://127.0.0.1:8765/callback",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "email": UV_EMAIL,
                    "company": UV_COMPANY,
                    "page": f"http://[bad/path?email={UV_EMAIL}",
                    "attr_landing": f"https://mcp.oneseventech.com/mcp/{UV_KEY}",
                    "utm_content": UV_UTM_EMAIL,
                    CSRF_FORM_FIELD: csrf,
                }
            ),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": f"{CSRF_COOKIE_NAME}={csrf}",
            },
        )
        assert ok_auth.status_code == 302, ok_auth.text

        # --- CLI leads: failure + success ---
        cli_fail = client.post(
            f"{base}/api/cli-leads",
            json={
                "email": "bad",
                "company": UV_COMPANY,
                "package_version": "0.2.0",
                "source": "pypi-cli",
                "idempotency_key": "uv-privacy-fail",
            },
        )
        assert cli_fail.status_code == 400

        cli_ok = client.post(
            f"{base}/api/cli-leads",
            json={
                "email": UV_EMAIL,
                "company": UV_COMPANY,
                "package_version": "0.2.0",
                "source": "pypi-cli",
                "idempotency_key": "uv-privacy-ok",
            },
        )
        assert cli_ok.status_code == 200, cli_ok.text

        # --- Marketplace: failure + success ---
        mp_fail = client.post(
            f"{base}/aws-marketplace/fulfillment",
            content=urlencode({"x-amzn-marketplace-token": "expired"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert mp_fail.status_code == 400

        mp_resolve = client.post(
            f"{base}/aws-marketplace/fulfillment",
            content=urlencode({"x-amzn-marketplace-token": "good-registration-token"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        assert mp_resolve.status_code == 200, mp_resolve.text
        html = mp_resolve.text
        marker = 'name="marketplace_context" value="'
        assert marker in html
        start = html.index(marker) + len(marker)
        end = html.index('"', start)
        context = html[start:end]
        csrf = secrets.token_urlsafe(32)
        mp_ok = client.post(
            f"{base}/aws-marketplace/fulfillment",
            content=urlencode(
                {
                    "marketplace_context": context,
                    "email": UV_EMAIL,
                    "company": UV_COMPANY,
                    CSRF_FORM_FIELD: csrf,
                    "outreach_opt_in": "1",
                }
            ),
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Cookie": f"{CSRF_COOKIE_NAME}={csrf}",
            },
        )
        assert mp_ok.status_code == 200, mp_ok.text
        # User-facing success page shows the plain /mcp URL (no key/email).
        assert "/mcp" in mp_ok.text
        assert "key=" not in mp_ok.text
        assert "ost_" not in mp_ok.text
        assert UV_EMAIL not in mp_ok.text

        # Report 404 (token path must not leak into access logs).
        client.get(f"{base}/reports/{UV_KEY}.pdf")

        # Intentional unhandled exception with PII in the message.
        boom = client.get(
            f"{base}/__privacy_test_boom",
            headers={"X-Privacy-Test-Boom": "1"},
        )
        assert boom.status_code == 500
        assert boom.text == "Internal Server Error"
        assert UV_EMAIL not in boom.text

    # CRM still received real identity fields.
    assert any(
        p.get("email") == UV_EMAIL and p.get("company") == UV_COMPANY
        for p in crm_handler.payloads
    )
    assert any(p.get("CustomerIdentifier") == UV_CUSTOMER for p in crm_handler.payloads)

    # Stop server and read complete combined output.
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)

    _assert_clean(out or "", context="uvicorn stdout/stderr")
    # Access logs should show templates / unmatched, not raw keys.
    assert "/[unmatched]" in (out or "") or "GET /mcp " in (out or "")
    assert f"/mcp/{issued}" not in (out or "")
    assert f"key={issued}" not in (out or "")
    # Exception path logged type/route, not message payload.
    assert "unhandled_exception" in (out or "")
    assert f"email={UV_EMAIL}" not in (out or "")
    # httpx DEBUG noise suppressed; INFO lines must not carry query strings with keys.
    assert f"?key={issued}" not in (out or "")
    assert "should_not_emit_if_pinned" not in (out or "")


def test_strip_url_query_never_raises_on_malformed() -> None:
    from aws_diagnostics_mcp.privacy_log import INVALID_URL_PLACEHOLDER, strip_url_query

    for bad in (
        "http://[bad/path?email=x",
        "http://[::1/mcp?key=KEY",
        "http://[bad/mcp?key=KEY",
        None,
        "",
        object(),  # type: ignore[arg-type]
    ):
        try:
            out = strip_url_query(bad)  # type: ignore[arg-type]
        except Exception as exc:  # pragma: no cover
            raise AssertionError(f"strip_url_query raised on {bad!r}: {exc}") from exc
        assert isinstance(out, str)
        if bad in (None, ""):
            assert out == ""
        else:
            assert out == INVALID_URL_PLACEHOLDER or "?" not in out
