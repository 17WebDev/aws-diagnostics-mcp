"""Real-uvicorn regression for post-#24 privacy follow-up (httpx.URL, MCP logs).

Exercises real httpx INFO lines, MCP child-logger exceptions, rejected Host /
Origin values, and unknown tool names under DEBUG. Unique canaries must never
appear in the child's stdout/stderr. Dummy local HTTPS CRM only.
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
from urllib.parse import quote

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = Path(__file__).resolve().parent / "_privacy_uvicorn_launcher.py"

FU_EMAIL = "fu.canary.work.9944@acme-fu-privacy.example"
FU_KEY = "ost_fu_canary_never_log_9944_xyz"
FU_COMPANY = "FU Canary Leakcheck Corp 9944"
FU_HOST_LEAK = f"evil-host-{FU_EMAIL}"
FU_ORIGIN_LEAK = f"https://evil.example/?email={FU_EMAIL}&key={FU_KEY}"
FU_TOOL = f"tool_with_{FU_KEY}_inside"
FU_SUBDOMAIN = f"{FU_KEY}.oneseventech.com"

MARKERS = (FU_EMAIL, FU_KEY, FU_COMPANY, FU_HOST_LEAK, FU_SUBDOMAIN, "Bearer ost_")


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
        data = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


def _ssl_ctx() -> tuple[ssl.SSLContext, tempfile.TemporaryDirectory]:
    from datetime import datetime, timedelta, timezone
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    tmp = tempfile.TemporaryDirectory(prefix="fu-crm-tls-")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
        .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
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
def fu_server(tmp_path_factory):
    _CrmHandler.payloads = []
    crm_port = _free_port()
    httpd = ThreadingHTTPServer(("127.0.0.1", crm_port), _CrmHandler)
    ctx, tmp = _ssl_ctx()
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, name="fu-crm", daemon=True)
    thread.start()
    crm_url = f"https://127.0.0.1:{crm_port}/leads"

    cfg = tmp_path_factory.mktemp("fu-privacy-cfg")
    port = _free_port()
    canary = (
        f"https://user:pass@evil.example/mcp/{FU_KEY}"
        f"?email={FU_EMAIL}&key={FU_KEY}"
    )
    env = os.environ.copy()
    env.update(
        {
            "ONESEVEN_LEAD_WEBHOOK_URL": crm_url,
            "MCP_KEY_SECRET": "fu-privacy-signing-secret",
            "MCP_PUBLIC_BASE_URL": "https://mcp.oneseventech.com",
            "MCP_REMOTE_MODE": "1",
            "MCP_REQUIRE_OAUTH": "false",
            "MCP_KEY_CORS_ORIGINS": "https://www.oneseventech.com",
            "AWS_DIAGNOSTICS_CONFIG_DIR": str(cfg),
            "PRIVACY_TEST_HOST": "127.0.0.1",
            "PRIVACY_TEST_PORT": str(port),
            "PRIVACY_TEST_BOOM_EMAIL": FU_EMAIL,
            "PRIVACY_TEST_BOOM_KEY": FU_KEY,
            "PRIVACY_TEST_BOOM_COMPANY": FU_COMPANY,
            "PRIVACY_TEST_HTTPX_CANARY_URL": canary,
            "PRIVACY_TEST_CUSTOMER_ID": "cust-FU-9944",
            "PRIVACY_TEST_ACCOUNT_ID": "994499449944",
            "PRIVACY_TEST_PRODUCT_CODE": "prod-FU-9944",
            "PYTHONPATH": str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", ""),
        }
    )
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
            httpd.shutdown()
            tmp.cleanup()
            raise AssertionError(f"launcher exited early:\n{out}")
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
        httpd.shutdown()
        tmp.cleanup()
        raise AssertionError(f"uvicorn not ready:\n{out}")

    yield base, proc, port

    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    httpd.shutdown()
    thread.join(timeout=5)
    tmp.cleanup()


def _assert_clean(blob: str, *, context: str) -> None:
    lower = blob.lower()
    for marker in MARKERS:
        assert marker.lower() not in lower, f"{context}: found {marker!r}"
        assert quote(marker, safe="").lower() not in lower
    assert "user:pass@" not in lower
    assert f"?email={FU_EMAIL.lower()}" not in lower


def test_followup_real_httpx_mcp_host_origin_tool_logs_are_private(fu_server) -> None:
    base, proc, port = fu_server

    with httpx.Client(timeout=10.0, follow_redirects=False) as client:
        # Real httpx INFO line with URL object (query + userinfo + path secret).
        r = client.get(f"{base}/__privacy_test_httpx")
        assert r.status_code == 200

        # MCP child logger.exception with PII in the message.
        r = client.get(f"{base}/__privacy_test_mcp_exc")
        assert r.status_code == 200

        # Rejected Host / Origin (DNS rebinding protection).
        raw_host = (
            f"GET /mcp HTTP/1.1\r\n"
            f"Host: {FU_HOST_LEAK}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(raw_host)
            sock.settimeout(5)
            try:
                while sock.recv(4096):
                    pass
            except Exception:
                pass

        raw_origin = (
            f"GET /mcp HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Origin: {FU_ORIGIN_LEAK}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(raw_origin)
            sock.settimeout(5)
            try:
                while sock.recv(4096):
                    pass
            except Exception:
                pass

        # Unknown tool name via JSON-RPC initialize/tools/call shape on /mcp.
        client.post(
            f"{base}/mcp",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": FU_TOOL, "arguments": {}},
            },
        )

        # Attribution subdomain canary via key signup (CRM still gets real fields).
        ok = client.post(
            f"{base}/api/keys",
            json={
                "email": FU_EMAIL,
                "company": FU_COMPANY,
                "page": f"https://{FU_SUBDOMAIN}/mcp/{FU_KEY}",
                "hp": "",
            },
            headers={"Origin": "https://www.oneseventech.com"},
        )
        assert ok.status_code == 200, ok.text

    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate(timeout=5)

    _assert_clean(out or "", context="followup uvicorn logs")
    # httpx line should still be present in some redacted form.
    assert "HTTP Request:" in (out or "") or "httpx" in (out or "").lower() or "httpx-ok" in (out or "")
    assert FU_KEY not in (out or "")
    assert "user:pass" not in (out or "")
    assert FU_SUBDOMAIN not in (out or "")
    # Exception redaction keeps type.
    assert "RuntimeError" in (out or "") or "unhandled_exception" in (out or "")


def _run_lifespan_boom(
    *,
    phase: str,
    kind: str = "simple",
    sanitizer_fail: bool = False,
) -> tuple[str, int | None]:
    """Boot a real uvicorn whose lifespan startup/shutdown raises with PII.

    Returns ``(combined_output, exit_code)``.
    """
    cfg = tempfile.mkdtemp(prefix=f"fu-life-{phase}-{kind}-")
    port = _free_port()
    # CRM URL required by launcher even when unused.
    crm = f"http://127.0.0.1:{_free_port()}/unused-crm"
    env = os.environ.copy()
    env.update(
        {
            "ONESEVEN_LEAD_WEBHOOK_URL": crm,
            "MCP_KEY_SECRET": "fu-life-signing-secret",
            "MCP_PUBLIC_BASE_URL": "https://mcp.oneseventech.com",
            "MCP_REMOTE_MODE": "1",
            "MCP_REQUIRE_OAUTH": "false",
            "AWS_DIAGNOSTICS_CONFIG_DIR": cfg,
            "PRIVACY_TEST_HOST": "127.0.0.1",
            "PRIVACY_TEST_PORT": str(port),
            "PRIVACY_TEST_LIFESPAN_BOOM": phase,
            "PRIVACY_TEST_LIFESPAN_BOOM_KIND": kind,
            "PRIVACY_TEST_BOOM_EMAIL": FU_EMAIL,
            "PRIVACY_TEST_BOOM_KEY": FU_KEY,
            "PRIVACY_TEST_BOOM_COMPANY": FU_COMPANY,
            "PRIVACY_TEST_BOOM_NAME": "Jane Leakcheck FU",
            "PYTHONPATH": str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", ""),
        }
    )
    if sanitizer_fail:
        env["PRIVACY_TEST_LIFESPAN_SANITIZER_FAIL"] = "1"
    else:
        env.pop("PRIVACY_TEST_LIFESPAN_SANITIZER_FAIL", None)
    proc = subprocess.Popen(
        [sys.executable, str(LAUNCHER)],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    try:
        if phase == "startup":
            # Process should exit (failed startup) without serving health.
            try:
                out, _ = proc.communicate(timeout=20)
            except subprocess.TimeoutExpired:
                proc.terminate()
                out, _ = proc.communicate(timeout=10)
            return out or "", proc.returncode

        # shutdown: wait until healthy, then SIGTERM to trigger shutdown boom.
        base = f"http://127.0.0.1:{port}"
        deadline = time.time() + 25
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                out = proc.stdout.read() if proc.stdout else ""
                raise AssertionError(f"shutdown-boom server exited early:\n{out}")
            try:
                with httpx.Client(timeout=0.4) as client:
                    if client.get(f"{base}/health").status_code == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.05)
        if not ready:
            proc.terminate()
            out = proc.stdout.read() if proc.stdout else ""
            raise AssertionError(f"shutdown-boom server not ready:\n{out}")
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate(timeout=5)
        return out or "", proc.returncode
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        try:
            import shutil

            shutil.rmtree(cfg, ignore_errors=True)
        except Exception:
            pass


def _assert_lifespan_logs_private(out: str, *, phase: str, kind: str) -> None:
    lower = out.lower()
    for marker in (FU_EMAIL, FU_KEY, FU_COMPANY, "Jane Leakcheck FU"):
        assert marker.lower() not in lower, f"{phase}/{kind}: found {marker!r} in:\n{out}"
    assert "traceback (most recent call last)" not in lower
    # Fixed ASGI sentence (never parsed failure_type from message text).
    assert "application lifespan" in lower and "failed" in lower
    assert "event_id=" in out
    # Object-based diagnostics still logged (type from the real exception).
    assert "unhandled_exception" in out or "failure_type=" in out


LIFESPAN_BOOM_KINDS = (
    "simple",
    "multiline",
    "token_last",
    "fake_frame",
    "exception_group",
)


@pytest.mark.parametrize("phase", ["startup", "shutdown"])
@pytest.mark.parametrize("kind", LIFESPAN_BOOM_KINDS)
def test_real_uvicorn_lifespan_boom_logs_are_private(phase: str, kind: str) -> None:
    """Lifespan failures must not leak PII; ASGI message is a fixed sentence."""
    out, code = _run_lifespan_boom(phase=phase, kind=kind)
    _assert_lifespan_logs_private(out, phase=phase, kind=kind)
    if phase == "startup":
        # Failed startup must exit the process (same as main / uvicorn).
        assert code is not None and code != 0, f"startup/{kind}: expected nonzero exit, got {code}"
        assert "Application startup failed" in out or "startup failed" in out.lower()
    else:
        assert "Application shutdown failed" in out or "shutdown failed" in out.lower()


@pytest.mark.parametrize("phase", ["startup", "shutdown"])
def test_real_uvicorn_lifespan_sanitizer_failure_still_fails_closed(phase: str) -> None:
    """If the message sanitizer raises, still forward a fixed failed event."""
    out, code = _run_lifespan_boom(phase=phase, kind="multiline", sanitizer_fail=True)
    _assert_lifespan_logs_private(out, phase=phase, kind="sanitizer_fail")
    # Must not leak the forced-sanitizer error path as original traceback text.
    assert FU_KEY not in out
    assert FU_EMAIL not in out
    if phase == "startup":
        assert code is not None and code != 0
        assert "Application startup failed" in out or "startup failed" in out.lower()
    else:
        assert "Application shutdown failed" in out or "shutdown failed" in out.lower()
