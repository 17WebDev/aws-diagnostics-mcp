"""Real-HTTP regression: overlapping /api/cli-leads must not freeze the event loop.

Uses uvicorn + a slow mock CRM in separate threads (separate event loops) so a
blocking ``threading.Event.wait`` on the ASGI loop would stall ``/health``.
"""

from __future__ import annotations

import errno
import json
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn

from aws_diagnostics_mcp import registration
from aws_diagnostics_mcp.registration import registration_submit_lock
from aws_diagnostics_mcp.security import reset_rate_limiters_for_tests
from aws_diagnostics_mcp.server import mcp, transport_security_settings


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _SlowCrmHandler(BaseHTTPRequestHandler):
    posts: list[dict[str, Any]] = []
    delay_seconds = 0.5
    status_code = 200
    fail_first_n = 0
    _lock = threading.Lock()
    _seen = 0

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode() or "{}")
        except Exception:
            payload = {}
        with type(self)._lock:
            type(self).posts.append(payload)
            type(self)._seen += 1
            n = type(self)._seen
        time.sleep(type(self).delay_seconds)
        code = 500 if n <= type(self).fail_first_n else type(self).status_code
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}' if code < 300 else b'{"ok":false}')

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


@pytest.fixture
def slow_crm():
    _SlowCrmHandler.posts = []
    _SlowCrmHandler.delay_seconds = 0.5
    _SlowCrmHandler.status_code = 200
    _SlowCrmHandler.fail_first_n = 0
    _SlowCrmHandler._seen = 0
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _SlowCrmHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/leads"
    yield httpd, url, _SlowCrmHandler
    httpd.shutdown()


@pytest.fixture
def uvicorn_cli_leads(slow_crm, monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Run the real FastMCP ASGI app under uvicorn with CRM → loopback mock."""
    _httpd, crm_url, handler = slow_crm
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.setenv("MCP_REQUIRE_OAUTH", "false")
    monkeypatch.setenv("ONESEVEN_LEAD_WEBHOOK_URL", crm_url)
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("MCP_SIGNUP_IP_LIMIT", "100000")
    monkeypatch.setenv("MCP_SIGNUP_EMAIL_LIMIT", "100000")
    reset_rate_limiters_for_tests()
    registration.reset_cli_idempotency_for_tests()

    mcp._session_manager = None
    mcp.settings.transport_security = transport_security_settings()
    mcp.settings.streamable_http_path = "/mcp"
    app = mcp.streamable_http_app()

    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    ready = threading.Event()

    def _run() -> None:
        async def serve() -> None:
            ready.set()
            await server.serve()

        import asyncio

        asyncio.run(serve())

    thread = threading.Thread(target=_run, name="uvicorn-cli-leads", daemon=True)
    thread.start()
    # Wait until the server is listening.
    deadline = time.time() + 10
    base = f"http://127.0.0.1:{port}"
    while time.time() < deadline:
        try:
            with httpx.Client(timeout=0.5) as client:
                if client.get(f"{base}/health").status_code == 200:
                    break
        except Exception:
            time.sleep(0.05)
    else:
        server.should_exit = True
        raise AssertionError("uvicorn did not become ready")

    yield base, handler, server
    server.should_exit = True
    thread.join(timeout=5)
    mcp._session_manager = None
    registration.reset_cli_idempotency_for_tests()
    reset_rate_limiters_for_tests()


def _payload(key: str, company: str = "OneSeven") -> dict[str, str]:
    return {
        "email": "ops@oneseventech.com",
        "company": company,
        "package_version": "0.2.0",
        "source": "pypi-cli",
        "idempotency_key": key,
    }


def _post_leads(base: str, payload: dict[str, str], timeout: float = 30.0) -> httpx.Response:
    with httpx.Client(timeout=timeout) as client:
        return client.post(f"{base}/api/cli-leads", json=payload)


def _health_latency(base: str) -> float:
    t0 = time.perf_counter()
    with httpx.Client(timeout=5.0) as client:
        r = client.get(f"{base}/health")
    elapsed = time.perf_counter() - t0
    assert r.status_code == 200
    return elapsed


def test_overlapping_same_key_keeps_health_fast_and_forwards_once(
    uvicorn_cli_leads,
) -> None:
    base, handler, _server = uvicorn_cli_leads
    handler.delay_seconds = 0.5
    key = "overlap-3"
    payload = _payload(key)

    health_samples: list[float] = []
    stop_health = threading.Event()

    def health_probe() -> None:
        while not stop_health.is_set():
            try:
                health_samples.append(_health_latency(base))
            except Exception as exc:  # pragma: no cover
                health_samples.append(999.0)
                raise AssertionError(f"health failed: {exc}") from exc
            time.sleep(0.05)

    probe = threading.Thread(target=health_probe, daemon=True)
    probe.start()
    time.sleep(0.1)

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(_post_leads, base, payload) for _ in range(3)]
        statuses = [f.result().status_code for f in as_completed(futures)]

    stop_health.set()
    probe.join(timeout=5)

    assert statuses == [200, 200, 200]
    assert len(handler.posts) == 1
    assert health_samples, "expected /health samples during overlap"
    assert max(health_samples) < 1.0, f"/health too slow: {max(health_samples):.3f}s samples={health_samples}"


def test_twenty_overlapping_same_key_one_crm_call(uvicorn_cli_leads) -> None:
    base, handler, _server = uvicorn_cli_leads
    handler.delay_seconds = 0.5
    payload = _payload("overlap-20")
    health_samples: list[float] = []
    stop_health = threading.Event()

    def health_probe() -> None:
        while not stop_health.is_set():
            health_samples.append(_health_latency(base))
            time.sleep(0.05)

    probe = threading.Thread(target=health_probe, daemon=True)
    probe.start()

    with ThreadPoolExecutor(max_workers=20) as pool:
        futures = [pool.submit(_post_leads, base, payload) for _ in range(20)]
        statuses = [f.result().status_code for f in as_completed(futures)]

    stop_health.set()
    probe.join(timeout=5)

    assert statuses == [200] * 20
    assert len(handler.posts) == 1
    assert max(health_samples) < 1.0, f"/health too slow: {max(health_samples):.3f}s"


def test_wait_timeout_returns_retryable_503(uvicorn_cli_leads, monkeypatch: pytest.MonkeyPatch) -> None:
    base, handler, _server = uvicorn_cli_leads
    handler.delay_seconds = 2.0
    monkeypatch.setattr(registration, "IDEMPOTENCY_WAIT_SECONDS", 0.3)
    payload = _payload("wait-timeout")

    def first() -> httpx.Response:
        return _post_leads(base, payload, timeout=10.0)

    def waiter() -> httpx.Response:
        time.sleep(0.05)
        return _post_leads(base, payload, timeout=10.0)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(first)
        f2 = pool.submit(waiter)
        r1 = f1.result()
        r2 = f2.result()

    # One proceeds (eventually 200); the other times out waiting → 503.
    codes = sorted([r1.status_code, r2.status_code])
    assert codes == [200, 503]
    retryable = r1 if r1.status_code == 503 else r2
    assert retryable.json().get("ok") is False
    assert "Retry-After" in retryable.headers
    assert len(handler.posts) == 1


def test_first_failure_releases_waiters_then_retry_works(uvicorn_cli_leads) -> None:
    base, handler, _server = uvicorn_cli_leads
    handler.delay_seconds = 0.3
    handler.fail_first_n = 1
    payload = _payload("fail-then-ok")

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(_post_leads, base, payload) for _ in range(3)]
        first_wave = [f.result() for f in as_completed(futures)]

    assert any(r.status_code == 503 for r in first_wave)
    # After failure the in-flight marker is cleared; a later retry succeeds.
    later = _post_leads(base, payload)
    assert later.status_code == 200
    assert later.json()["crm_sent"] is True
    assert len(handler.posts) == 2


def test_different_details_same_key_409(uvicorn_cli_leads) -> None:
    base, handler, _server = uvicorn_cli_leads
    handler.delay_seconds = 0.05
    a = _payload("conflict-key", company="OneSeven")
    b = _payload("conflict-key", company="OtherCo")
    r1 = _post_leads(base, a)
    assert r1.status_code == 200
    r2 = _post_leads(base, b)
    assert r2.status_code == 409
    assert len(handler.posts) == 1


def test_windows_lock_uses_msvcrt(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Unit-test the Windows lock branch with a fake msvcrt (not a real Windows host)."""
    monkeypatch.setenv("AWS_DIAGNOSTICS_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setattr(sys, "platform", "win32")

    calls: list[tuple[int, int]] = []
    held = {"locked": False}

    class FakeMsvcrt:
        LK_NBLCK = 1
        LK_UNLCK = 2

        @staticmethod
        def locking(fd: int, mode: int, nbytes: int) -> None:
            calls.append((mode, nbytes))
            if mode == FakeMsvcrt.LK_NBLCK:
                if held["locked"]:
                    # EDEADLOCK is Linux/Windows; macOS only defines EDEADLK.
                    raise OSError(
                        getattr(errno, "EDEADLOCK", None) or errno.EDEADLK,
                        "Resource deadlock avoided",
                    )
                held["locked"] = True
            elif mode == FakeMsvcrt.LK_UNLCK:
                held["locked"] = False

    monkeypatch.setitem(sys.modules, "msvcrt", FakeMsvcrt)

    with registration_submit_lock(timeout=0.5) as got:
        assert got is True
        assert held["locked"] is True
        # Contending acquire must fail non-blocking within the timeout.
        with registration_submit_lock(timeout=0.15) as got2:
            assert got2 is False
    assert held["locked"] is False
    assert any(mode == FakeMsvcrt.LK_NBLCK for mode, _ in calls)
    assert any(mode == FakeMsvcrt.LK_UNLCK for mode, _ in calls)


def test_windows_lock_doc_notes_untested_on_real_windows() -> None:
    doc = registration._try_lock_windows.__doc__ or ""
    assert "untested on real windows" in doc.lower()
