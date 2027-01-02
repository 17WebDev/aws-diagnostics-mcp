"""Glama-style stdio smoke: start with no MCP/AWS env and list tools.

Glama builds a container, starts the server over stdio, and calls tools/list.
Production Render keeps Dockerfile ENV/CMD + MCP_KEY_SECRET (HTTP unchanged).
Glama has no MCP_KEY_SECRET, so ENV-only MCP_TRANSPORT falls back to stdio.
Empty env + default entrypoint must answer initialize + tools/list without AWS
credentials.
"""

from __future__ import annotations

import json
import os
import site
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC = _REPO_ROOT / "src"


def _minimal_env(tmp_home: Path) -> dict[str, str]:
    """Env with no MCP_*/AWS credential knobs — only what is needed to run Python.

    HOME is isolated so registration state is clean. Dependencies may live in the
    developer user-site; keep that path on PYTHONPATH because a fresh HOME would
    otherwise hide ``pip install --user`` packages (Glama images install system-wide).
    """
    path = os.environ.get("PATH", "/usr/bin:/bin")
    # Resolve user-site from the parent interpreter before HOME is overridden.
    user_site = site.getusersitepackages()
    py_path_parts = [str(_SRC), user_site]
    py_path_parts.extend(site.getsitepackages())
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        py_path_parts.append(existing)
    return {
        "PATH": path,
        "HOME": str(tmp_home),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
        "PYTHONPATH": os.pathsep.join(py_path_parts),
        "PYTHONUNBUFFERED": "1",
        # Keep tests offline even if a leftover funnel URL exists in the parent.
        "AWS_DIAGNOSTICS_CLI_LEADS_URL": "https://127.0.0.1:1/api/cli-leads",
        "AWS_DIAGNOSTICS_CONFIG_DIR": str(tmp_home / "cfg"),
    }


def _stdio_rpc(proc: subprocess.Popen[str], msg: dict[str, Any], *, timeout: float = 20) -> dict[str, Any]:
    assert proc.stdin and proc.stdout
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = proc.stdout.readline()
        if not out:
            break
        out = out.strip()
        if not out:
            continue
        data = json.loads(out)
        if "id" in data and data.get("id") == msg.get("id"):
            return data
    err = ""
    if proc.stderr:
        try:
            err = proc.stderr.read()
        except Exception:
            err = ""
    raise AssertionError(
        f"no matching JSON-RPC response for id={msg.get('id')}; stderr={err[:2000]!r}"
    )


def test_stdio_empty_env_initialize_and_tools_list(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    (home / "cfg").mkdir()
    env = _minimal_env(home)

    # Guard: no transport/remote/AWS credential leakage into the child.
    for key in list(env):
        assert not key.startswith("MCP_"), key
        assert not key.startswith("AWS_ACCESS"), key
        assert not key.startswith("AWS_SECRET"), key
        assert key not in {"AWS_PROFILE", "AWS_SESSION_TOKEN", "MCP_TRANSPORT", "MCP_REMOTE_MODE"}

    proc = subprocess.Popen(
        [sys.executable, "-m", "aws_diagnostics_mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    try:
        init = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "glama-empty-env", "version": "0"},
                },
            },
        )
        assert "result" in init, init
        assert init["result"].get("serverInfo", {}).get("name")

        assert proc.stdin
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()

        tools = _stdio_rpc(
            proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        names = [t["name"] for t in tools["result"]["tools"]]
        assert "register" in names
        assert "connect_and_inventory" in names
        assert "report_generator" in names
        assert len(names) >= 6
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_stdio_survives_dockerfile_http_env_without_secret(tmp_path: Path) -> None:
    """Legacy Dockerfile ENV (MCP_TRANSPORT=streamable-http) must not kill stdio."""
    home = tmp_path / "home"
    home.mkdir()
    (home / "cfg").mkdir()
    env = _minimal_env(home)
    env["MCP_TRANSPORT"] = "streamable-http"
    env["MCP_REMOTE_MODE"] = "1"
    env["PORT"] = "8080"
    # Intentionally no MCP_KEY_SECRET — that combination previously SystemExit'd.

    proc = subprocess.Popen(
        [sys.executable, "-m", "aws_diagnostics_mcp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=str(tmp_path),
    )
    try:
        init = _stdio_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "glama-dockerfile-env", "version": "0"},
                },
            },
        )
        assert "result" in init, init
        assert proc.stdin
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()
        tools = _stdio_rpc(
            proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        names = [t["name"] for t in tools["result"]["tools"]]
        assert "connect_and_inventory" in names
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
