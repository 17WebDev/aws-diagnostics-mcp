"""CLI argument parsing and run-mode resolution."""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest

from aws_diagnostics_mcp.cli import (
    DEFAULT_REMOTE_URL,
    LOCAL_ENV,
    REMOTE_URL_ENV,
    TRANSPORT_ENV,
    CliConfig,
    RunMode,
    build_parser,
    default_remote_url,
    parse_args,
    resolve_mode,
)
from aws_diagnostics_mcp import server as server_mod


def test_default_mode_is_hosted_bridge():
    cfg = parse_args([], environ={})
    assert cfg.mode == RunMode.HOSTED_BRIDGE
    assert cfg.remote_url == DEFAULT_REMOTE_URL
    assert cfg.transport == "stdio"
    assert cfg.local is False


def test_local_flag_selects_local_mode():
    cfg = parse_args(["--local"], environ={})
    assert cfg.mode == RunMode.LOCAL
    assert cfg.local is True


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
def test_local_env_selects_local_mode(value: str):
    cfg = parse_args([], environ={LOCAL_ENV: value})
    assert cfg.mode == RunMode.LOCAL
    assert cfg.local is True


@pytest.mark.parametrize("value", ["0", "false", "no", "", "off"])
def test_local_env_falsey_keeps_hosted_bridge(value: str):
    cfg = parse_args([], environ={LOCAL_ENV: value})
    assert cfg.mode == RunMode.HOSTED_BRIDGE


def test_local_flag_wins_even_when_remote_url_set():
    cfg = parse_args(
        ["--local", "--remote-url", "https://example.test/mcp"],
        environ={REMOTE_URL_ENV: "https://env.test/mcp"},
    )
    assert cfg.mode == RunMode.LOCAL
    assert cfg.remote_url == "https://example.test/mcp"


def test_streamable_http_transport_flag_selects_http_server():
    cfg = parse_args(["--transport", "streamable-http"], environ={})
    assert cfg.mode == RunMode.HTTP_SERVER
    assert cfg.transport == "streamable-http"
    assert cfg.transport_explicit is True


def test_mcp_transport_env_selects_http_server():
    cfg = parse_args([], environ={TRANSPORT_ENV: "streamable-http"})
    assert cfg.mode == RunMode.HTTP_SERVER
    assert cfg.transport_explicit is False


def test_http_server_mode_wins_over_local_flag():
    """Render/Docker path must not be diverted by AWS_DIAGNOSTICS_LOCAL."""
    cfg = parse_args(
        ["--transport", "streamable-http", "--local"],
        environ={LOCAL_ENV: "1"},
    )
    assert cfg.mode == RunMode.HTTP_SERVER


def test_mcp_remote_mode_alone_does_not_force_http_server():
    """MCP_REMOTE_MODE alone historically only flips tool rules; keep that."""
    cfg = parse_args([], environ={"MCP_REMOTE_MODE": "1"})
    assert cfg.mode == RunMode.HOSTED_BRIDGE


def test_remote_url_env_and_flag():
    assert default_remote_url({}) == DEFAULT_REMOTE_URL
    assert default_remote_url({REMOTE_URL_ENV: " https://custom.example/mcp "}) == "https://custom.example/mcp"
    cfg = parse_args(["--remote-url", "https://flag.example/mcp"], environ={REMOTE_URL_ENV: "https://env.example/mcp"})
    assert cfg.remote_url == "https://flag.example/mcp"
    cfg_env = parse_args([], environ={REMOTE_URL_ENV: "https://env.example/mcp"})
    assert cfg_env.remote_url == "https://env.example/mcp"


def test_host_and_port_defaults_and_overrides():
    cfg = parse_args([], environ={})
    assert cfg.host == "0.0.0.0"
    assert cfg.port == 8080
    cfg2 = parse_args(["--host", "127.0.0.1", "--port", "9090"], environ={"PORT": "1", "MCP_HOST": "9.9.9.9"})
    assert cfg2.host == "127.0.0.1"
    assert cfg2.port == 9090
    cfg3 = parse_args([], environ={"PORT": "7777", "MCP_HOST": "10.0.0.1"})
    assert cfg3.host == "10.0.0.1"
    assert cfg3.port == 7777


def test_resolve_mode_helpers():
    assert resolve_mode(local=False, transport="stdio", environ={}) == RunMode.HOSTED_BRIDGE
    assert resolve_mode(local=True, transport="stdio", environ={}) == RunMode.LOCAL
    assert resolve_mode(local=False, transport="streamable-http", environ={}) == RunMode.HTTP_SERVER


def test_build_parser_help_mentions_local_and_hosted():
    help_text = build_parser().format_help()
    assert "--local" in help_text
    assert "OAuth" in help_text or "hosted" in help_text.lower()
    assert "register" in help_text.lower()


def test_register_subcommand_mode():
    cfg = parse_args(
        ["register", "--email", "ops@oneseventech.com", "--company", "Acme"],
        environ={},
    )
    assert cfg.mode == RunMode.REGISTER
    assert cfg.email == "ops@oneseventech.com"
    assert cfg.company == "Acme"


def test_main_dispatches_hosted_bridge():
    with patch.object(server_mod, "_run_hosted_bridge") as bridge:
        with patch.object(server_mod, "_run_local_stdio") as local:
            with patch.object(server_mod, "_run_http_server") as http:
                server_mod.main([])
    bridge.assert_called_once_with(DEFAULT_REMOTE_URL)
    local.assert_not_called()
    http.assert_not_called()


def test_main_dispatches_local():
    with patch.object(server_mod, "_run_hosted_bridge") as bridge:
        with patch.object(server_mod, "_run_local_stdio") as local:
            with patch.object(server_mod, "_run_http_server") as http:
                server_mod.main(["--local"])
    local.assert_called_once_with()
    bridge.assert_not_called()
    http.assert_not_called()


def test_main_dispatches_http_server_for_render():
    with patch.object(server_mod, "_run_hosted_bridge") as bridge:
        with patch.object(server_mod, "_run_local_stdio") as local:
            with patch.object(server_mod, "_run_http_server") as http:
                server_mod.main(["--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8080"])
    http.assert_called_once_with(host="0.0.0.0", port=8080)
    bridge.assert_not_called()
    local.assert_not_called()


def test_main_env_http_with_secret_selects_http_and_remote_mode(
    monkeypatch: pytest.MonkeyPatch,
):
    """Production-like: MCP_TRANSPORT + MCP_KEY_SECRET → HTTP; sets remote mode.

    Matches Render (TRANSPORT + KEY_SECRET in service env; PORT from platform).
    ``MCP_REMOTE_MODE`` need not be in platform env — ``_run_http_server`` sets it
    the same as on main.
    """
    monkeypatch.setenv(TRANSPORT_ENV, "streamable-http")
    monkeypatch.setenv("MCP_KEY_SECRET", "unit-test-signing-secret")
    monkeypatch.setenv("PORT", "10000")
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)

    fake_uvicorn = MagicMock()

    class _Cfg:
        def __init__(self, *a, **k):
            pass

    class _Srv:
        def __init__(self, config):
            self.config = config

        async def serve(self):
            return None

    fake_uvicorn.Config = _Cfg
    fake_uvicorn.Server = _Srv

    with patch.dict("sys.modules", {"uvicorn": fake_uvicorn}):
        with patch.object(server_mod, "_run_hosted_bridge") as bridge:
            with patch.object(server_mod, "_run_local_stdio") as local:
                with patch.object(server_mod.mcp.settings, "transport_security", None):
                    server_mod.main([])
    assert os.environ.get("MCP_REMOTE_MODE") == "1"
    assert server_mod.mcp.settings.host == "0.0.0.0"
    assert server_mod.mcp.settings.port == 10000
    assert server_mod.mcp.settings.streamable_http_path == "/mcp"
    bridge.assert_not_called()
    local.assert_not_called()


def test_main_env_http_without_secret_falls_back_to_stdio(
    monkeypatch: pytest.MonkeyPatch,
):
    """Glama: ENV HTTP without MCP_KEY_SECRET → stdio (no admin CMD change)."""
    monkeypatch.setenv(TRANSPORT_ENV, "streamable-http")
    monkeypatch.setenv("MCP_REMOTE_MODE", "1")
    monkeypatch.delenv("MCP_KEY_SECRET", raising=False)
    with patch.object(server_mod, "_run_hosted_bridge") as bridge:
        with patch.object(server_mod, "_run_local_stdio") as local:
            with patch.object(server_mod, "_run_http_server") as http:
                server_mod.main([])
    bridge.assert_called_once_with(DEFAULT_REMOTE_URL)
    http.assert_not_called()
    local.assert_not_called()


def test_main_local_from_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(LOCAL_ENV, "1")
    with patch.object(server_mod, "_run_local_stdio") as local:
        with patch.object(server_mod, "_run_hosted_bridge") as bridge:
            server_mod.main([])
    local.assert_called_once_with()
    bridge.assert_not_called()


def test_run_http_server_sets_remote_mode(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.setenv("MCP_KEY_SECRET", "test-http-server-signing-secret")
    fake_uvicorn = MagicMock()

    class _Cfg:
        def __init__(self, *a, **k):
            pass

    class _Srv:
        def __init__(self, config):
            self.config = config

        async def serve(self):
            return None

    fake_uvicorn.Config = _Cfg
    fake_uvicorn.Server = _Srv

    with patch.dict("sys.modules", {"uvicorn": fake_uvicorn}):
        with patch.object(server_mod.mcp.settings, "transport_security", None):
            server_mod._run_http_server(host="127.0.0.1", port=18080)

    assert os.environ.get("MCP_REMOTE_MODE") == "1"
    assert server_mod.mcp.settings.host == "127.0.0.1"
    assert server_mod.mcp.settings.port == 18080
    assert server_mod.mcp.settings.streamable_http_path == "/mcp"


def test_run_http_server_requires_mcp_key_secret(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.delenv("MCP_KEY_SECRET", raising=False)
    with pytest.raises(SystemExit) as excinfo:
        server_mod._run_http_server(host="127.0.0.1", port=18080)
    assert "MCP_KEY_SECRET" in str(excinfo.value)
    assert os.environ.get("MCP_REMOTE_MODE") == "1"


def test_run_local_stdio_clears_remote_mode_unless_forced(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MCP_REMOTE_MODE", "true")
    # Explicit remote mode must be preserved.
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_local_stdio()
    run.assert_called_once_with()
    assert os.environ.get("MCP_REMOTE_MODE") == "true"

    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    monkeypatch.setenv("MCP_REMOTE_MODE", "")  # empty → treat as unset via _env_flag false
    # Actually empty string is falsy for _env_flag; pop path:
    monkeypatch.delenv("MCP_REMOTE_MODE", raising=False)
    # Set then ensure pop when not flagged — simulate leftover empty by setting something falsy
    # and verifying pop when flag is false:
    os.environ["MCP_REMOTE_MODE"] = "no"
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_local_stdio()
    # "no" is not a truthy env flag, so it should be popped.
    assert "MCP_REMOTE_MODE" not in os.environ
    run.assert_called_once_with()


def test_run_hosted_bridge_default_stays_local(monkeypatch: pytest.MonkeyPatch):
    """Default path must not auto-bridge after registration (stay local)."""
    from aws_diagnostics_mcp import registration

    monkeypatch.setattr(registration, "is_unlocked", lambda: True)
    monkeypatch.setattr(
        registration, "load_or_refresh_cli_access_token", lambda: "tok_test"
    )
    with patch.object(server_mod, "_try_hosted_bearer_bridge") as bridge:
        with patch.object(server_mod.mcp, "run") as run:
            server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    bridge.assert_not_called()
    run.assert_called_once_with()


def test_run_hosted_bridge_opt_in_falls_back_on_bearer_error(
    monkeypatch: pytest.MonkeyPatch,
):
    """Opt-in Bearer bridge failures must fall back to gated local MCP."""
    from aws_diagnostics_mcp import registration

    monkeypatch.setenv("AWS_DIAGNOSTICS_HOSTED_BRIDGE", "1")
    monkeypatch.setattr(registration, "is_unlocked", lambda: True)
    monkeypatch.setattr(
        registration, "load_or_refresh_cli_access_token", lambda: "tok_test"
    )
    monkeypatch.setattr(
        server_mod, "_try_hosted_bearer_bridge", lambda *a, **k: False
    )
    with patch.object(server_mod.mcp, "run") as run:
        server_mod._run_hosted_bridge("https://mcp.oneseventech.com/mcp")
    run.assert_called_once_with()


def test_cli_config_is_frozen():
    cfg = CliConfig(
        mode=RunMode.HOSTED_BRIDGE,
        remote_url=DEFAULT_REMOTE_URL,
        host="0.0.0.0",
        port=8080,
        local=False,
        transport="stdio",
    )
    with pytest.raises(Exception):
        cfg.mode = RunMode.LOCAL  # type: ignore[misc]
