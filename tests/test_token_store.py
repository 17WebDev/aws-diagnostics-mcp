"""File-backed OAuth token storage."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from aws_diagnostics_mcp.token_store import (
    CONFIG_DIR_ENV,
    FILE_MODE,
    FileTokenStorage,
    default_config_dir,
    default_token_path,
    ensure_secure_dir,
)


@pytest.fixture
def token_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv(CONFIG_DIR_ENV, str(tmp_path / "cfg"))
    return default_token_path()


def test_round_trip_tokens_and_client_info(token_path: Path):
    async def _run() -> None:
        store = FileTokenStorage(token_path)
        tokens = OAuthToken(access_token="tok-abc", token_type="Bearer", expires_in=3600, scope="mcp")
        client = OAuthClientInformationFull(
            client_id="cid",
            client_id_issued_at=1,
            redirect_uris=[AnyUrl("http://127.0.0.1:9/callback")],
            grant_types=["authorization_code"],
            response_types=["code"],
            token_endpoint_auth_method="none",
            scope="mcp",
            client_name="test",
        )
        await store.set_tokens(tokens)
        await store.set_client_info(client)

        assert token_path.is_file()
        mode = store.file_mode()
        assert mode is not None
        if os.name == "posix":
            assert mode & 0o777 == FILE_MODE or mode & 0o077 == 0

        reloaded = FileTokenStorage(token_path)
        got_tokens = await reloaded.get_tokens()
        got_client = await reloaded.get_client_info()
        assert got_tokens is not None
        assert got_tokens.access_token == "tok-abc"
        assert got_client is not None
        assert got_client.client_id == "cid"

    asyncio.run(_run())


def test_corrupt_cache_is_ignored(token_path: Path):
    ensure_secure_dir(token_path.parent)
    token_path.write_text("{not-json", encoding="utf-8")
    store = FileTokenStorage(token_path)
    assert asyncio.run(store.get_tokens()) is None
    assert asyncio.run(store.get_client_info()) is None


def test_invalid_token_payload_ignored(token_path: Path):
    ensure_secure_dir(token_path.parent)
    token_path.write_text(json.dumps({"tokens": {"nope": 1}, "client_info": {"bad": True}}), encoding="utf-8")
    store = FileTokenStorage(token_path)
    assert asyncio.run(store.get_tokens()) is None
    assert asyncio.run(store.get_client_info()) is None


def test_clear_removes_file(token_path: Path):
    store = FileTokenStorage(token_path)
    asyncio.run(store.set_tokens(OAuthToken(access_token="x", token_type="Bearer")))
    assert token_path.is_file()
    store.clear()
    assert not token_path.is_file()
    assert asyncio.run(store.get_tokens()) is None


def test_clear_client_info_keeps_tokens(token_path: Path):
    async def _run() -> None:
        store = FileTokenStorage(token_path)
        await store.set_tokens(OAuthToken(access_token="keep", token_type="Bearer"))
        await store.set_client_info(
            OAuthClientInformationFull(
                client_id="old",
                redirect_uris=[AnyUrl("http://127.0.0.1:1/callback")],
                grant_types=["authorization_code"],
                response_types=["code"],
                token_endpoint_auth_method="none",
            )
        )
        store.clear_client_info()
        assert await store.get_client_info() is None
        tokens = await store.get_tokens()
        assert tokens is not None and tokens.access_token == "keep"
        again = FileTokenStorage(token_path)
        assert await again.get_client_info() is None
        assert (await again.get_tokens()).access_token == "keep"  # type: ignore[union-attr]

    asyncio.run(_run())


def test_default_config_dir_respects_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(CONFIG_DIR_ENV, str(tmp_path / "custom"))
    assert default_config_dir() == tmp_path / "custom"


def test_ensure_secure_dir_creates_with_mode(tmp_path: Path):
    target = tmp_path / "a" / "b"
    ensure_secure_dir(target)
    assert target.is_dir()
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o700 or (target.stat().st_mode & 0o077) == 0
