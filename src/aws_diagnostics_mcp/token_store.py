"""Secure on-disk OAuth token storage for the hosted MCP bridge."""

from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

logger = logging.getLogger(__name__)

CONFIG_DIR_ENV = "AWS_DIAGNOSTICS_CONFIG_DIR"
TOKEN_FILENAME = "oauth-tokens.json"
FILE_MODE = 0o600
DIR_MODE = 0o700


def default_config_dir() -> Path:
    """User config directory for aws-diagnostics-mcp (overridable via env)."""
    override = (os.environ.get(CONFIG_DIR_ENV) or "").strip()
    if override:
        return Path(override).expanduser()

    if sys.platform == "win32":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / "aws-diagnostics-mcp"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "aws-diagnostics-mcp"

    xdg = (os.environ.get("XDG_CONFIG_HOME") or "").strip()
    if xdg:
        return Path(xdg) / "aws-diagnostics-mcp"
    return Path.home() / ".config" / "aws-diagnostics-mcp"


def default_token_path() -> Path:
    return default_config_dir() / TOKEN_FILENAME


def ensure_secure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, DIR_MODE)
    except OSError as exc:  # pragma: no cover - platform-specific
        logger.debug("Could not chmod config dir %s: %s", path, exc)


def _chmod_file(path: Path) -> None:
    try:
        os.chmod(path, FILE_MODE)
    except OSError as exc:  # pragma: no cover - platform-specific
        logger.debug("Could not chmod token file %s: %s", path, exc)


class FileTokenStorage:
    """Persist OAuth tokens + DCR client info as JSON with mode ``0600``.

    Implements the MCP SDK ``TokenStorage`` protocol.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path is not None else default_token_path()
        self._tokens: OAuthToken | None = None
        self._client_info: OAuthClientInformationFull | None = None
        self._loaded = False

    def _load(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Ignoring unreadable OAuth token cache at %s: %s", self.path, exc)
            return
        if not isinstance(raw, dict):
            return
        tokens = raw.get("tokens")
        client_info = raw.get("client_info")
        if isinstance(tokens, dict):
            try:
                self._tokens = OAuthToken.model_validate(tokens)
            except Exception as exc:  # noqa: BLE001 - corrupt cache should not crash CLI
                logger.warning("Ignoring invalid cached OAuth tokens: %s", exc)
        if isinstance(client_info, dict):
            try:
                self._client_info = OAuthClientInformationFull.model_validate(client_info)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Ignoring invalid cached OAuth client info: %s", exc)

    def _persist(self) -> None:
        ensure_secure_dir(self.path.parent)
        payload: dict[str, Any] = {
            "tokens": self._tokens.model_dump(mode="json") if self._tokens else None,
            "client_info": self._client_info.model_dump(mode="json") if self._client_info else None,
        }
        data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        # Atomic write then chmod so readers never see a world-readable temp.
        fd, tmp_name = tempfile.mkstemp(
            prefix=".oauth-tokens-",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _chmod_file(tmp_path)
            os.replace(tmp_path, self.path)
            _chmod_file(self.path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:  # pragma: no cover
                pass
            raise

    async def get_tokens(self) -> OAuthToken | None:
        self._load()
        return self._tokens

    async def set_tokens(self, tokens: OAuthToken) -> None:
        self._load()
        self._tokens = tokens
        self._persist()

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        self._load()
        return self._client_info

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        self._load()
        self._client_info = client_info
        self._persist()

    def clear(self) -> None:
        """Drop cached credentials (memory + disk)."""
        self._tokens = None
        self._client_info = None
        self._loaded = True
        if self.path.is_file():
            try:
                self.path.unlink()
            except OSError as exc:  # pragma: no cover
                logger.warning("Could not delete token cache %s: %s", self.path, exc)

    def clear_client_info(self) -> None:
        """Drop cached DCR client registration while keeping tokens (if any)."""
        self._load()
        self._client_info = None
        if self._tokens is None and not self.path.is_file():
            return
        if self._tokens is None:
            self.clear()
            return
        self._persist()

    def file_mode(self) -> int | None:
        """Return the on-disk permission bits (lower 9 bits) when the file exists."""
        if not self.path.is_file():
            return None
        return self.path.stat().st_mode & 0o777
