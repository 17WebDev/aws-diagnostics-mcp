"""CLI argument parsing and run-mode resolution for aws-diagnostics-mcp.

Modes
-----
* **hosted_bridge** (default for PyPI / ``uvx``): stdio MCP with in-chat
  registration before any tool (including demo). Captures leads via
  ``/api/cli-leads`` and runs **local** tools. Opt-in
  ``AWS_DIAGNOSTICS_HOSTED_BRIDGE=1`` may attempt a short-timeout Bearer bridge.
* **local**: offline FastMCP stdio server (local AWS; same registration gate).
* **http_server**: run the hosted Streamable HTTP server (Render / Docker).
* **register**: one-shot terminal registration (email + company).
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Sequence


DEFAULT_REMOTE_URL = "https://mcp.oneseventech.com/mcp"
REMOTE_URL_ENV = "AWS_DIAGNOSTICS_REMOTE_URL"
LOCAL_ENV = "AWS_DIAGNOSTICS_LOCAL"
TRANSPORT_ENV = "MCP_TRANSPORT"
REMOTE_MODE_ENV = "MCP_REMOTE_MODE"


class RunMode(str, Enum):
    """How ``aws-diagnostics-mcp`` should start."""

    HOSTED_BRIDGE = "hosted_bridge"
    LOCAL = "local"
    HTTP_SERVER = "http_server"
    REGISTER = "register"
    FUNNEL_REPORT = "funnel_report"


@dataclass(frozen=True)
class CliConfig:
    """Resolved CLI configuration."""

    mode: RunMode
    remote_url: str
    host: str
    port: int
    local: bool
    transport: str
    # True when ``--transport`` was on argv (not inferred from MCP_TRANSPORT).
    transport_explicit: bool = False
    email: str | None = None
    company: str | None = None
    since: str | None = None


def _env_flag(environ: Mapping[str, str], name: str) -> bool:
    return str(environ.get(name, "")).strip().lower() in {"1", "true", "yes", "on"}


def default_remote_url(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    raw = str(env.get(REMOTE_URL_ENV, "")).strip()
    return raw or DEFAULT_REMOTE_URL


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-diagnostics-mcp",
        description=(
            "OneSeven Tech AWS Diagnostics MCP. "
            "By default runs a stdio MCP server that requires in-chat "
            "registration (email + company) before any tool, including the "
            "sample demo. Use --local for the same gated offline server; use "
            "`register` for the terminal registration command."
        ),
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help=(
            "Run the offline local stdio MCP server. All tools (including demo) "
            f"require prior registration (`register` tool/command or email/company "
            f"env). Also enabled by {LOCAL_ENV}=1."
        ),
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default=None,
        help=(
            "stdio: client-facing stdio (default CLI path — in-chat registration, "
            "then local tools). streamable-http: run the hosted HTTP server "
            f"(Render/Docker; also via {TRANSPORT_ENV}=streamable-http)."
        ),
    )
    parser.add_argument(
        "--remote-url",
        default=None,
        help=(
            "Hosted MCP endpoint for optional AWS_DIAGNOSTICS_HOSTED_BRIDGE=1 "
            f"(default: {DEFAULT_REMOTE_URL}; override with {REMOTE_URL_ENV})."
        ),
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host for streamable-http (default: 0.0.0.0 or MCP_HOST).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port for streamable-http (default: PORT env or 8080).",
    )
    parser.add_argument(
        "--email",
        default=None,
        help=(
            "Email for local registration (also AWS_DIAGNOSTICS_EMAIL; "
            "work email preferred, personal addresses allowed). "
            "Supplying email+company counts as submission — see Privacy Policy."
        ),
    )
    parser.add_argument(
        "--company",
        default=None,
        help=(
            "Company name for local registration (also AWS_DIAGNOSTICS_COMPANY). "
            "Supplying email+company counts as submission — see Privacy Policy."
        ),
    )

    sub = parser.add_subparsers(dest="command")
    reg = sub.add_parser(
        "register",
        help=(
            "Register email + company (terminal fallback). "
            "Required before any diagnostic tool, including the sample demo. "
            "Prefer the in-chat `register` MCP tool when using an MCP client. "
            "Personal addresses are allowed; disposable addresses are not."
        ),
    )
    reg.add_argument(
        "--email",
        default=None,
        help="Email address (work email preferred; personal addresses allowed)",
    )
    reg.add_argument("--company", default=None, help="Company name")
    funnel = sub.add_parser(
        "funnel-report",
        help=(
            "Call the authenticated hosted GET /api/cli-events/funnel endpoint "
            "and print unique-install counts (first_start > gated > registered "
            "> tool_used). Requires MCP_ADMIN_TOKEN or MCP_KEY_SECRET."
        ),
    )
    funnel.add_argument(
        "--since",
        default=None,
        help="Optional unix timestamp or ISO-8601 datetime; only count events at/after this time.",
    )
    return parser


def resolve_mode(
    *,
    local: bool,
    transport: str,
    command: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> RunMode:
    """Resolve run mode from flags and environment.

    Precedence:
    1. ``register`` subcommand → registration CLI
    2. ``streamable-http`` transport (explicit flag or ``MCP_TRANSPORT``) → HTTP server
    3. ``--local`` / ``AWS_DIAGNOSTICS_LOCAL`` → offline local stdio server
    4. Otherwise → default stdio with in-chat registration (local tools)
    """
    if (command or "").strip().lower() == "register":
        return RunMode.REGISTER
    if (command or "").strip().lower() == "funnel-report":
        return RunMode.FUNNEL_REPORT

    env = os.environ if environ is None else environ
    transport_value = (transport or "").strip().lower()
    if not transport_value:
        transport_value = str(env.get(TRANSPORT_ENV, "stdio")).strip().lower() or "stdio"

    if transport_value == "streamable-http":
        return RunMode.HTTP_SERVER

    if local or _env_flag(env, LOCAL_ENV):
        return RunMode.LOCAL

    return RunMode.HOSTED_BRIDGE


def parse_args(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> CliConfig:
    """Parse argv and resolve :class:`CliConfig` (does not start any server)."""
    env = dict(os.environ if environ is None else environ)
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    command = getattr(args, "command", None)
    transport_explicit = args.transport is not None
    transport = args.transport
    if transport is None:
        transport = str(env.get(TRANSPORT_ENV, "stdio")).strip() or "stdio"

    local = bool(args.local) or _env_flag(env, LOCAL_ENV)
    mode = resolve_mode(
        local=local, transport=transport, command=command, environ=env
    )

    remote_url = (args.remote_url or "").strip() or default_remote_url(env)
    host = args.host if args.host is not None else str(env.get("MCP_HOST", "0.0.0.0"))
    if args.port is not None:
        port = int(args.port)
    else:
        port = int(str(env.get("PORT", "8080")).strip() or "8080")

    email = getattr(args, "email", None)
    company = getattr(args, "company", None)
    # Subparser --email/--company shadow top-level when command=register.
    if command == "register":
        email = args.email
        company = args.company
    since = getattr(args, "since", None) if command == "funnel-report" else None

    return CliConfig(
        mode=mode,
        remote_url=remote_url,
        host=host,
        port=port,
        local=local,
        transport=transport,
        transport_explicit=transport_explicit,
        email=(str(email).strip() if email else None) or None,
        company=(str(company).strip() if company else None) or None,
        since=(str(since).strip() if since else None) or None,
    )
