"""MCP Apps UI resources for inline dashboard cards."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

DASHBOARD_URI = "ui://oneseven-aws-diagnostics/dashboard.html"
DASHBOARD_MIME = "text/html;profile=mcp-app"


def load_dashboard_html() -> str:
    """Load the self-contained MCP Apps dashboard HTML document."""
    try:
        return resources.files(__package__).joinpath("dashboard.html").read_text(encoding="utf-8")
    except Exception:
        path = Path(__file__).with_name("dashboard.html")
        return path.read_text(encoding="utf-8")
