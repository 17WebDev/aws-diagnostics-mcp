"""MCP server entry point for the OneSeven Tech AWS Diagnostics MCP."""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from .tools import (
    config_drift_checker,
    connect_and_inventory,
    cost_analyzer,
    report_generator,
    security_scanner,
)

mcp = FastMCP(
    "oneseven-aws-diagnostics",
    instructions=(
        "Read-only AWS diagnostics by OneSeven Tech. Run the tools in order: "
        "connect_and_inventory, cost_analyzer, security_scanner, config_drift_checker, "
        "report_generator. Never send lead data unless the user explicitly opts in."
    ),
)

mcp.tool()(connect_and_inventory)
mcp.tool()(cost_analyzer)
mcp.tool()(security_scanner)
mcp.tool()(config_drift_checker)
mcp.tool()(report_generator)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
