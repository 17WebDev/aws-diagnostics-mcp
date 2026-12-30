# Changelog

## 0.2.0

### Breaking (local / offline mode)

- **Local registration is required** before any tool that touches a real AWS
  account when running `uvx aws-diagnostics-mcp --local` (or
  `AWS_DIAGNOSTICS_LOCAL=1`).
- Register once with `uvx aws-diagnostics-mcp register`, or supply
  `AWS_DIAGNOSTICS_EMAIL` + `AWS_DIAGNOSTICS_COMPANY` (or `--email` /
  `--company`). Supplying those values counts as submission.
- Sample reports (`connect_and_inventory(demo_mode=True)` and follow-on demo
  tools) remain available without registration.
- Default `uvx aws-diagnostics-mcp` (hosted OAuth bridge) is **unchanged** and
  must not prompt for a second registration.

### Added

- `register` CLI command and local registration state under the user config
  directory (mode `0600`).
- Hosted `POST /api/cli-leads` endpoint (field allowlist, validation, body-size
  limits, rate limiting, idempotency). CRM tag `pypi-cli`; Instantly / marketing
  enrollment is **off** by default for CLI signups.
- Pending local state + background retry when the endpoint is unreachable,
  times out, or returns 404 / 429 / 5xx.
- MCP elicitation support when the client declares it; otherwise tool results
  include a short register-first message with the exact setup command.

## 0.1.2

- Default PyPI CLI is a stdio bridge to hosted OAuth at
  `https://mcp.oneseventech.com/mcp`; `--local` runs offline.
