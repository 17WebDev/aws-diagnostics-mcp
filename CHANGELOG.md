# Changelog

## 0.2.0

### Breaking (local / offline mode)

- **Local registration is required** before any tool that touches a real AWS
  account when running `uvx aws-diagnostics-mcp --local` (or
  `AWS_DIAGNOSTICS_LOCAL=1`).
- Register once with `uvx aws-diagnostics-mcp register`, or supply
  `AWS_DIAGNOSTICS_EMAIL` + `AWS_DIAGNOSTICS_COMPANY` (or `--email` /
  `--company`). Supplying those values counts as submission.
- **Personal email addresses are accepted** for local CLI registration
  (e.g. Gmail); disposable addresses stay rejected. CRM receives a
  Personal Email / Company Domain tag. Instantly / marketing enrollment stays
  **off** for CLI signups.
- Sample reports (`connect_and_inventory(demo_mode=True)` and follow-on demo
  tools) remain available without registration.
- Default `uvx aws-diagnostics-mcp` (hosted OAuth bridge) is **unchanged** and
  must not prompt for a second registration.

### Added

- `register` CLI command and local registration state under the user config
  directory (mode `0600`).
- Hosted `POST /api/cli-leads` endpoint (field allowlist, string-typed fields,
  body-size limits including chunked reads, rate limiting, concurrent
  idempotency with 409 on key reuse with different details). Returns 200 only
  when CRM accepts; CRM failures return retryable 503 (never cached as success).
  CRM tag `pypi-cli`; Instantly / marketing enrollment is **off** for CLI
  signups.
- Pending local state + cross-process locked background retry (honors
  Retry-After + jitter) when the endpoint is unreachable, times out, or returns
  404 / 408 / 429 / 5xx. Retries resume on later local server starts even after
  8+ attempts (backoff stays bounded).
- MCP elicitation support when the client declares it; otherwise tool results
  include a short register-first message with the exact setup command.

## 0.1.2

- Default PyPI CLI is a stdio bridge to hosted OAuth at
  `https://mcp.oneseventech.com/mcp`; `--local` runs offline.
