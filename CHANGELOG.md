# Changelog

## Unreleased

### Fixed

- Glama / empty-env stdio startup: the Docker image no longer bakes
  `MCP_TRANSPORT=streamable-http` / `MCP_REMOTE_MODE=1` into ENV (those forced
  HTTP mode and crashed without `MCP_KEY_SECRET`). Default image CMD is stdio.
  ENV-only HTTP without a signing secret falls back to stdio so `tools/list`
  works with no AWS credentials.

## 0.2.5

CRM-owned marketing enrollment, clearer sign-in copy, and mode-aware instructions.

### Changed

- The CRM is now the single writer to Instantly. The server no longer enrolls
  leads directly and sends signup attribution and AWS Marketplace marketing
  opt-in to the CRM instead (#39).
- Hosted OAuth sign-in copy now matches Codebase Diagnostics: the field label
  is "Email" and the subtitle says "Free. Takes 10 seconds." (#41).
- MCP server instructions depend on the mode. Hosted sessions go straight to
  the tools, unregistered local sessions are asked to register first, and
  registered local sessions are no longer prompted (#42).

### Fixed

- The compatibility retry for older `/api/cli-leads` servers matches whole
  field names, so `name` is kept when `client_name` is rejected (#40).

## 0.2.4

Durable funnel storage and hosted-bridge scan timeouts.

### Added

- When `DATABASE_URL` is set, accepted `/api/cli-events` rows are stored in
  Postgres (`cli_funnel_events`) so funnel counts survive Render restarts and
  deploys. Each event has a unique `event_id` (client UUID or server-generated)
  with a `UNIQUE` index and `INSERT … ON CONFLICT DO NOTHING` so shutdown flush
  and the background writer cannot double-write. Existing tables are migrated
  safely when `event_id` is missing. Writes are off the request path
  (background worker, `connect_timeout` ~3s, `statement_timeout` via libpq
  options + `set_config`) with a capped outage buffer that flushes on recovery
  and on graceful shutdown (ASGI lifespan + `SIGTERM`). Schema creation takes
  a signed-int64 `pg_advisory_lock`. Unset `DATABASE_URL` keeps a capped
  in-memory ring buffer. Funnel counts use SQL `COUNT(DISTINCT install_id)`
  aggregates and include the pending buffer; the funnel HTTP handler runs
  queries in a worker thread so a hung DB cannot block the event loop.
  `/health` exposes `funnel_storage` errors (permissions / schema).
- `GET /api/cli-events/funnel?since=` (finite unix timestamp or ISO-8601;
  `nan`/`inf`/out-of-range / >1 day future → 400). `funnel-report` calls that
  authenticated endpoint (`MCP_ADMIN_TOKEN`, else `MCP_KEY_SECRET`).

### Changed

- Opt-in `AWS_DIAGNOSTICS_HOSTED_BRIDGE=1` no longer applies an 8-second
  whole-session limit. Connect/probe stay ~3s; session reads use a longer
  timeout suited to scans. Mid-session local handoff happens only on hard
  connection errors (refused/reset/closed), without in-flight replay; there is
  no no-activity watchdog (quiet host death may wait for the read timeout).
  Probe 401/403 is unavailable. Client stdin close cancels tasks and closes
  the HTTP client within ~2s.
- `first_start` / `gated` disk markers are written only after a successful
  telemetry POST, and never while `AWS_DIAGNOSTICS_NO_TELEMETRY=1`.
- CLI event fields reject NUL; permanent bad rows are dropped so they cannot
  block the write queue.

### Fixed

- README no longer describes the default PyPI CLI as a hosted OAuth bridge;
  funnel auth docs prefer `MCP_ADMIN_TOKEN`, otherwise `MCP_KEY_SECRET`.

- `/oauth/authorize` CSP no longer sets `form-action`. Chrome enforces that
  directive across the full post-POST redirect chain (ChatGPT → OpenAI platform
  relay and further hops), which blocked connector sign-in even after allowing
  `https://chatgpt.com`. `redirect_uri` remains strictly validated against the
  registered DCR client. Marketplace fulfillment pages still use
  `form-action 'self'`.
- OAuth Dynamic Client Registration `client_id` values are HMAC-signed with
  `MCP_KEY_SECRET` (compact `sc.<payload>.<sig>` tokens) so ChatGPT / Claude /
  Cursor connectors keep working across Render deploys without re-registering.
  Optional `OAUTH_STATIC_CLIENTS` restores known pre-signed client IDs with
  exact `redirect_uri` matching. Remote mode fails closed at startup when
  `MCP_KEY_SECRET` is missing. Access tokens were already signed; auth codes
  remain short-lived in-memory (5-minute TTL).

## 0.2.3

In-chat registration before any tool (signup funnel fix for PyPI / `uvx`).

### Added

- `register` MCP tool (email + company; optional name/role) for in-chat signup
  in any MCP client. Posts to `/api/cli-leads` with the same payload,
  idempotency, and retry behavior as the terminal `register` command.
  Optional name is forwarded to CRM and persisted across background retries.
- Privacy-safe funnel logs plus anonymous fire-and-forget events to
  `/api/cli-events` (detailed client events + funnel stages `first_start`,
  `gated`, `registered`, `tool_used` with version, mode, install id — never
  email/AWS). Structured JSON logging; in-memory funnel store; optional JSONL
  when `MCP_DATA_DIR` / `MCP_CLI_EVENTS_PATH` is set. Authenticated
  `GET /api/cli-events/funnel` (Bearer `MCP_ADMIN_TOKEN` or `MCP_KEY_SECRET`)
  and `funnel-report` CLI. Opt out with `AWS_DIAGNOSTICS_NO_TELEMETRY=1`.
- Existing `oauth-tokens.json` from a prior hosted OAuth sign-in counts as
  registered (no duplicate CRM lead).

### Changed

- **Breaking:** registration is required before **any** diagnostic tool in both
  `--local` and the default stdio path — including `demo_mode`. Prefer the
  in-chat `register` tool or MCP elicitation; terminal `register` and
  email/company env vars remain as fallbacks.
- Default `uvx aws-diagnostics-mcp` no longer starts browser OAuth at connect
  time (stderr authorize URLs were invisible to chat clients). Registration
  unlocks **local** tools only (profile/credentials); it does not switch
  execution to remote `role_arn` mode. Optional
  `AWS_DIAGNOSTICS_HOSTED_BRIDGE=1` may attempt a Bearer bridge with ~3s
  connect/read timeouts (and an overall deadline) and always falls back to
  local on failure. **Deploy the hosted server before publishing this PyPI
  client** (new clients retry without `name` if an older server rejects it).
- `/api/cli-leads` no longer issues hosted MCP access tokens for unverified
  CLI emails (OAuth remains the path to shared `/mcp`). Expired-token refresh
  does not re-POST leads to CRM.
- Hosted HTTP transport does not expose the `register` tool (OAuth already
  captures the lead) and does not write CLI registration state to the shared
  server config dir.
- CLI events rate limit raised to ~300 requests/minute/IP.

### Fixed

- Outside MCP clients that completed OAuth Dynamic Client Registration but
  never loaded `/oauth/authorize` because the sign-in URL was only printed to
  stderr.
- Returning users no longer hang MCP init on expired tokens, unreachable hosts,
  or silent sockets; gate copy uses **Registration required** (full message,
  not truncated) instead of **Connection failed**.
- Funnel telemetry: `first_start` once per install; de-dupe double `gated`;
  do not map `elicitation_accepted` to `registered` on failed flows.

## 0.2.2

Migration readiness and FinOps tools (ships after 0.2.1).

### Added

- `migration_readiness_assessor` and `finops_cost_auditor` tools (read-only),
  with registration, session protection, incomplete-scan notices, and the
  same single untrusted-data notice as 0.2.1 (Markdown, structured JSON,
  PDF, and error replies — no per-name `untrusted:` labels).
- Cross-tool savings dedupe between `cost_analyzer` idle EC2 and Compute
  Optimizer rightsizing: prefer cost dollars, restore CO dollars when cost
  no longer prices that resource, and match by resource **and** region so
  same names in different regions are not merged. Totals are stable across
  tool order and re-runs.
- Optional FinOps IAM actions documented for Cost Explorer commitment APIs,
  Budgets, and Compute Optimizer; when those checks cannot run, results name
  the unavailable check and do not present `$0` savings / ready as if scanned.

### Fixed

- Structured finding fields neutralize Markdown link syntax (e.g. `[CLICK](url)`)
  without confusing ordinary AWS names; saved JSON reports include the
  untrusted-data notice.
- RDS downsizing advice skips the smallest class in every family (not only
  `*.micro`).


## 0.2.1

Catch-up release so the self-install (PyPI) package matches the hosted server
after PR #21 and PR #22, plus real-account output accuracy fixes. No new tools.

### Output accuracy (real-account scan follow-ups)

- S3 public findings use effective exposure: `RestrictPublicBuckets` /
  `IgnorePublicAcls` neutralize existing public policies/ACLs;
  `BlockPublicPolicy` / `BlockPublicAcls` do not. Priority is confirmed
  public (critical) → any unverified path (medium, naming what is blocked
  vs unchecked) → neutralized info only when every public path is confirmed
  blocked. Policy/ACL read denials get a per-bucket unverified finding
  (not critical, does not call the bucket public).
- `public_storage_buckets` KPI counts distinct effectively public buckets
  (critical findings with a resource), not every `public_storage` finding.
- Customer-facing text, JSON, Markdown, PDF, and the dashboard no longer show
  an `untrusted:` label or visible Markdown backslash escapes. Names stay
  sanitized; tool Markdown, structured JSON (`notice`), PDF, and error
  replies each include a single untrusted-data notice. Structured `error`
  fields neutralize raw `](…)` / reference-link breakouts.
- ICMP/ICMPv6 security-group rules describe type/code (not “ports”).
- Cost refunds/credits and net spend are labeled with the latest full month.
- RDS instances already on a `*.micro` class are not suggested for downsizing.
- Admin access inherited only through IAM groups is not scanned (needs
  `iam:ListGroupsForUser` / group policy reads not in the read-only policy).
- Windows lock test uses portable `EDEADLOCK`/`EDEADLK` for macOS.

### Security and session hardening (from #21)

- Hosted MCP sessions can no longer be taken over by typing someone else’s
  email. Binding uses the concrete access token (or API key), not the email
  address.
- Text copied from AWS into findings, errors, and reports is cleaned so
  untrusted content cannot break Markdown or hide inside the model’s
  context. Scores, finding counts, and field types are unchanged.
- CLI signup idempotency no longer drops recent completed rows under load; at
  capacity, new keys get a retryable response instead.
- Finding ids stay unique when cleaned text would otherwise collide, while
  ordinary names keep the same ids as before.

### Clearer incomplete scans and cost wording (from #21 / #22)

- When some AWS checks fail, text summaries, the dashboard, and exported
  Markdown/PDF reports say the scan is incomplete (with the true error count)
  instead of looking like a clean account. A truly clean account still says so.
- Long error lists say they were shortened; the total count is still accurate.
- Cost Explorer: if the detailed record-type breakdown is unavailable but the
  service-only fallback works, spend totals still show and the scan is not
  marked incomplete — with a note that refunds/credits may not be separated.
- When Cost Explorer cannot return spend at all, summaries show spend as
  unavailable rather than `$0.00` (real zero spend still shows as `$0.00`).
- Inventory connection failures show the cleaned error on the dashboard instead
  of an empty inventory.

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
