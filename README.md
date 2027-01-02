# AWS Diagnostics MCP

**OneSeven Tech**

A read-only [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server that connects to an AWS account and runs a health check. It inventories your resources, flags cost waste, security gaps, and configuration drift, and produces a prioritized report in JSON, Markdown, and PDF.

- **Product page:** [oneseventech.com/mcp/aws-diagnostics](https://www.oneseventech.com/mcp/aws-diagnostics)
- **Demo video:** [Watch on YouTube](https://youtu.be/sBCTsDIxN9I)
- **Hosted remote endpoint:** `https://mcp.oneseventech.com/mcp` (Streamable HTTP)
- **PyPI package:** [`aws-diagnostics-mcp`](https://pypi.org/project/aws-diagnostics-mcp/)
- **Official MCP Registry:** `io.github.17WebDev/aws-diagnostics-mcp`
- **Support:** [mcp@oneseventech.com](mailto:mcp@oneseventech.com) · [Support page](https://www.oneseventech.com/support)

| | |
|---|---|
| **Hosted Remote MCP Endpoint** | `https://mcp.oneseventech.com/mcp` (Streamable HTTP; MCP OAuth 2.1 — pass your read-only `role_arn` and required `external_id` per session) |
| **PyPI CLI (default)** | [`aws-diagnostics-mcp`](https://pypi.org/project/aws-diagnostics-mcp/) — `uvx aws-diagnostics-mcp` runs stdio MCP with **in-chat registration** before any tool (including the sample demo) |
| **Offline local** | `uvx aws-diagnostics-mcp --local` (or `AWS_DIAGNOSTICS_LOCAL=1`) — same gated stdio server on your machine using local AWS credentials |
| **Support** | [mcp@oneseventech.com](mailto:mcp@oneseventech.com) |
| **Privacy Policy** | [oneseventech.com/privacy-policy](https://www.oneseventech.com/privacy-policy) |
| **Terms** | [oneseventech.com/terms](https://www.oneseventech.com/terms) |

## Tools

Register once, then run the seven read-only diagnostic tools in order:

| # | Tool | Title | What it does |
|---|------|-------|--------------|
| 0 | `register` | Register Email & Company | In-chat signup (email + company; optional name/role). Required before any other tool, including the sample demo. Personal emails are fine; disposable addresses are rejected. |
| 1 | `connect_and_inventory` | Connect & Inventory AWS Account | Validates read-only credentials or an IAM role (STS `GetCallerIdentity`) and inventories active regions, EC2, RDS, S3 buckets, Lambda, ECS, IAM users/roles, and VPCs. |
| 2 | `cost_analyzer` | Analyze AWS Costs & Waste | Flags idle/stopped EC2, unattached EBS volumes, oversized RDS, and Cost Explorer spend trends. Estimates monthly and annual savings. |
| 3 | `security_scanner` | Scan AWS Security Posture | Flags public S3 buckets, account-level S3 public access settings, overly permissive IAM policies, missing MFA on root/console users, `0.0.0.0/0` security groups, public RDS, and unencrypted EBS/RDS/S3. |
| 4 | `config_drift_checker` | Check AWS Config Drift | Flags CloudFormation stacks that have drifted or failed, EC2/RDS resources not managed by CloudFormation, resources missing Owner/Environment tags, and outdated Lambda runtimes and RDS engine versions. |
| 5 | `migration_readiness_assessor` | Assess Cloud Migration Readiness | Read-only migration readiness score covering legacy EC2 families, outdated RDS/Lambda runtimes, uncontainerized workloads, IAM/VPC readiness, and modernization opportunities. Accepts optional `workload_context` (on-prem blockers, legacy apps, compliance constraints). |
| 6 | `finops_cost_auditor` | Audit Cloud Cost & FinOps | Deeper FinOps audit complementary to `cost_analyzer`: idle Elastic IPs, old snapshots, idle load balancers, Compute Optimizer rightsizing, Savings Plans/RI coverage, budgets, and cost-allocation tagging gaps. Inventory waste KPIs (unattached EBS / stopped EC2) are counted but priced only by `cost_analyzer` to avoid double-counting. When CE/Compute Optimizer/Budgets permissions are missing, names the unavailable checks and does not present `$0` savings as if those checks ran. |
| 7 | `report_generator` | Generate AWS Diagnostics Report | Compiles findings by severity, estimated savings, and a prioritized remediation roadmap into JSON, Markdown, and PDF. Default `pdf` is a 1–2 page executive brief; pass `detailed` / `detailed_pdf` / `full` for the multi-page engineer PDF (`files.detailed_pdf`). In **local mode**, files default to `~/Downloads/AWS Diagnostics Reports` (or `~/aws-diagnostics-reports` if Downloads is missing/unwritable); override with `AWS_DIAGNOSTICS_REPORT_DIR`. Relative `output_dir` values resolve against that folder, not the process cwd. Absolute paths are returned in the result, and the PDF is embedded as an MCP resource for chat clients when under ~4 MB. Hosted mode still returns a short-lived download link. Adds the OneSeven Tech **Book a call to fix the findings** link. |

Each tool returns a styled dashboard card in clients that support MCP Apps, with a Markdown fallback for text-only clients.

Savings figures are rough estimates based on approximate on-demand list prices. They are directional, not a billing quote.

## Quickstart

### Hosted remote endpoint (recommended)

Point any remote MCP client at the Streamable HTTP endpoint:

```text
https://mcp.oneseventech.com/mcp
```

MCP clients that support OAuth 2.1 discover metadata at
`/.well-known/oauth-protected-resource` and complete a short Work Email + Company
sign-in at `/oauth/authorize` (Dynamic Client Registration + PKCE). Bearer auth on
`/mcp` is controlled by `MCP_REQUIRE_OAUTH` (defaults to `true` in remote /
Streamable HTTP mode; set `MCP_REQUIRE_OAUTH=false` for open directory reviews).
For each session, call `connect_and_inventory` with a cross-account
read-only `role_arn` and a required `external_id` (16+ characters, matching the
role trust policy). MCP sessions are bound to the OAuth identity that created
them so another caller cannot reuse your session or AWS role. See
[Read-only AWS setup](#read-only-aws-setup).

### Claude

1. In Claude, open **Settings → Connectors → Add custom connector**.
2. Paste `https://mcp.oneseventech.com/mcp` and save.
3. Start a chat, enable the connector, and ask: *"Run an AWS diagnostics health check on my account."*

For Claude Desktop (stdio), use the [PyPI CLI](#pypi-cli-default-in-chat-registration) config below. The default `uvx` entry runs a **local** stdio server with in-chat registration before any tool. For a fully offline local server, use [`--local`](#offline-local--stdio).

### ChatGPT

1. In ChatGPT, open **Settings → Apps & Connectors** (developer mode may be required to add a custom connector).
2. Create a connector with the URL `https://mcp.oneseventech.com/mcp`.
3. Enable it in a conversation and ask ChatGPT to run the AWS diagnostics tools in order.

### Cursor

Add the hosted server to `~/.cursor/mcp.json` (or your project's `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "aws-diagnostics": {
      "url": "https://mcp.oneseventech.com/mcp"
    }
  }
}
```

### PyPI CLI (default: in-chat registration)

```bash
uvx aws-diagnostics-mcp
# or
pip install aws-diagnostics-mcp && aws-diagnostics-mcp
```

With no flags, the CLI runs a **stdio MCP server** that requires a one-time
**in-chat registration** (email + company) before any tool — including the
sample demo. Ask the assistant to call the `register` tool (or use MCP
elicitation when the client supports it). That path posts to
`https://mcp.oneseventech.com/api/cli-leads` and is how PyPI / `uvx` downloads
become CRM signups. There is **no hidden browser OAuth** on startup (chat
clients hide stderr sign-in links).

Personal email addresses (for example Gmail) are fine; disposable addresses are
rejected. After registration, try `connect_and_inventory` with `demo_mode=true`,
then the remaining tools. Product page:
[oneseventech.com/mcp/aws-diagnostics](https://www.oneseventech.com/mcp/aws-diagnostics).

Stdio client config (Claude Desktop, Cursor, and similar):

```json
{
  "mcpServers": {
    "aws-diagnostics": {
      "command": "uvx",
      "args": ["aws-diagnostics-mcp"]
    }
  }
}
```

Optional overrides:

| Variable / flag | Purpose |
|---|---|
| `AWS_DIAGNOSTICS_REMOTE_URL` / `--remote-url` | Hosted MCP URL for optional opt-in Bearer bridge |
| `AWS_DIAGNOSTICS_HOSTED_BRIDGE=1` | Opt in to attempt a short-timeout Bearer bridge (falls back to local) |
| `AWS_DIAGNOSTICS_CONFIG_DIR` | Where registration + tokens are stored |
| `AWS_DIAGNOSTICS_LOCAL=1` / `--local` | Explicit offline local server (below) |
| `AWS_DIAGNOSTICS_EMAIL` / `AWS_DIAGNOSTICS_COMPANY` | Non-interactive registration fallback |
| `AWS_DIAGNOSTICS_NO_TELEMETRY=1` | Opt out of anonymous `/api/cli-events` funnel posts |
| `DATABASE_URL` | Hosted server: Postgres URL for durable funnel events (capped in-memory buffer when unset or during outage) |
| `MCP_ADMIN_TOKEN` | Preferred Bearer token for `GET /api/cli-events/funnel` and `funnel-report` |
| `MCP_KEY_SECRET` | Fallback Bearer for funnel auth when `MCP_ADMIN_TOKEN` is unset (also signs access tokens) |

From a local checkout: `uvx --from . aws-diagnostics-mcp` or `pipx install .`.

### Offline local / stdio

Run the MCP server on your machine with your local AWS credential chain. Same
registration gate as the default path (all tools, including demo).

**Breaking change in 0.2.3:** registration is required before **any** tool in
both the default and `--local` paths, including `demo_mode`. Prefer the in-chat
`register` tool; the terminal command remains as a fallback.

```bash
# Preferred: register from chat via the `register` MCP tool after starting the server.
# Terminal fallback (interactive TTY, or pass flags / env):
uvx aws-diagnostics-mcp register
# or non-interactive (supplying these counts as submission — see Privacy Policy):
uvx aws-diagnostics-mcp register --email you@company.com --company "Acme"
# personal addresses are fine too:
uvx aws-diagnostics-mcp register --email you@gmail.com --company "Acme"
# or:
AWS_DIAGNOSTICS_EMAIL=you@company.com AWS_DIAGNOSTICS_COMPANY=Acme \
  uvx aws-diagnostics-mcp register

# Then run the local server
uvx aws-diagnostics-mcp --local
# or
AWS_DIAGNOSTICS_LOCAL=1 uvx aws-diagnostics-mcp
```

Registration sends email, company, optional name, package version, and source
`pypi-cli` to OneSeven Tech’s hosted endpoint (which writes to CRM / Airtable
tagged `pypi-cli`). Details are stored locally under your user config directory
and retried if the network fails. Lead details are only sent after that explicit
registration step. Separately, anonymous product funnel events (install id,
package version, mode, tool name — never email or AWS data) may be posted to
`/api/cli-events` unless you set `AWS_DIAGNOSTICS_NO_TELEMETRY=1`. We do not send
AWS credentials, account IDs, ARNs, findings, or hostnames. Registration unlocks
local tools on your machine; it does not switch you to remote `role_arn` mode.
[Privacy Policy](https://www.oneseventech.com/privacy-policy).

**Deploy order:** ship the hosted server (accepting optional `name` on
`/api/cli-leads` and the expanded `/api/cli-events` vocabulary) **before**
publishing the PyPI client. New clients retry without `name` if an older server
rejects it with `Unexpected fields: name`.

### Funnel telemetry (hosted)

`POST /api/cli-events` accepts anonymous events and returns 200 immediately.
Each event carries a unique `event_id` (client UUID, or server-generated) with
a Postgres `UNIQUE` constraint and `INSERT … ON CONFLICT DO NOTHING`, so a
shutdown flush and the background writer cannot double-write the same row.
When `DATABASE_URL` is set, writes go to a background worker (Postgres
`connect_timeout` ~3s, `statement_timeout` ~2s) into `cli_funnel_events` so
counts survive Render restarts. Graceful shutdown (including Render `SIGTERM`)
flushes the queue via the ASGI lifespan. A wedged DB cannot freeze `/health` or
the event loop: funnel report queries run in a worker thread with the same
statement timeout. During a DB outage, accepted events stay in a capped
in-memory ring buffer (~10k) and flush when Postgres recovers. Funnel counts
use SQL `COUNT(DISTINCT install_id)` aggregates — not a full table load into
Python. When `DATABASE_URL` is unset, only the capped in-memory store is used.
`/health` includes a `funnel_storage` object with `ok` / `error` when
permissions or schema are wrong.

`GET /api/cli-events/funnel` requires a Bearer token: prefer `MCP_ADMIN_TOKEN`,
otherwise `MCP_KEY_SECRET`. It returns unique `install_id` counts for
`first_start` > `gated` > `registered` > `tool_used`. Optional query
`since=` is a finite unix timestamp or ISO-8601 datetime (`nan` / `inf` /
out-of-range / more than one day in the future → 400).

```bash
MCP_ADMIN_TOKEN=… aws-diagnostics-mcp funnel-report
MCP_ADMIN_TOKEN=… aws-diagnostics-mcp funnel-report --since 2026-12-01T00:00:00Z
```

The CLI calls the hosted endpoint; it does not read the server's process memory.
Create a Render Postgres (paid from **$6/month** compute + **$0.30/GB** storage;
free Postgres expires after 30 days) and set `DATABASE_URL` on the web service.

**Local report files:** `report_generator` writes JSON/Markdown/PDF under
`~/Downloads/AWS Diagnostics Reports` by default (fallback
`~/aws-diagnostics-reports` when Downloads is missing or not writable). Set
`AWS_DIAGNOSTICS_REPORT_DIR` to override. Relative `output_dir` values resolve
against that default folder — not the process working directory — so Claude
Desktop starting the server with cwd `/` cannot try to create `/reports`. The
tool result includes absolute paths and embeds the PDF as an MCP resource for
chat clients when the file is under ~4 MB; if the folder cannot be written, the
report is still returned inline with a clear error.

```json
{
  "mcpServers": {
    "aws-diagnostics": {
      "command": "uvx",
      "args": ["aws-diagnostics-mcp", "--local"],
      "env": {
        "AWS_PROFILE": "oneseven-diagnostics",
        "AWS_DIAGNOSTICS_EMAIL": "you@company.com",
        "AWS_DIAGNOSTICS_COMPANY": "Acme"
      }
    }
  }
}
```

When email and company are set in the environment (or via `--email` /
`--company` on `--local`), that counts as submission and unlocks real-account
tools for CI / non-interactive use. If they are missing or invalid, tool calls
return a short register-first error (they never hang waiting for a prompt).

Local checkout version: `"args": ["--from", "/path/to/aws-diagnostics-mcp", "aws-diagnostics-mcp", "--local"]`.

## Read-only AWS setup

**Option A: existing AWS profile (offline `--local` stdio).** Point `AWS_PROFILE` at a profile whose permissions are limited to [`iam/read-only-policy.json`](iam/read-only-policy.json).

**Option B: one-click read-only role (CloudFormation)** — required for the hosted remote endpoint (`/mcp` with OAuth + `role_arn`). The default PyPI CLI runs locally after registration and uses your local AWS profile or credentials instead.

1. Open CloudFormation in the AWS console and choose **Create stack → With new resources**.
2. Upload [`iam/cloudformation-readonly-role.yaml`](iam/cloudformation-readonly-role.yaml).
3. Set **TrustedPrincipalArn** to the IAM user or role that will run the scan (for the hosted service, use the principal documented in your deployment / OneSeven onboarding), and set a required **ExternalId** (minimum 16 characters — generate a long random secret).
4. Acknowledge that the template creates IAM resources, then create the stack.
5. Copy the **RoleArn** output and pass it to `connect_and_inventory` as `role_arn` together with the same `external_id`. Remote mode rejects missing or short ExternalIds and always sends `ExternalId` on `sts:AssumeRole`.

Or with the AWS CLI:

```bash
aws cloudformation deploy \
  --template-file iam/cloudformation-readonly-role.yaml \
  --stack-name aws-diagnostics-readonly \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TrustedPrincipalArn=arn:aws:iam::<account-id>:user/<user> \
    ExternalId=<generate-a-long-random-secret-16plus-chars>
```

The role only allows describe, list, and get calls. It cannot create, change, or delete anything in the account. The trust policy always includes a `sts:ExternalId` condition so the role cannot be assumed without the shared secret (confused-deputy mitigation). Delete the stack at any time to revoke access.

### Extra FinOps IAM actions

These nine read-only actions were added for `finops_cost_auditor` and appear in both [`iam/read-only-policy.json`](iam/read-only-policy.json) and [`iam/cloudformation-readonly-role.yaml`](iam/cloudformation-readonly-role.yaml):

- `ec2:DescribeAddresses`
- `ec2:DescribeSnapshots`
- `elasticloadbalancing:DescribeLoadBalancers`
- `ce:GetReservationCoverage`
- `ce:GetReservationUtilization`
- `ce:GetSavingsPlansCoverage`
- `ce:GetSavingsPlansUtilization`
- `budgets:ViewBudget` (boto3 method remains `describe_budgets`)
- `compute-optimizer:GetEC2InstanceRecommendations`
- `compute-optimizer:GetEnrollmentStatus` (optional; clarifies whether empty rightsizing lists mean “enabled with nothing to fix” vs “not enrolled”)

The AssumeRole session policy keeps `ce:Get*` and `compute-optimizer:Get*` wildcards. Expanding them to the specific Cost Explorer / Compute Optimizer actions used (duplicated in the Deny `NotAction` list) exceeds the STS 2048-byte session-policy limit (~2199 bytes with ~1887 bytes today). The managed policy JSON above still lists each action explicitly.

When any of these optional actions are denied, `finops_cost_auditor` lists them under `unavailable_checks` and will not report `$0` estimated savings as if rightsizing/waste scans completed. `GetEnrollmentStatus` is optional: without it the tool still runs recommendations when possible and reports enrollment as unknown instead of a complete zero.

## Privacy and trust

- **Read-only.** Every AWS call is a describe/list/get action. The source is small and can be audited.
- **Default PyPI CLI.** `uvx aws-diagnostics-mcp` runs a **local** stdio MCP server with in-chat registration (email + company) before any tool. There is no browser OAuth on startup. After registration, tools use your local AWS credential chain (profile / env). Optional `AWS_DIAGNOSTICS_HOSTED_BRIDGE=1` may attempt a Bearer bridge to the hosted endpoint: a short connect/initialize probe (~3s) fails over to local on unreachable hosts or HTTP 401/403; mid-session handoff to the same stdio session happens only on hard connection errors (refused/reset/closed), without replaying the in-flight call. Quiet host death (no TCP close) may hang until the scan-length read timeout — there is no no-activity watchdog. Client stdin close cancels the bridge and closes the HTTP client within ~2s.
- **Offline local mode.** `--local` / `AWS_DIAGNOSTICS_LOCAL=1` is the same gated local stdio server. **Registration is required** before any tool, including the sample demo (in-chat `register`, terminal `register`, or `AWS_DIAGNOSTICS_EMAIL` + `AWS_DIAGNOSTICS_COMPANY`). Personal email addresses are accepted (work email preferred); disposable addresses are rejected. Registration POSTs email, company, optional name, package version, and source `pypi-cli` to the hosted `/api/cli-leads` endpoint (CRM tag `pypi-cli`, with a Personal Email / Company Domain qualifier). Pending submits are stored locally and retried. Anonymous funnel events may be sent to `/api/cli-events` unless `AWS_DIAGNOSTICS_NO_TELEMETRY=1`. Instantly enrollment for MCP signups is owned by ost-crm (not this server).
- **Hosted HTTP mode.** Streamable HTTP clients hit `/mcp` directly; you assume a read-only role you control (`role_arn` + required `external_id`). Inventory and findings stay in that session, which is bound to your OAuth identity so another caller cannot hijack it; PDF report downloads use short-lived tokens. Hosted HTTP connectors are unaffected by the local-default CLI change.
- **Lead capture.** Hosted OAuth sign-in (hosted HTTP connectors) collects work or personal email + company and posts to `ONESEVEN_LEAD_WEBHOOK_URL` with `source`, `product`, and (when known) `signup_source` / `signup_source_detail` (plus granular `lead_source`). Directory referrers (Glama, MCP.so, MCP Registry) and OAuth clients (Claude, ChatGPT, …) are detected on the server; Smithery is recorded in `signup_source_detail` only (not as `signup_source`); unknown `signup_source` is omitted so ost-crm can still infer. Local CLI registration is separate (`source: pypi-cli`; personal addresses allowed and forwarded to CRM tagged accordingly) and does **not** ask hosted HTTP users twice. Separately, `report_generator` lead capture stays opt-in and off by default (`opt_in_lead_capture=true` with company + email). Report leads include only: company name, email, a **hashed** AWS account ID, finding counts by severity, top gap categories, and estimated savings — never resource names, ARNs, IPs, bucket names, configs, or the raw account ID. The webhook URL must use HTTPS. Access tokens and Dynamic Client Registration `client_id` values are HMAC-signed with `MCP_KEY_SECRET` so they survive Render restarts. Optional `OAUTH_STATIC_CLIENTS` (JSON list of `{client_id, redirect_uris, client_name}`) restores known pre-signed client IDs with exact redirect_uri matching. Instantly / marketing enrollment for these leads is handled by ost-crm; after deploy, `INSTANTLY_API_KEY` and `INSTANTLY_CAMPAIGN_ID` can be removed from the Render service environment.
- **AWS Marketplace SaaS fulfillment.** `GET|POST /aws-marketplace/fulfillment` is the Marketplace redirect target. `POST` with `x-amzn-marketplace-token` calls Metering `ResolveCustomer` (IAM `aws-marketplace:ResolveCustomer`, region `AWS_MARKETPLACE_REGION` / `AWS_REGION`, default `us-east-1`), then shows a work-email onboarding form with an unchecked OneSeven outreach opt-in (SCMP Buyer Data). CRM leads use `source: aws_marketplace`, `product`, `signup_source_detail`, `is_internal_test`, plus `CustomerIdentifier`, `CustomerAWSAccountId`, `ProductCode`, `outreach_opt_in`, and `marketing_opt_in` (same checkbox). ost-crm should gate Instantly enrollment on that marketing opt-in flag; the hosted MCP URL is issued either way.
- **Privacy policy:** [https://www.oneseventech.com/privacy-policy](https://www.oneseventech.com/privacy-policy)
- **Terms:** [https://www.oneseventech.com/terms](https://www.oneseventech.com/terms)

## Support

Questions, access issues, or remediation help: **[mcp@oneseventech.com](mailto:mcp@oneseventech.com)** · [Support page](https://www.oneseventech.com/support)

**[Book a call to fix the findings →](https://www.oneseventech.com/book-a-call)**

Every report includes this link, pre-filled with aggregate context (top gap categories and estimated savings) so the OneSeven team knows where to start.

## Development

```bash
uv venv && uv pip install -e '.[dev]'
python -m compileall src
pytest
python -m aws_diagnostics_mcp --local   # offline stdio server
# default (no --local) starts the same gated local stdio server (in-chat registration)
# optional: AWS_DIAGNOSTICS_HOSTED_BRIDGE=1 attempts a Bearer hosted bridge
```

## License

[MIT](LICENSE) © 2026 OneSeven Tech.

<!-- mcp-name: io.github.17WebDev/aws-diagnostics-mcp -->
