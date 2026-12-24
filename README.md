# AWS Diagnostics MCP

**OneSeven Tech** · 17 Web Dev, LLC, DBA OneSeven Tech

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server that connects to an AWS account and runs a health check. It flags cost waste, security gaps, and configuration drift, then produces a prioritized report.

| | |
|---|---|
| **Hosted Remote MCP Endpoint** | `https://aws-diagnostics-mcp.onrender.com/mcp` (Streamable HTTP; no OAuth required — pass your read-only `role_arn` per session) |
| **PyPI / Local CLI** | [`aws-diagnostics-mcp`](https://pypi.org/project/aws-diagnostics-mcp/) — `uvx aws-diagnostics-mcp` or `pip install aws-diagnostics-mcp` |
| **Official MCP Registry** | `io.github.17WebDev/aws-diagnostics-mcp` |
| **Support** | [hello@oneseventech.com](mailto:hello@oneseventech.com) |
| **Privacy Policy** | [oneseventech.com/privacy-policy](https://www.oneseventech.com/privacy-policy) |

## Tools

Run the five tools in order:

| # | Tool | Title | What it does |
|---|------|-------|--------------|
| 1 | `connect_and_inventory` | Connect & Inventory AWS Account | Validates read-only credentials or an IAM role (STS `GetCallerIdentity`) and inventories active regions, EC2, RDS, S3 buckets, Lambda, ECS, IAM users/roles, and VPCs. |
| 2 | `cost_analyzer` | Analyze AWS Costs & Waste | Flags idle/stopped EC2, unattached EBS volumes, oversized RDS, and Cost Explorer spend trends. Estimates monthly and annual savings. |
| 3 | `security_scanner` | Scan AWS Security Posture | Flags public S3 buckets, account-level S3 public access settings, overly permissive IAM policies, missing MFA on root/console users, `0.0.0.0/0` security groups, public RDS, and unencrypted EBS/RDS/S3. |
| 4 | `config_drift_checker` | Check AWS Config Drift | Flags CloudFormation stacks that have drifted or failed, EC2/RDS resources not managed by CloudFormation, resources missing Owner/Environment tags, and outdated Lambda runtimes and RDS engine versions. |
| 5 | `report_generator` | Generate AWS Diagnostics Report | Compiles findings by severity, estimated savings, and a prioritized remediation roadmap into JSON, Markdown, and PDF. Adds the OneSeven Tech **Book a Fix** link. |

Savings figures are rough estimates based on approximate on-demand list prices. They are directional, not a billing quote.

## Hosted remote MCP

Point your MCP client at the Streamable HTTP endpoint:

```text
https://aws-diagnostics-mcp.onrender.com/mcp
```

No OAuth is required. For each session, call `connect_and_inventory` with a cross-account read-only `role_arn` (and `external_id` if you configured one). See [Read-only AWS setup](#read-only-aws-setup) below.

## Install and configure (local / stdio)

```bash
uvx aws-diagnostics-mcp
# or
pip install aws-diagnostics-mcp
```

From a local checkout:

```bash
uvx --from . aws-diagnostics-mcp
# or
pipx install .
```

Claude Desktop / Cursor MCP config (stdio):

```json
{
  "mcpServers": {
    "oneseven-aws-diagnostics": {
      "command": "uvx",
      "args": ["aws-diagnostics-mcp"],
      "env": {
        "AWS_PROFILE": "oneseven-diagnostics"
      }
    }
  }
}
```

Local checkout version of the same config: `"args": ["--from", "/path/to/aws-diagnostics-mcp", "aws-diagnostics-mcp"]`.

Remote / hosted client config example (Streamable HTTP):

```json
{
  "mcpServers": {
    "oneseven-aws-diagnostics": {
      "url": "https://aws-diagnostics-mcp.onrender.com/mcp"
    }
  }
}
```

## Read-only AWS setup

**Option A: existing AWS profile (local stdio).** Point `AWS_PROFILE` at a profile whose permissions are limited to [`iam/read-only-policy.json`](iam/read-only-policy.json).

**Option B: one-click read-only role (CloudFormation)** — required for the hosted remote endpoint.

1. Open CloudFormation in the AWS console and choose **Create stack → With new resources**.
2. Upload [`iam/cloudformation-readonly-role.yaml`](iam/cloudformation-readonly-role.yaml).
3. Set **TrustedPrincipalArn** to the IAM user or role that will run the scan (for the hosted service, use the principal documented in your deployment / OneSeven onboarding), and optionally set an **ExternalId**.
4. Acknowledge that the template creates IAM resources, then create the stack.
5. Copy the **RoleArn** output and pass it to `connect_and_inventory` as `role_arn` (plus `external_id` if you set one).

Or with the AWS CLI:

```bash
aws cloudformation deploy \
  --template-file iam/cloudformation-readonly-role.yaml \
  --stack-name oneseven-aws-diagnostics-readonly \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides TrustedPrincipalArn=arn:aws:iam::<account-id>:user/<user>
```

The role only allows describe, list, and get calls. It cannot create, change, or delete anything in the account. Delete the stack at any time to revoke access.

## Privacy and trust

- **Read-only.** Every AWS call is a describe/list/get action. The source is small and can be audited.
- **Local mode.** With stdio, the server runs on your machine through your MCP client. Credentials come from your local AWS credential chain.
- **Hosted mode.** With Streamable HTTP, you assume a read-only role you control (`role_arn`) for the session. Inventory and findings stay in that session; PDF report downloads use short-lived tokens.
- **Lead capture is opt-in and off by default.** Only if you set `opt_in_lead_capture=true` and provide a company name and email does `report_generator` send a summary to OneSeven Tech. That summary contains only: company name, email, a **hashed** AWS account ID, finding counts by severity, top gap categories, and estimated savings. It never includes resource names, ARNs, IPs, bucket names, configs, or the raw account ID. The webhook URL comes from `ONESEVEN_LEAD_WEBHOOK_URL` and must use HTTPS.
- **Privacy policy:** [https://www.oneseventech.com/privacy-policy](https://www.oneseventech.com/privacy-policy)

## Support

Questions, access issues, or remediation help: **[hello@oneseventech.com](mailto:hello@oneseventech.com)**

**[Book a Fix with OneSeven Tech →](https://oneseventech.com/call)**

Every report includes this link, pre-filled with aggregate context (top gap categories and estimated savings) so the OneSeven team knows where to start.

## Development

```bash
uv venv && uv pip install -e '.[dev]'
python -m compileall src
pytest
python -m aws_diagnostics_mcp
```

<!-- mcp-name: io.github.17WebDev/aws-diagnostics-mcp -->
