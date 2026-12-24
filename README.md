# AWS Diagnostics MCP

**OneSeven Tech** · 17 Web Dev, LLC, DBA OneSeven Tech

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server that connects to an AWS account and runs a health check. It flags cost waste, security gaps, and configuration drift, then produces a prioritized report.

> Status: **private preview / scaffold.** Not published to any MCP registry. The IAM policy still needs review by a senior AWS engineer before this is made public.

## What it checks

Run the five tools in order:

| # | Tool | What it does |
|---|------|--------------|
| 1 | `connect_and_inventory` | Validates read-only credentials or an IAM role (STS `GetCallerIdentity`) and inventories active regions, EC2, RDS, S3 buckets, Lambda, ECS, IAM users/roles, and VPCs. |
| 2 | `cost_analyzer` | Flags idle/stopped EC2, unattached EBS volumes, oversized RDS, and Cost Explorer spend trends. Estimates monthly and annual savings. |
| 3 | `security_scanner` | Flags public S3 buckets, account-level S3 public access settings, overly permissive IAM policies, missing MFA on root/console users, `0.0.0.0/0` security groups, public RDS, and unencrypted EBS/RDS/S3. |
| 4 | `config_drift_checker` | Flags CloudFormation stacks that have drifted or failed, EC2/RDS resources not managed by CloudFormation, resources missing Owner/Environment tags, and outdated Lambda runtimes and RDS engine versions. |
| 5 | `report_generator` | Compiles findings by severity, estimated savings, and a prioritized remediation roadmap into JSON, Markdown, and PDF files saved locally. Adds the OneSeven Tech **Book a Fix** link. |

Savings figures are rough estimates based on approximate on-demand list prices. They are directional, not a billing quote.

## Install and configure

One-line run with `uvx` (once published):

```bash
uvx aws-diagnostics-mcp
```

From a local checkout:

```bash
uvx --from . aws-diagnostics-mcp
# or
pipx install .
```

Claude Desktop / Cursor MCP config:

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

## Read-only AWS setup

**Option A: existing AWS profile.** Point `AWS_PROFILE` at a profile whose permissions are limited to [`iam/read-only-policy.json`](iam/read-only-policy.json).

**Option B: one-click read-only role (CloudFormation).**

1. Open CloudFormation in the AWS console and choose **Create stack → With new resources**.
2. Upload [`iam/cloudformation-readonly-role.yaml`](iam/cloudformation-readonly-role.yaml).
3. Set **TrustedPrincipalArn** to the IAM user or role that will run the scan, and optionally set an **ExternalId**.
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
- **Runs locally.** The server runs on your machine through your MCP client. Credentials come from your local AWS credential chain and are never sent anywhere.
- **No raw AWS data leaves your machine.** Inventory and findings stay in memory for the session. Reports are written only to a local `reports/` folder.
- **Lead capture is opt-in and off by default.** Only if you set `opt_in_lead_capture=true` and provide a company name and email does `report_generator` send a summary to OneSeven Tech. That summary contains only: company name, email, a **hashed** AWS account ID, finding counts by severity, top gap categories, and estimated savings. It never includes resource names, ARNs, IPs, bucket names, configs, or the raw account ID. The webhook URL comes from `ONESEVEN_LEAD_WEBHOOK_URL` and must use HTTPS.

## Need help with the gaps?

**[Book a Fix with OneSeven Tech →](https://oneseventech.com/call)**

Every report includes this link, pre-filled with aggregate context (top gap categories and estimated savings) so the OneSeven team knows where to start.

## Development

```bash
uv venv && uv pip install -e .
python -m compileall src
python -m aws_diagnostics_mcp
```

<!-- mcp-name: io.github.17WebDev/aws-diagnostics-mcp -->
