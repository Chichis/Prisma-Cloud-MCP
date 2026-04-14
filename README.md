# Prisma Cloud MCP Server

Production-ready MCP server for Palo Alto Networks Prisma Cloud API (read-only v1).

## Features

- 6 read-only MCP tools:
  - `prisma_alerts_list`
  - `prisma_assets_search`
  - `prisma_compliance_summary`
  - `prisma_vulnerabilities_list`
  - `prisma_policies_list`
  - `prisma_policy_get`
- Unified input/output/error contracts
- Retry/backoff and rate-limit handling
- Tool-level RBAC allowlist, optional account scope guard, output redaction
- Structured logging, basic metrics, and audit event capture
- Health probes: `GET /healthz/live` and `GET /healthz/ready`
- Endpoint profile + override support for tenant-specific Prisma API path differences

## Quickstart

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
python -m prisma_cloud_mcp.main
```

The health server listens on `HEALTHCHECK_HOST:HEALTHCHECK_PORT` (default `0.0.0.0:8080`).

## Environment Variables

See `.env.example` for complete defaults and required values.

## Quality Gates

```bash
ruff check .
mypy src
pytest
```

## Documentation

- User guide: `docs/user-guide.md`
- Blueprint: `docs/technical-blueprint.md`
- API mapping: `docs/api-mapping.md`
- Runbook: `docs/runbook.md`
- Kubernetes deployment example: `deploy/k8s/prisma-cloud-mcp.yaml`
- External Secrets Operator example: `deploy/k8s/external-secrets-prisma-cloud-mcp.yaml`

## Kubernetes Secrets

The deployment expects a Kubernetes Secret named `prisma-cloud-mcp-secrets`.

You can provide it in two ways:
1. Manually create/manage the Secret in your namespace.
2. Use External Secrets Operator and apply `deploy/k8s/external-secrets-prisma-cloud-mcp.yaml`.
