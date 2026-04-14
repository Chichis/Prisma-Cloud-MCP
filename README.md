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

## Quickstart

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
python -m prisma_cloud_mcp.main
```

## Environment Variables

See `.env.example` for complete defaults and required values.

## Quality Gates

```bash
ruff check .
mypy src
pytest
```

## Documentation

- Blueprint: `docs/technical-blueprint.md`
- API mapping: `docs/api-mapping.md`
- Runbook: `docs/runbook.md`

