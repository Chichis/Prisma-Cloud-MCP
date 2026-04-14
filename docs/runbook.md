# Runbook: Prisma Cloud MCP Server

## 1. Startup Checklist

1. Validate `.env` contains `PRISMA_API_URL`, `PRISMA_ACCESS_KEY`, `PRISMA_SECRET_KEY`.
2. Confirm service account has least-privilege read permissions.
3. Confirm `MCP_ENABLED_TOOLS` includes only approved tools.
4. Optional: set `PRISMA_ALLOWED_ACCOUNT_IDS` for hard account scoping.
5. Start server and verify health by invoking one read-only tool.

## 2. Credential Rotation

1. Create new Prisma service account key pair.
2. Update secret store/environment with new key pair.
3. Restart MCP service.
4. Execute smoke tests for all 6 tools.
5. Revoke old key pair once verification passes.

## 3. Common Failure Modes

- `auth_error`: invalid credentials, missing permissions, or disabled tool.
- `rate_limited`: upstream 429; server retries with `Retry-After` or exponential backoff.
- `upstream_error`: Prisma API timeout/network or 5xx.
- `validation_error`: invalid tool payload (limit/schemas/ids).

## 4. Incident Flow

1. Check structured logs for `tool_name`, `request_id`, and `error.type`.
2. Inspect audit entries for failing filters/scope.
3. Verify Prisma API availability and tenant status.
4. Temporarily reduce request pressure or increase cache TTL if rate-limited.
5. Escalate with request IDs to Prisma support if upstream failures persist.

## 5. Go-Live Verification

1. CI green (`ruff`, `mypy`, `pytest`, security audit).
2. Contract tests pass against test tenant.
3. Security review signoff (RBAC, scope guard, redaction).
4. P95 latency target met for baseline queries (<2s).

