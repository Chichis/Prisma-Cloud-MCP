# Runbook: Prisma Cloud MCP Server

## 1. Startup Checklist

1. Validate `.env` contains `PRISMA_API_URL`, `PRISMA_ACCESS_KEY`, `PRISMA_SECRET_KEY`.
2. Validate endpoint routing configuration: `PRISMA_ENDPOINT_PROFILE` and optional overrides.
3. Confirm service account has least-privilege read permissions.
4. Confirm `MCP_ENABLED_TOOLS` includes only approved tools.
5. Optional: set `PRISMA_ALLOWED_ACCOUNT_IDS` for hard account scoping.
6. Start server and verify health endpoints:
   - `GET /healthz/live`
   - `GET /healthz/ready`
7. Verify one read-only tool call end-to-end.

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

## 6. CI Live Contract Secrets

Configure repository secrets:
- `PRISMA_API_URL`
- `PRISMA_ACCESS_KEY`
- `PRISMA_SECRET_KEY`

The `contract-live` CI job only runs when all three are present.

## 7. Kubernetes Probes

Use `deploy/k8s/prisma-cloud-mcp.yaml` and ensure:
- `HEALTHCHECK_HOST=0.0.0.0`
- `HEALTHCHECK_PORT=8080`
- Readiness probe path `/healthz/ready`
- Liveness probe path `/healthz/live`

## 8. External Secrets Operator (ESO)

If your cluster uses ESO, apply `deploy/k8s/external-secrets-prisma-cloud-mcp.yaml`.

Expected flow:
1. `SecretStore` or `ClusterSecretStore` exists (example name: `platform-secret-store`).
2. `ExternalSecret` creates/refreshes target secret `prisma-cloud-mcp-secrets`.
3. Deployment consumes that secret via `envFrom.secretRef`.

Fields to provide in remote secret backend:
- `api_url`
- `access_key`
- `secret_key`
- optional `endpoint_profile`
