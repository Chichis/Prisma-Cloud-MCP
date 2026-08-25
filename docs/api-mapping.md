# API Mapping (Prisma Cloud -> MCP Tools)

This file defines the endpoint map used by the adapter. Validate these endpoints against your Prisma Cloud edition before production rollout.

## Active configuration model

- `PRISMA_ENDPOINT_OVERRIDES_JSON=<json object>`

The endpoint map can be overridden per key without code changes.

| MCP Tool | Adapter Key | HTTP | Endpoint Template | Notes |
|---|---|---|---|---|
| `prisma_alerts_list` | `alerts_list` | POST | `/v2/alert` | Structured `filters[]` body; `pageToken` for paging |
| `prisma_assets_search` | `assets_search` | POST | `/search/config` | RQL config search; `query` must start with `config from` |
| `prisma_assets_search` (paging) | `assets_search_page` | POST | `/search/config/page` | Consumes `nextPageToken` as cursor |
| `prisma_compliance_summary` | `compliance_summary` | GET | `/compliance/posture` | Compliance posture summary |
| `prisma_vulnerabilities_list` | `vulnerabilities_images` | GET | `/api/v1/images` | **Compute console**, flattened to one row per finding |
| `prisma_vulnerabilities_list` (hosts) | `vulnerabilities_hosts` | GET | `/api/v1/hosts` | **Compute console**, used when `resource_type=host` |
| `prisma_policies_list` | `policies_list` | GET | `/policy` | Policy list |
| `prisma_policy_get` | `policy_get` | GET | `/policy/{policyId}` | Policy details by id |

### Override example

```json
{
  "alerts_list": { "method": "POST", "path": "/v2/alert" },
  "assets_search": { "method": "POST", "path": "/v2/inventory/search" }
}
```

## Verified against a live EU tenant (2026-08-25)

- `PRISMA_API_URL` is **region specific**. Keys from one stack return `401 invalid_credentials`
  on every other stack, which reads like bad credentials rather than a wrong host.
- `/v2/alert` answers `400` on GET unless `detailed=true` is sent, and **silently ignores**
  `filters` query params. Only the POST body filters, so the adapter uses POST.
- `/compliance/posture` answers `400` without a time range (`timeType`/`timeUnit`).
- `/policy` returns a bare JSON array and ignores every query parameter, so `limit`,
  `enabled_only` and the type/cloud/severity filters are applied client-side.
- `/policy/{policyId}` returns a single object, not a list.
- CWPP has no CSPM endpoint. The adapter discovers the tenant's Compute console from
  `twistlockUrl` in `/meta_info`, logs in separately via `POST /api/v1/authenticate` and
  authorises with `Authorization: Bearer` instead of `x-redlock-auth`.
- Compute accepts `cve` and other filter query params on `/api/v1/images` and **ignores them**
  (a nonexistent CVE returns the full inventory), so those filters are applied to the
  flattened rows instead.
- Compute pages by resource (`limit`/`offset`) while a finding store wants one row per CVE.
  The cursor therefore carries both positions as `"<resource>:<offset>"`.
- Containers carry no vulnerability data, so `resource_type` offers only `host` and
  `container_image`.
- Both planes issue short-lived tokens. A `401` triggers exactly one re-login and retry.

## UC-3 funnel coverage (measured, 6476 findings sampled)

| Funnel stage | Field | Source |
|---|---|---|
| 1 `fixAvailable` | `fixAvailable` | risk factor `Has fix` or a `fixed in ...` status |
| 2 `packageInUse` | `packageInUse` | risk factor `Package in use` — present on 42% of the sample |
| 4 exploitability | `exploitAvailable` | risk factor `Exploit exists*`; KEV/EPSS still need a TI feed |
| 5 blast radius | `riskFactors` | raw list passed through, not interpreted |

## Validation Checklist

1. Confirm endpoint paths against tenant edition and module licensing.
2. Confirm required params, auth header format, and pagination shape.
3. Confirm whether list endpoints require POST instead of GET in your environment.
4. Record tested request/response examples in internal runbook.
5. Persist final profile/overrides in secret management, not in repo.
