# API Mapping (Prisma Cloud -> MCP Tools)

This file defines the endpoint map used by the adapter. Validate these endpoints against your Prisma Cloud edition before production rollout.

## Active configuration model

- `PRISMA_ENDPOINT_PROFILE=default|legacy`
- `PRISMA_ENDPOINT_OVERRIDES_JSON=<json object>`

The effective endpoint map is profile-based and can be overridden per endpoint key without code changes.

| MCP Tool | Adapter Key | HTTP | Endpoint Template | Notes |
|---|---|---|---|---|
| `prisma_alerts_list` | `alerts_list` | GET | `/v2/alert` | Alerts list endpoint |
| `prisma_assets_search` | `assets_search` | GET | `/v2/inventory` | Asset inventory lookup |
| `prisma_compliance_summary` | `compliance_summary` | GET | `/compliance/posture` | Compliance posture summary |
| `prisma_vulnerabilities_list` | `vulnerabilities_list` | GET | `/vulnerability/list` | Vulnerability listing |
| `prisma_policies_list` | `policies_list` | GET | `/policy` | Policy list |
| `prisma_policy_get` | `policy_get` | GET | `/policy/{policyId}` | Policy details by id |

### Legacy profile

| MCP Tool | Adapter Key | HTTP | Endpoint Template |
|---|---|---|---|
| `prisma_alerts_list` | `alerts_list` | GET | `/v2/alerts` |
| `prisma_assets_search` | `assets_search` | GET | `/v2/inventory` |
| `prisma_compliance_summary` | `compliance_summary` | GET | `/compliance/posture` |
| `prisma_vulnerabilities_list` | `vulnerabilities_list` | GET | `/vulnerabilities/list` |
| `prisma_policies_list` | `policies_list` | GET | `/policies` |
| `prisma_policy_get` | `policy_get` | GET | `/policy/{policyId}` |

### Override example

```json
{
  "alerts_list": { "method": "POST", "path": "/v2/alert" },
  "assets_search": { "method": "POST", "path": "/v2/inventory/search" }
}
```

## Validation Checklist

1. Confirm endpoint paths against tenant edition and module licensing.
2. Confirm required params, auth header format, and pagination shape.
3. Confirm whether list endpoints require POST instead of GET in your environment.
4. Record tested request/response examples in internal runbook.
5. Persist final profile/overrides in secret management, not in repo.
