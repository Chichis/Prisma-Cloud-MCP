# Technischer Blueprint: MCP-Server für PAN Prisma Cloud

## 1. Ziel und Nicht-Ziele

### Ziel
Ein produktionsreifer MCP-Server, der definierte Prisma-Cloud-Datenquellen als stabile, sichere und LLM-freundliche MCP-Tools bereitstellt.

### Nicht-Ziele (v1)
- Kein vollständiges Abbild aller Prisma-Cloud-Endpunkte.
- Keine generische Query-Engine ohne Guardrails.
- Keine schreibenden Aktionen ohne explizite Freigabe.

---

## 2. Architekturübersicht

```text
LLM Client
   |
   v
MCP Server (Transport + Tool Registry + Validation)
   |
   +--> Domain Services
   |      - AlertsService
   |      - AssetsService
   |      - ComplianceService
   |      - VulnerabilityService
   |
   +--> Prisma API Adapter
   |      - Auth (Access Key / Secret Key)
   |      - Retry / Backoff / Rate-Limit
   |      - Endpoint Mapping
   |
   +--> Security Layer
   |      - RBAC (tool-level)
   |      - Output Redaction
   |      - Tenant/Scope Enforcement
   |
   +--> Observability
          - Structured Logging
          - Metrics
          - Audit Events
```

---

## 3. MVP-Tools (v1)

1. `prisma_alerts_list`
2. `prisma_assets_search`
3. `prisma_compliance_summary`
4. `prisma_vulnerabilities_list`
5. `prisma_policies_list`
6. `prisma_policy_get`

Alle Tools sind in v1 read-only.

---

## 4. API-Mapping (Entwurf)

Hinweis: Endpunkte je nach Prisma-Cloud-Modul/Edition verifizieren und in `adapter/endpoints.ts` zentralisieren.

| MCP Tool | Prisma Domain | Erwarteter Upstream-Endpunkt (Platzhalter) |
|---|---|---|
| `prisma_alerts_list` | CSPM Alerts | `/v2/alert` oder äquivalent |
| `prisma_assets_search` | Asset Inventory | `/v2/inventory` oder äquivalent |
| `prisma_compliance_summary` | Compliance | `/compliance/posture` oder äquivalent |
| `prisma_vulnerabilities_list` | Vulnerability Mgmt | `/vulnerability/list` oder äquivalent |
| `prisma_policies_list` | Policy Mgmt | `/policy` |
| `prisma_policy_get` | Policy Mgmt | `/policy/{policyId}` |

Abnahmekriterium: Pro Tool mindestens ein bestätigter API-Call gegen Test-Tenant.

---

## 5. MCP Tool Contract

## 5.1 Gemeinsame Eingabefelder

Alle List-/Search-Tools unterstützen:
- `from` (ISO-8601 UTC)
- `to` (ISO-8601 UTC)
- `limit` (Default 50, Max 200)
- `cursor` (optional)
- `cloud` (`aws` | `azure` | `gcp` | `alibaba_cloud` | `oci`)
- `severity` (`low` | `medium` | `high` | `critical`)

## 5.2 Gemeinsame Ausgabehülle

```json
{
  "items": [],
  "page": {
    "next_cursor": "string|null",
    "returned": 0,
    "limit": 50
  },
  "meta": {
    "request_id": "uuid",
    "source": "prisma-cloud",
    "cached": false,
    "duration_ms": 123
  }
}
```

## 5.3 Tool-Schemas (JSON Schema, Entwurf)

### `prisma_alerts_list` input schema

```json
{
  "type": "object",
  "properties": {
    "from": { "type": "string", "format": "date-time" },
    "to": { "type": "string", "format": "date-time" },
    "status": { "type": "string", "enum": ["open", "resolved", "dismissed"] },
    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "cloud": { "type": "string", "enum": ["aws", "azure", "gcp", "alibaba_cloud", "oci"] },
    "account_id": { "type": "string", "minLength": 1 },
    "policy_id": { "type": "string", "minLength": 1 },
    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 },
    "cursor": { "type": "string" }
  },
  "additionalProperties": false
}
```

### `prisma_assets_search` input schema

```json
{
  "type": "object",
  "properties": {
    "query": { "type": "string", "minLength": 2 },
    "asset_types": {
      "type": "array",
      "items": {
        "type": "string",
        "enum": ["vm", "container", "kubernetes", "iam", "storage", "database", "serverless", "network"]
      },
      "minItems": 1
    },
    "cloud": { "type": "string", "enum": ["aws", "azure", "gcp", "alibaba_cloud", "oci"] },
    "account_id": { "type": "string" },
    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 },
    "cursor": { "type": "string" }
  },
  "required": ["query"],
  "additionalProperties": false
}
```

### `prisma_compliance_summary` input schema

```json
{
  "type": "object",
  "properties": {
    "framework": {
      "type": "string",
      "enum": ["cis", "nist", "pci_dss", "iso_27001", "soc2", "custom"]
    },
    "cloud": { "type": "string", "enum": ["aws", "azure", "gcp", "alibaba_cloud", "oci"] },
    "account_id": { "type": "string" },
    "from": { "type": "string", "format": "date-time" },
    "to": { "type": "string", "format": "date-time" }
  },
  "additionalProperties": false
}
```

### `prisma_vulnerabilities_list` input schema

```json
{
  "type": "object",
  "properties": {
    "resource_type": { "type": "string", "enum": ["host", "container_image", "container_runtime"] },
    "fix_available": { "type": "boolean" },
    "package": { "type": "string" },
    "cve": { "type": "string", "pattern": "^CVE-[0-9]{4}-[0-9]{4,}$" },
    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 },
    "cursor": { "type": "string" }
  },
  "additionalProperties": false
}
```

### `prisma_policies_list` input schema

```json
{
  "type": "object",
  "properties": {
    "policy_type": { "type": "string", "enum": ["config", "network", "iam", "runtime", "vulnerability"] },
    "enabled_only": { "type": "boolean", "default": true },
    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 },
    "cursor": { "type": "string" }
  },
  "additionalProperties": false
}
```

### `prisma_policy_get` input schema

```json
{
  "type": "object",
  "properties": {
    "policy_id": { "type": "string", "minLength": 1 }
  },
  "required": ["policy_id"],
  "additionalProperties": false
}
```

---

## 6. Fehlervertrag (Error Contract)

Standardisiertes Fehlerobjekt für alle Tools:

```json
{
  "error": {
    "type": "auth_error",
    "message": "Authentication failed for Prisma Cloud API",
    "retryable": false,
    "details": {
      "request_id": "uuid",
      "upstream_status": 401
    }
  }
}
```

### Fehlerklassen
- `validation_error` -> Eingaben ungültig (HTTP 400 lokal)
- `auth_error` -> AuthN/AuthZ Probleme (401/403 upstream)
- `rate_limited` -> API-Limit erreicht (429)
- `upstream_error` -> 5xx, Timeout, Gateway-Probleme
- `not_found` -> Objekt nicht vorhanden
- `internal_error` -> Unerwarteter Serverfehler

### Retry-Strategie
- Nur bei `rate_limited` und transienten `upstream_error`.
- Exponential Backoff: `250ms -> 500ms -> 1000ms -> 2000ms`, max 4 Versuche.
- `Retry-After` Header priorisieren.

---

## 7. Sicherheitsdesign

1. **Auth**
   - Credentials über Env (`PRISMA_ACCESS_KEY`, `PRISMA_SECRET_KEY`, `PRISMA_API_URL`).
   - Startup-Validation: Server startet nicht ohne gültige Pflichtvariablen.

2. **RBAC (Tool-Level)**
   - Konfigurierbare Allowlist pro Tool (`MCP_ENABLED_TOOLS`).
   - Optional Rollenprofil: `readonly`, `secops`, `admin`.

3. **Output-Redaction**
   - Redaktionsregeln für Felder wie `secret`, `token`, `accessKey`, interne IDs.
   - Rekursive Redaction vor Tool-Response.

4. **Mandanten-/Scope-Schutz**
   - Optionales Enforce von erlaubten Accounts (`PRISMA_ALLOWED_ACCOUNT_IDS`).
   - Requests außerhalb Scope mit `auth_error` abbrechen.

5. **Audit**
   - Jede Tool-Ausführung: `timestamp`, `tool_name`, `caller`, `filters`, `result_count`, `duration_ms`, `status`.

---

## 8. Observability

## 8.1 Logs
- JSON-Logs mit Korrelation (`request_id`, `tool_name`).
- Keine Secrets im Log.

## 8.2 Metriken
- `mcp_requests_total{tool,status}`
- `mcp_request_duration_ms{tool}`
- `mcp_upstream_requests_total{endpoint,status}`
- `mcp_cache_hits_total{tool}`
- `mcp_rate_limit_events_total`

## 8.3 Tracing (optional v1.1)
- OpenTelemetry Spans für Tool-Request und Upstream-Calls.

---

## 9. Caching und Performance

1. In-Memory TTL Cache (v1): 30-120 Sekunden für teure List-Queries.
2. Cache-Key aus Toolname + normalisierten Filtern.
3. Kein Caching für personenbezogene oder sehr volatile Detaildaten.
4. Harte Tool-Timeouts: 10s default, 20s max.

---

## 10. Empfohlene Projektstruktur

```text
.
├─ src/
│  ├─ index.ts
│  ├─ config/
│  │  ├─ env.ts
│  │  └─ rbac.ts
│  ├─ mcp/
│  │  ├─ server.ts
│  │  ├─ toolRegistry.ts
│  │  └─ schemas/
│  │     ├─ common.ts
│  │     ├─ alerts.schema.ts
│  │     ├─ assets.schema.ts
│  │     ├─ compliance.schema.ts
│  │     ├─ vulnerabilities.schema.ts
│  │     └─ policies.schema.ts
│  ├─ adapter/
│  │  ├─ prismaClient.ts
│  │  ├─ endpoints.ts
│  │  ├─ auth.ts
│  │  └─ errors.ts
│  ├─ domain/
│  │  ├─ alertsService.ts
│  │  ├─ assetsService.ts
│  │  ├─ complianceService.ts
│  │  ├─ vulnerabilityService.ts
│  │  └─ policyService.ts
│  ├─ security/
│  │  ├─ redaction.ts
│  │  └─ scopeGuard.ts
│  └─ observability/
│     ├─ logger.ts
│     ├─ metrics.ts
│     └─ audit.ts
├─ test/
│  ├─ unit/
│  ├─ integration/
│  └─ contract/
├─ docs/
│  ├─ technical-blueprint.md
│  ├─ api-mapping.md
│  └─ runbook.md
├─ .env.example
├─ package.json
├─ tsconfig.json
└─ README.md
```

---

## 11. CI/CD Checks (Mindeststandard)

Pipeline-Stufen:
1. `lint`
2. `typecheck`
3. `test:unit`
4. `test:integration` (mit Mock oder Test-Tenant-Flag)
5. `test:contract`
6. `security:deps` (Dependency Audit)
7. Build-Artefakt

### Beispiel (GitHub Actions, Entwurf)

```yaml
name: ci
on:
  push:
  pull_request:

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm ci
      - run: npm run lint
      - run: npm run typecheck
      - run: npm run test:unit
      - run: npm run test:integration -- --runInBand
      - run: npm run test:contract
      - run: npm audit --audit-level=high
```

---

## 12. Teststrategie

1. **Unit-Tests**
   - Schema-Validierung
   - Retry/Backoff-Logik
   - Redaction-Filter
   - Scope-Guard

2. **Integration-Tests**
   - End-to-End Tool-Aufruf mit gemockter Prisma API
   - Fehler-Mapping (`429`, `401`, `5xx`)

3. **Contract-Tests**
   - Gegen echten Test-Tenant (nur Read-Endpoints)
   - Verifikation, dass Response-Mapping stabil bleibt

4. **Nicht-funktionale Tests**
   - Lasttest auf `alerts.list` und `assets.search`
   - Latenz-SLO: P95 < 2s bei Standard-Filterset

---

## 13. Betriebsparameter (Konfig-Entwurf)

```env
PRISMA_API_URL=https://api.prismacloud.io
PRISMA_ACCESS_KEY=
PRISMA_SECRET_KEY=

MCP_ENABLED_TOOLS=prisma_alerts_list,prisma_assets_search,prisma_compliance_summary,prisma_vulnerabilities_list,prisma_policies_list,prisma_policy_get
MCP_DEFAULT_LIMIT=50
MCP_MAX_LIMIT=200
MCP_TIMEOUT_MS=10000
MCP_CACHE_TTL_SECONDS=60

PRISMA_ALLOWED_ACCOUNT_IDS=
LOG_LEVEL=info
```

---

## 14. Delivery-Plan (4 Wochen)

## Woche 1
- Grundgerüst, Konfig, Prisma Client, Healthcheck
- `prisma_alerts_list`, `prisma_assets_search`
- Unit-Tests für Adapter und Schemas

## Woche 2
- `prisma_compliance_summary`, `prisma_vulnerabilities_list`, Policies
- Caching, Pagination, Error Contract final

## Woche 3
- RBAC, Redaction, Scope Guard, Audit Events
- Integrations- und Contract-Tests

## Woche 4
- Härtung, Performance, Runbook, Go-Live Checkliste
- Staging-Abnahme und Produktionsfreigabe

---

## 15. Definition of Done (DoD)

1. Alle 6 MVP-Tools lauffähig und dokumentiert.
2. Einheitlicher Input/Output/Error Contract implementiert.
3. CI grün inkl. Unit/Integration/Contract.
4. Security-Review abgeschlossen (Secrets, RBAC, Redaction).
5. Runbook + Oncall-Hinweise vorhanden.
6. Staging-Signoff durch SecOps/Plattformteam.

---

## 16. Unmittelbare nächste Umsetzungsschritte

1. Endpunktliste gegen eure Prisma-Edition verifizieren.
2. `src/mcp/schemas/*` und `src/adapter/endpoints.ts` anlegen.
3. Zwei Tools (`alerts`, `assets`) Ende-zu-Ende implementieren.
4. Contract-Test gegen Test-Tenant aufsetzen.
5. Runbook mit Rotations-/Incident-Flow ergänzen.

