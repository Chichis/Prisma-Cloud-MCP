# Benutzerdokumentation: Prisma Cloud MCP Server

Diese Dokumentation beschreibt den praktischen Einsatz des MCP-Servers für die PAN Prisma Cloud API aus Anwendersicht.

## 1. Überblick

Der Prisma Cloud MCP Server stellt Prisma-Cloud-Daten als MCP-Tools bereit, damit LLM-Clients strukturierte Security-Abfragen sicher und reproduzierbar ausführen können.

### Hauptmerkmale

- 6 Read-only Tools (keine schreibenden Aktionen in v1)
- Einheitlicher Ein-/Ausgabe- und Fehlervertrag
- Retry/Backoff und Rate-Limit-Handling
- Tool-Allowlist, Scope-Guard, Response-Redaction
- Health-Endpunkte für Betrieb in Docker/Kubernetes
- Endpoint-Profile und tenant-spezifische Overrides

## 2. Voraussetzungen

- Python `>= 3.11`
- Prisma Cloud Service Account (Least Privilege)
- Zugriff auf Prisma Cloud API-Endpunkt
- Optional: Docker, Kubernetes, External Secrets Operator (ESO)

## 3. Installation und Start

## 3.1 Lokal (empfohlen für Entwicklung)

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env
python -m prisma_cloud_mcp.main
```

Hinweis: Unter Windows kann die Aktivierung z. B. über `.\.venv\Scripts\Activate.ps1` erfolgen.

## 3.2 Docker

```bash
docker build -t prisma-cloud-mcp:local .
docker run --rm -p 8080:8080 --env-file .env prisma-cloud-mcp:local
```

## 3.3 Kubernetes

1. Secret bereitstellen (`prisma-cloud-mcp-secrets`) oder per ESO erzeugen.
2. Deployment anwenden:

```bash
kubectl apply -f deploy/k8s/prisma-cloud-mcp.yaml
```

3. Optional ESO:

```bash
kubectl apply -f deploy/k8s/external-secrets-prisma-cloud-mcp.yaml
```

## 4. Konfiguration

Die Konfiguration erfolgt über Umgebungsvariablen.

### Pflichtvariablen

- `PRISMA_API_URL`
- `PRISMA_ACCESS_KEY`
- `PRISMA_SECRET_KEY`

### Wichtige optionale Variablen

- `MCP_ENABLED_TOOLS`  
  Kommagetrennte Tool-Allowlist. Standard: alle 6 Tools.
- `MCP_DEFAULT_LIMIT`  
  Standard-Limit für List/Search-Tools. Standard: `50`.
- `MCP_MAX_LIMIT`  
  Hartes Max-Limit. Standard: `200`.
- `MCP_TIMEOUT_MS`  
  HTTP-Timeout gegen Prisma API. Standard: `10000`.
- `MCP_CACHE_TTL_SECONDS`  
  TTL für Cache-Einträge. Standard: `60`.
- `PRISMA_ALLOWED_ACCOUNT_IDS`  
  Optionale, kommagetrennte Account-Scope-Restriktion.
- `LOG_LEVEL`  
  Standard: `INFO`.

### Endpoint-Mapping (Tenant/Edition-spezifisch)

- `PRISMA_ENDPOINT_PROFILE` (`default` oder `legacy`)
- `PRISMA_ENDPOINT_OVERRIDES_JSON` (JSON-Objekt für per-Key Overrides)

Beispiel:

```json
{
  "alerts_list": { "method": "POST", "path": "/v2/alert" },
  "assets_search": { "method": "POST", "path": "/v2/inventory/search" }
}
```

### Health-Konfiguration

- `HEALTHCHECK_HOST` (Standard: `0.0.0.0`)
- `HEALTHCHECK_PORT` (Standard: `8080`)

## 5. Health- und Betriebsendpunkte

Der Service stellt folgende HTTP-Endpunkte bereit:

- `GET /healthz/live`  
  Liefert Liveness-Status.
- `GET /healthz/ready`  
  Liefert Readiness-Status inkl. aktivem Endpoint-Profil und Tool-Liste.

Beispiel:

```bash
curl http://localhost:8080/healthz/live
curl http://localhost:8080/healthz/ready
```

## 6. Tool-Referenz

Alle Tools sind read-only.

## 6.1 Gemeinsame Filter (List/Search)

Diese Felder werden je nach Tool unterstützt:

- `from` (ISO-8601 DateTime)
- `to` (ISO-8601 DateTime)
- `limit` (`1..MCP_MAX_LIMIT`)
- `cursor` (Pagination)
- `cloud` (`aws|azure|gcp|alibaba_cloud|oci`)
- `severity` (`low|medium|high|critical`)

## 6.2 Einheitliche Response-Struktur

```json
{
  "items": [],
  "page": {
    "next_cursor": null,
    "returned": 0,
    "limit": 50
  },
  "meta": {
    "request_id": "uuid",
    "source": "prisma-cloud",
    "cached": false,
    "duration_ms": 17.3
  }
}
```

## 6.3 Fehlervertrag

```json
{
  "error": {
    "type": "validation_error",
    "message": "Invalid tool input",
    "retryable": false,
    "details": {
      "reason": "..."
    }
  }
}
```

Fehlertypen:

- `validation_error`
- `auth_error`
- `rate_limited`
- `upstream_error`
- `not_found`
- `internal_error`

## 6.4 Einzelne Tools

### `prisma_alerts_list`

Zweck: Alerts nach Status/Schweregrad/Zeitraum/Account auflisten.

Wichtige Felder:

- `status`: `open|resolved|dismissed`
- `account_id`
- `policy_id`

Beispiel:

```json
{
  "from": "2026-04-01T00:00:00Z",
  "to": "2026-04-14T23:59:59Z",
  "severity": "high",
  "status": "open",
  "limit": 50
}
```

### `prisma_assets_search`

Zweck: Asset-Suche über Inventory-Daten.

Wichtige Felder:

- `query` (Pflicht, mindestens 2 Zeichen)
- `asset_types` (`vm|container|kubernetes|iam|storage|database|serverless|network`)
- `account_id`

Beispiel:

```json
{
  "query": "prod-cluster",
  "asset_types": ["kubernetes"],
  "cloud": "aws",
  "limit": 25
}
```

### `prisma_compliance_summary`

Zweck: Zusammenfassung der Compliance-Lage.

Wichtige Felder:

- `framework`: `cis|nist|pci_dss|iso_27001|soc2|custom`
- `account_id`
- `from`, `to`

### `prisma_vulnerabilities_list`

Zweck: Schwachstellen nach Resource-Typ, CVE, Severity etc.

Wichtige Felder:

- `resource_type`: `host|container_image|container_runtime`
- `fix_available` (bool)
- `package`
- `cve` (Format `CVE-YYYY-NNNN...`)

### `prisma_policies_list`

Zweck: Policies filtern und auflisten.

Wichtige Felder:

- `policy_type`: `config|network|iam|runtime|vulnerability`
- `enabled_only` (Standard: `true`)

### `prisma_policy_get`

Zweck: Policy-Details für eine konkrete `policy_id`.

Pflichtfeld:

- `policy_id`

Beispiel:

```json
{
  "policy_id": "policy-12345"
}
```

## 7. Sicherheit

## 7.1 Tool-Allowlist

Nur in `MCP_ENABLED_TOOLS` freigegebene Tools sind nutzbar. Nicht erlaubte Tools liefern `auth_error`.

## 7.2 Scope Guard

Wenn `PRISMA_ALLOWED_ACCOUNT_IDS` gesetzt ist, sind nur diese Accounts zugelassen.

## 7.3 Redaction

Sensitive Felder (z. B. `token`, `secret`, `accessKey`) werden in Responses maskiert.

## 8. Caching, Pagination, Limits

- Cursor-basierte Pagination über `cursor` und `page.next_cursor`
- Cache abhängig von Tool und normalisierten Filtern
- `meta.cached=true` zeigt Cache-Treffer
- Harte Limit-Prüfung serverseitig

## 9. Logging, Metriken, Audit

- Strukturierte JSON-Logs
- Basis-Metriken in Prozesszustand (Requests, Dauer, Rate-Limits, Cache-Hits)
- Audit-Events je Tool-Ausführung (Status, Filter, Dauer, Ergebnismenge)

## 10. CI/CD und Live-Contract-Tests

## 10.1 Standard-CI

Die CI führt Lint, Typecheck und Tests aus.

## 10.2 Live-Contract-Job

Der Job `contract-live` läuft nur, wenn folgende GitHub-Secrets gesetzt sind:

- `PRISMA_API_URL`
- `PRISMA_ACCESS_KEY`
- `PRISMA_SECRET_KEY`

Zusätzlich wird `PRISMA_CONTRACT_TESTS=1` gesetzt, damit Live-Tests aktiv werden.

## 11. Kubernetes und External Secrets Operator

Das Deployment erwartet ein Secret `prisma-cloud-mcp-secrets`.

Bereitstellungsoptionen:

1. Manuell per Kubernetes Secret
2. Automatisch per ExternalSecret

Das mitgelieferte ESO-Beispiel erzeugt das Ziel-Secret mit:

- `PRISMA_API_URL`
- `PRISMA_ACCESS_KEY`
- `PRISMA_SECRET_KEY`
- optional `PRISMA_ENDPOINT_PROFILE`

## 12. Fehlerbehebung

## 12.1 `auth_error`

Prüfen:

- Credentials gültig?
- Berechtigungen des Service Accounts ausreichend?
- Tool in `MCP_ENABLED_TOOLS` freigegeben?

## 12.2 `validation_error`

Prüfen:

- Datumsformate (`from`, `to`) korrekt?
- `limit` innerhalb erlaubter Grenzen?
- Pflichtfelder wie `query` oder `policy_id` gesetzt?

## 12.3 `rate_limited`

Server nutzt Backoff + `Retry-After`. Zusätzlich:

- Request-Rate reduzieren
- Caching erhöhen (`MCP_CACHE_TTL_SECONDS`)

## 12.4 `upstream_error`

Prüfen:

- Prisma API erreichbar?
- Netzwerk/Proxy/Firewall korrekt?
- Tenant-spezifische Endpoint-Overrides erforderlich?

## 13. Empfohlene Betriebspraktiken

1. Service Account strikt read-only halten.
2. Endpoint-Mapping in Staging vor Production verifizieren.
3. Readiness-Probe als Gate für Traffic nutzen.
4. Secrets regelmäßig rotieren.
5. Live-Contract-Tests regelmäßig gegen Test-Tenant ausführen.

## 14. Weiterführende Dokumente

- [Technischer Blueprint](./technical-blueprint.md)
- [API-Mapping](./api-mapping.md)
- [Runbook](./runbook.md)

