from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from prisma_cloud_mcp.adapter import PrismaCloudClient, PrismaResponse
from prisma_cloud_mcp.errors import MCPError

# /search/config takes an RQL string, not query parameters. Anything listed here would be
# dropped on the floor, so it is refused instead of silently ignored.
_ASSET_FILTERS_UNSUPPORTED = ("cloud", "severity", "asset_types", "account_id")


def _compact(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if v is not None}


def _epoch_ms(value: datetime) -> int:
    return int(value.timestamp() * 1000)


def _time_range(filters: dict[str, Any]) -> dict[str, Any]:
    """Prisma ignores bare from/to query params — translate them into its own time model."""
    start = filters.pop("from", None)
    end = filters.pop("to", None)
    if start is None and end is None:
        return {"timeType": "to_now", "timeUnit": "epoch"}
    return {
        "timeType": "absolute",
        "startTime": _epoch_ms(start) if start is not None else 0,
        "endTime": (
            _epoch_ms(end)
            if end is not None
            else int(datetime.now(UTC).timestamp() * 1000)
        ),
    }


def _body_time_range(filters: dict[str, Any]) -> dict[str, Any]:
    """POST endpoints nest the same window in a timeRange object instead of query params."""
    window = _time_range(filters)
    if window["timeType"] == "to_now":
        return {"type": "to_now", "value": "epoch"}
    return {
        "type": "absolute",
        "value": {"startTime": window["startTime"], "endTime": window["endTime"]},
    }


# Tool input -> the filter names /v2/alert understands. All verified against a live tenant.
_ALERT_FILTERS = {
    "status": "alert.status",
    "severity": "policy.severity",
    "cloud": "cloud.type",
    "account_id": "cloud.accountId",
    "policy_id": "policy.id",
}


@dataclass(slots=True)
class AlertsService:
    client: PrismaCloudClient

    async def list(self, filters: dict[str, Any]) -> PrismaResponse:
        params = _compact(filters)
        limit = params.get("limit", 50)
        cursor = params.get("cursor")
        if cursor:
            return await self.client.request_endpoint(
                "alerts_list",
                json_body={"pageToken": cursor, "limit": limit},
            )
        return await self.client.request_endpoint(
            "alerts_list",
            json_body={
                "detailed": True,
                "limit": limit,
                "timeRange": _body_time_range(params),
                "filters": [
                    {"name": name, "operator": "=", "value": params[key]}
                    for key, name in _ALERT_FILTERS.items()
                    if key in params
                ],
            },
        )


@dataclass(slots=True)
class AssetsService:
    client: PrismaCloudClient

    async def search(self, filters: dict[str, Any]) -> PrismaResponse:
        params = _compact(filters)
        unsupported = sorted(key for key in _ASSET_FILTERS_UNSUPPORTED if key in params)
        if unsupported:
            raise MCPError(
                "validation_error",
                "assets_search runs an RQL config search; these filters cannot be applied",
                False,
                {"unsupported": unsupported, "hint": "express them inside the RQL query"},
            )

        limit = params.get("limit", 50)
        cursor = params.get("cursor")
        if cursor:
            return await self.client.request_endpoint(
                "assets_search_page",
                json_body={"pageToken": cursor, "limit": limit},
            )
        return await self.client.request_endpoint(
            "assets_search",
            json_body={
                "query": params["query"],
                "timeRange": _body_time_range(params),
                "limit": limit,
            },
        )


@dataclass(slots=True)
class ComplianceService:
    client: PrismaCloudClient

    async def summary(self, filters: dict[str, Any]) -> PrismaResponse:
        params = _compact(filters)
        params.update(_time_range(params))
        return await self.client.request_endpoint("compliance_summary", params=params)


# Compute pages by resource, but a UC needs one row per finding, so the cursor carries
# both offsets: "<resource index>:<finding index within that resource>".
_VULN_ENDPOINTS = {
    "container_image": "vulnerabilities_images",
    "host": "vulnerabilities_hosts",
}
# Bounds the work when a narrow filter matches nothing in the first resources scanned.
_MAX_RESOURCES_PER_CALL = 25


def _parse_vuln_cursor(cursor: Any) -> tuple[int, int]:
    if cursor is None:
        return 0, 0
    parts = str(cursor).split(":")
    if len(parts) != 2 or not all(part.isdigit() for part in parts):
        raise MCPError(
            "validation_error",
            "vulnerabilities cursor must look like '<resource>:<offset>'",
            False,
            {"cursor": str(cursor)},
        )
    return int(parts[0]), int(parts[1])


def _as_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _flatten_vulnerabilities(resource: dict[str, Any], resource_type: str) -> list[dict[str, Any]]:
    """One row per (resource, CVE, package) — the shape a finding store wants."""
    repo_tag = resource.get("repoTag") or {}
    name = repo_tag.get("repo") or resource.get("hostname") or resource.get("_id")
    cloud_metadata = resource.get("cloudMetadata") or {}

    rows: list[dict[str, Any]] = []
    for vulnerability in resource.get("vulnerabilities") or []:
        if not isinstance(vulnerability, dict):
            continue
        risk_factors = sorted((vulnerability.get("riskFactors") or {}).keys())
        status = str(vulnerability.get("status") or "")
        rows.append(
            {
                "resourceType": resource_type,
                "resourceId": resource.get("_id"),
                "resourceName": name,
                "collections": resource.get("collections") or [],
                "cloudAccountId": cloud_metadata.get("accountID"),
                "scanTime": resource.get("scanTime"),
                "firstScanTime": resource.get("firstScanTime"),
                "cve": vulnerability.get("cve"),
                "severity": vulnerability.get("severity"),
                "cvss": vulnerability.get("cvss"),
                "packageName": vulnerability.get("packageName"),
                "packageVersion": vulnerability.get("packageVersion"),
                "status": status,
                # UC-3 funnel stage 1.
                "fixAvailable": "Has fix" in risk_factors or status.startswith("fixed in"),
                "fixDate": vulnerability.get("fixDate"),
                # UC-3 funnel stage 2 — the runtime evidence the funnel filters on.
                "packageInUse": "Package in use" in risk_factors,
                "exploitAvailable": bool(vulnerability.get("exploit"))
                or any(factor.startswith("Exploit exists") for factor in risk_factors),
                "riskFactors": risk_factors,
                "discovered": vulnerability.get("discovered"),
                "link": vulnerability.get("link"),
            }
        )
    return rows


def _vulnerability_matches(row: dict[str, Any], filters: dict[str, Any]) -> bool:
    """Compute accepts cve/package as query params and ignores them, so filter here."""
    cve = filters.get("cve")
    if cve and str(row.get("cve") or "").upper() != str(cve).upper():
        return False

    package = filters.get("package")
    if package and str(package).lower() not in str(row.get("packageName") or "").lower():
        return False

    severity = filters.get("severity")
    if severity and row.get("severity") != severity:
        return False

    fix_available = filters.get("fix_available")
    if fix_available is not None and row.get("fixAvailable") is not fix_available:
        return False

    discovered = _as_datetime(row.get("discovered"))
    start, end = filters.get("from"), filters.get("to")
    if start is not None and (discovered is None or discovered < start):
        return False
    if end is not None and (discovered is None or discovered > end):
        return False
    return True


@dataclass(slots=True)
class VulnerabilityService:
    client: PrismaCloudClient

    async def list(self, filters: dict[str, Any]) -> PrismaResponse:
        params = _compact(filters)
        if "cloud" in params:
            raise MCPError(
                "validation_error",
                "Compute groups workloads by collection, not by cloud provider",
                False,
                {"unsupported": ["cloud"], "hint": "filter on the returned collections instead"},
            )

        limit = int(params.get("limit", 50))
        resource_type = params.get("resource_type") or "container_image"
        endpoint = _VULN_ENDPOINTS[resource_type]
        offset, skip = _parse_vuln_cursor(params.get("cursor"))

        rows: list[dict[str, Any]] = []
        scanned = 0
        exhausted = False
        while len(rows) < limit and scanned < _MAX_RESOURCES_PER_CALL:
            response = await self.client.request_endpoint(
                endpoint, params={"limit": 1, "offset": offset}
            )
            if not response.items:
                exhausted = True
                break

            matches = [
                row
                for row in _flatten_vulnerabilities(response.items[0], resource_type)
                if _vulnerability_matches(row, params)
            ]
            window = matches[skip : skip + (limit - len(rows))]
            rows.extend(window)
            skip += len(window)
            if skip >= len(matches):
                offset += 1
                skip = 0
                scanned += 1

        # ponytail: the final page can hand out a cursor whose next call comes back empty.
        # Cheaper than a Total-Count round trip; read the Total-Count header once a caller
        # needs an exact remaining count rather than just "is there more".
        return PrismaResponse(
            items=rows,
            next_cursor=None if exhausted else f"{offset}:{skip}",
            raw={},
        )


# /policy ignores query parameters entirely, so its filters are applied to the returned list.
_POLICY_FIELDS = {"policy_type": "policyType", "cloud": "cloudType", "severity": "severity"}


@dataclass(slots=True)
class PolicyService:
    client: PrismaCloudClient

    async def list(self, filters: dict[str, Any]) -> PrismaResponse:
        params = _compact(filters)
        limit = int(params.get("limit", 50))
        raw_cursor = str(params.get("cursor") or "0")
        if not raw_cursor.isdigit():
            raise MCPError(
                "validation_error",
                "policies cursor must be a numeric offset",
                False,
                {"cursor": raw_cursor},
            )
        offset = int(raw_cursor)

        # ponytail: refetches the full catalogue per page. Fine for ~3k policies that change
        # daily; switch to a cached catalogue if this ever gets called in a loop.
        response = await self.client.request_endpoint("policies_list", params={})
        items = response.items
        if params.get("enabled_only", True):
            items = [item for item in items if item.get("enabled", True)]
        for key, field in _POLICY_FIELDS.items():
            wanted = params.get(key)
            if wanted is not None:
                items = [item for item in items if item.get(field) == wanted]

        window = items[offset : offset + limit]
        has_more = offset + limit < len(items)
        return PrismaResponse(
            items=window,
            next_cursor=str(offset + limit) if has_more else None,
            raw=response.raw,
        )

    async def get(self, policy_id: str) -> PrismaResponse:
        return await self.client.request_endpoint(
            "policy_get",
            path_params={"policyId": policy_id},
            single_object=True,
        )
