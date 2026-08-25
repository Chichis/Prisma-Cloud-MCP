"""Contract tests against a real tenant.

Every assertion here guards a behaviour that a mock cannot see: Prisma accepts a number of
parameters, answers 200 and ignores them. Unit tests stayed green while five of six tools were
broken, so these run against the live API and are opt-in via PRISMA_CONTRACT_TESTS.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from typing import Any

import pytest

from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.server import PrismaCloudMCPServer

RQL = 'config from cloud.resource where cloud.type = "azure"'


def _live_enabled() -> bool:
    required = ["PRISMA_API_URL", "PRISMA_ACCESS_KEY", "PRISMA_SECRET_KEY", "PRISMA_CONTRACT_TESTS"]
    return all(os.getenv(key) for key in required)


pytestmark = pytest.mark.skipif(
    not _live_enabled(), reason="Live Prisma contract tests are disabled"
)


@pytest.fixture
async def server() -> AsyncIterator[PrismaCloudMCPServer]:
    instance = PrismaCloudMCPServer(Settings())
    yield instance
    await instance.close()


def _items(result: dict[str, Any]) -> list[dict[str, Any]]:
    assert "error" not in result, f"tool returned an error: {result.get('error')}"
    assert {"items", "page", "meta"} <= result.keys()
    return result["items"]


def _severity(alert: dict[str, Any]) -> str | None:
    severity = (alert.get("policy") or {}).get("severity")
    return str(severity) if severity is not None else None


# --------------------------------------------------------------------------- alerts


async def test_alert_status_filter_actually_narrows(server: PrismaCloudMCPServer) -> None:
    """GET /v2/alert accepts `filters` and ignores them; only the POST body filters."""
    everything = _items(await server.prisma_alerts_list({"limit": 200}))
    if not everything:
        pytest.skip("tenant has no alerts")

    open_alerts = _items(await server.prisma_alerts_list({"limit": 200, "status": "open"}))
    assert {alert["status"] for alert in open_alerts} <= {"open"}
    assert len(open_alerts) <= len(everything)

    # If the tenant holds more than one status, an ignored filter is indistinguishable from
    # a working one unless the filtered set is strictly smaller.
    if len({alert["status"] for alert in everything}) > 1:
        assert len(open_alerts) < len(everything)


async def test_alert_severity_filter_actually_narrows(server: PrismaCloudMCPServer) -> None:
    everything = _items(await server.prisma_alerts_list({"limit": 200}))
    severities = {_severity(alert) for alert in everything} - {None}
    if len(severities) < 2:
        pytest.skip("tenant has fewer than two alert severities")

    wanted = sorted(severities)[0]
    filtered = _items(await server.prisma_alerts_list({"limit": 200, "severity": wanted}))
    assert {_severity(alert) for alert in filtered} <= {wanted}
    assert len(filtered) < len(everything)


async def test_alerts_carry_the_fields_a_finding_store_needs(
    server: PrismaCloudMCPServer,
) -> None:
    """Without detailed=true the API answers 400; without it there is no resource block."""
    alerts = _items(await server.prisma_alerts_list({"limit": 1}))
    if not alerts:
        pytest.skip("tenant has no alerts")

    alert = alerts[0]
    assert {"id", "status", "firstSeen", "lastSeen", "policy", "resource"} <= alert.keys()
    assert {"rrn", "cloudType"} <= alert["resource"].keys()
    assert "severity" in alert["policy"]


async def test_alerts_paging_advances(server: PrismaCloudMCPServer) -> None:
    first = await server.prisma_alerts_list({"limit": 1})
    if not _items(first) or not first["page"]["next_cursor"]:
        pytest.skip("tenant has too few alerts to page")

    second = await server.prisma_alerts_list({"limit": 1, "cursor": first["page"]["next_cursor"]})
    assert _items(second)[0]["id"] != _items(first)[0]["id"]


# --------------------------------------------------------------------------- assets


async def test_assets_search_runs_rql_and_returns_resources(
    server: PrismaCloudMCPServer,
) -> None:
    assets = _items(await server.prisma_assets_search({"query": RQL, "limit": 2}))
    if not assets:
        pytest.skip("tenant has no matching assets")
    assert "rrn" in assets[0]


async def test_assets_search_rejects_a_non_rql_query(server: PrismaCloudMCPServer) -> None:
    result = await server.prisma_assets_search({"query": "azure", "limit": 2})
    assert result["error"]["type"] == "validation_error"


async def test_assets_search_refuses_filters_it_cannot_honour(
    server: PrismaCloudMCPServer,
) -> None:
    """/search/config takes RQL only — silently dropping these would fake a filtered answer."""
    result = await server.prisma_assets_search({"query": RQL, "severity": "high"})
    assert result["error"]["type"] == "validation_error"
    assert "severity" in result["error"]["details"]["unsupported"]


# --------------------------------------------------------------------------- compliance


async def test_compliance_summary_returns_framework_rows(server: PrismaCloudMCPServer) -> None:
    """/compliance/posture answers 400 without a time range and nests rows, not `items`."""
    rows = _items(await server.prisma_compliance_summary({}))
    assert rows, "compliance posture returned no frameworks"
    assert {"name", "failedResources", "passedResources"} <= rows[0].keys()


# --------------------------------------------------------------------------- policies


async def test_policies_respect_the_requested_limit(server: PrismaCloudMCPServer) -> None:
    """/policy returns a bare array of ~3k policies and ignores limit entirely."""
    policies = _items(await server.prisma_policies_list({"limit": 3}))
    assert len(policies) == 3
    assert "policyId" in policies[0]


async def test_policies_enabled_only_filters(server: PrismaCloudMCPServer) -> None:
    enabled = _items(await server.prisma_policies_list({"limit": 50, "enabled_only": True}))
    every = _items(await server.prisma_policies_list({"limit": 50, "enabled_only": False}))
    assert all(policy.get("enabled", True) for policy in enabled)
    assert len(every) >= len(enabled)


async def test_policies_paging_advances(server: PrismaCloudMCPServer) -> None:
    first = await server.prisma_policies_list({"limit": 2})
    cursor = first["page"]["next_cursor"]
    assert cursor, "expected more than two policies"

    second = await server.prisma_policies_list({"limit": 2, "cursor": cursor})
    assert _items(second)[0]["policyId"] != _items(first)[0]["policyId"]


async def test_policy_get_returns_one_object(server: PrismaCloudMCPServer) -> None:
    """/policy/{id} answers with a single object, not a list."""
    policy_id = _items(await server.prisma_policies_list({"limit": 1}))[0]["policyId"]
    detail = _items(await server.prisma_policy_get({"policy_id": policy_id}))
    assert len(detail) == 1
    assert detail[0]["policyId"] == policy_id


# --------------------------------------------------------------------------- vulnerabilities (CWPP)


async def test_vulnerabilities_are_flattened_to_one_row_per_finding(
    server: PrismaCloudMCPServer,
) -> None:
    """Compute nests hundreds of CVEs per image; a finding store needs one row each."""
    rows = _items(await server.prisma_vulnerabilities_list({"limit": 5}))
    if not rows:
        pytest.skip("tenant has no image vulnerabilities")

    assert len(rows) == 5
    row = rows[0]
    assert {
        "cve",
        "severity",
        "packageName",
        "packageVersion",
        "resourceId",
        "resourceName",
        "collections",
        "fixAvailable",
        "packageInUse",
        "exploitAvailable",
    } <= row.keys()
    assert isinstance(row["fixAvailable"], bool)
    assert isinstance(row["packageInUse"], bool)


async def test_vulnerability_cve_filter_is_applied(server: PrismaCloudMCPServer) -> None:
    """Compute accepts ?cve= and ignores it — a bogus CVE returns the whole inventory."""
    rows = _items(await server.prisma_vulnerabilities_list({"limit": 5}))
    if not rows:
        pytest.skip("tenant has no image vulnerabilities")

    wanted = rows[0]["cve"]
    filtered = _items(await server.prisma_vulnerabilities_list({"limit": 5, "cve": wanted}))
    assert filtered, "filtering by a CVE that exists returned nothing"
    assert {row["cve"] for row in filtered} == {wanted}


async def test_vulnerability_fix_filter_is_applied(server: PrismaCloudMCPServer) -> None:
    fixable = _items(await server.prisma_vulnerabilities_list({"limit": 5, "fix_available": True}))
    if not fixable:
        pytest.skip("tenant has no fixable image vulnerabilities")
    assert all(row["fixAvailable"] for row in fixable)


async def test_host_vulnerabilities_use_the_host_endpoint(server: PrismaCloudMCPServer) -> None:
    rows = _items(
        await server.prisma_vulnerabilities_list({"limit": 3, "resource_type": "host"})
    )
    if not rows:
        pytest.skip("tenant has no host vulnerabilities")
    assert {row["resourceType"] for row in rows} == {"host"}


async def test_vulnerabilities_paging_advances(server: PrismaCloudMCPServer) -> None:
    first = await server.prisma_vulnerabilities_list({"limit": 2})
    if not _items(first) or not first["page"]["next_cursor"]:
        pytest.skip("tenant has too few vulnerabilities to page")

    second = await server.prisma_vulnerabilities_list(
        {"limit": 2, "cursor": first["page"]["next_cursor"]}
    )
    def key(row: dict[str, Any]) -> tuple[Any, Any, Any]:
        return (row["resourceId"], row["cve"], row["packageName"])

    assert [key(row) for row in _items(second)] != [key(row) for row in _items(first)]
