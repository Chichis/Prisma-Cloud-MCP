from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from prisma_cloud_mcp.adapter import PrismaCloudClient, PrismaResponse, _extract_items
from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.domain import PolicyService, _time_range
from prisma_cloud_mcp.errors import MCPError


def test_extract_items_covers_every_live_shape() -> None:
    assert _extract_items({"items": [{"id": "a"}], "totalRows": 1}) == ([{"id": "a"}], None)
    assert _extract_items([{"policyId": "p"}]) == ([{"policyId": "p"}], None)
    assert _extract_items({"complianceDetails": [{"id": "c"}]}) == ([{"id": "c"}], None)
    assert _extract_items({"data": {"items": [{"rrn": "r"}], "nextPageToken": "t"}}) == (
        [{"rrn": "r"}],
        "t",
    )
    # An empty page is legitimate only when the list key is actually there.
    assert _extract_items({"items": [], "totalRows": 0}) == ([], None)


def test_unknown_shape_is_an_error_not_an_empty_page() -> None:
    with pytest.raises(MCPError) as exc:
        _extract_items({"summary": {"failedResources": 3}})
    assert exc.value.error_type == "upstream_error"


def test_time_range_translates_every_from_to_combination() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = datetime(2026, 2, 1, tzinfo=UTC)

    assert _time_range({}) == {"timeType": "to_now", "timeUnit": "epoch"}

    both = _time_range({"from": start, "to": end})
    assert both["timeType"] == "absolute"
    assert both["startTime"] == int(start.timestamp() * 1000)
    assert both["endTime"] == int(end.timestamp() * 1000)

    # A one-sided window must still reach Prisma, never be dropped silently.
    assert _time_range({"from": start})["startTime"] == int(start.timestamp() * 1000)
    assert _time_range({"to": end})["startTime"] == 0


class _CatalogueClient:
    """Stands in for /policy, which ignores every query parameter it is given."""

    def __init__(self) -> None:
        self.items = [
            {"policyId": f"p{i}", "enabled": i % 2 == 0, "policyType": "config", "severity": "high"}
            for i in range(10)
        ]

    async def request_endpoint(self, _key: str, **_kwargs: Any) -> PrismaResponse:
        return PrismaResponse(items=self.items, next_cursor=None, raw={})


@pytest.mark.asyncio
async def test_policies_are_filtered_and_paged_client_side() -> None:
    service = PolicyService(_CatalogueClient())  # type: ignore[arg-type]

    page = await service.list({"limit": 2, "enabled_only": True})
    assert [item["policyId"] for item in page.items] == ["p0", "p2"]
    assert page.next_cursor == "2"

    page2 = await service.list({"limit": 2, "enabled_only": True, "cursor": page.next_cursor})
    assert [item["policyId"] for item in page2.items] == ["p4", "p6"]

    last = await service.list({"limit": 50, "enabled_only": True})
    assert len(last.items) == 5
    assert last.next_cursor is None

    assert len((await service.list({"limit": 50, "enabled_only": False})).items) == 10
    assert (await service.list({"limit": 50, "severity": "low"})).items == []

    with pytest.raises(MCPError):
        await service.list({"limit": 2, "cursor": "not-a-number"})


class _CapturingClient:
    """Records what the service actually sends upstream."""

    def __init__(self) -> None:
        self.sent: dict[str, Any] = {}

    async def request_endpoint(self, _key: str, **kwargs: Any) -> PrismaResponse:
        self.sent = kwargs
        return PrismaResponse(items=[], next_cursor=None, raw={})


@pytest.mark.asyncio
async def test_alert_filters_reach_the_request_body() -> None:
    from prisma_cloud_mcp.domain import AlertsService

    client = _CapturingClient()
    service = AlertsService(client)  # type: ignore[arg-type]

    await service.list({"limit": 5, "status": "open", "severity": "high", "cloud": "azure"})
    body = client.sent["json_body"]
    assert body["detailed"] is True
    assert body["limit"] == 5
    assert {f["name"]: f["value"] for f in body["filters"]} == {
        "alert.status": "open",
        "policy.severity": "high",
        "cloud.type": "azure",
    }

    # No filters given must not invent any.
    await service.list({"limit": 5})
    assert client.sent["json_body"]["filters"] == []

    # A cursor pages the same endpoint instead of re-sending the query.
    await service.list({"limit": 5, "cursor": "tok"})
    assert client.sent["json_body"] == {"pageToken": "tok", "limit": 5}


def _vuln(**over: Any) -> dict[str, Any]:
    row = {"cve": "CVE-2024-1", "severity": "high", "packageName": "openssl",
           "packageVersion": "3.0.11", "status": "needed", "riskFactors": {}}
    row.update(over)
    return row


def test_flatten_derives_the_funnel_fields() -> None:
    from prisma_cloud_mcp.domain import _flatten_vulnerabilities

    resource = {
        "_id": "sha256:abc",
        "repoTag": {"repo": "internal/python"},
        "collections": ["All", "realm-a"],
        "cloudMetadata": {"accountID": "acct-1"},
        "vulnerabilities": [
            _vuln(riskFactors={"Has fix": {}, "Package in use": {}}),
            _vuln(cve="CVE-2024-2", status="fixed in 3.0.12"),
            _vuln(cve="CVE-2024-3", riskFactors={"Exploit exists - POC": {}}),
            _vuln(cve="CVE-2024-4"),
        ],
    }
    rows = _flatten_vulnerabilities(resource, "container_image")

    assert [r["cve"] for r in rows] == ["CVE-2024-1", "CVE-2024-2", "CVE-2024-3", "CVE-2024-4"]
    assert all(r["resourceName"] == "internal/python" for r in rows)
    assert all(r["collections"] == ["All", "realm-a"] for r in rows)
    # Stage 1 of the funnel: a risk factor or a "fixed in ..." status both mean a fix exists.
    assert [r["fixAvailable"] for r in rows] == [True, True, False, False]
    # Stage 2: runtime evidence must never be inferred from anything else.
    assert [r["packageInUse"] for r in rows] == [True, False, False, False]
    assert [r["exploitAvailable"] for r in rows] == [False, False, True, False]


def test_vulnerability_filters_are_applied_locally() -> None:
    from prisma_cloud_mcp.domain import _flatten_vulnerabilities, _vulnerability_matches

    rows = _flatten_vulnerabilities(
        {
            "_id": "i",
            "vulnerabilities": [
                _vuln(riskFactors={"Has fix": {}}),
                _vuln(cve="CVE-2024-2", severity="low", packageName="libpng1.6"),
            ],
        },
        "container_image",
    )
    matching = lambda f: [r["cve"] for r in rows if _vulnerability_matches(r, f)]  # noqa: E731

    assert matching({}) == ["CVE-2024-1", "CVE-2024-2"]
    assert matching({"cve": "cve-2024-2"}) == ["CVE-2024-2"]  # case-insensitive
    assert matching({"severity": "low"}) == ["CVE-2024-2"]
    assert matching({"package": "PNG"}) == ["CVE-2024-2"]  # substring, case-insensitive
    assert matching({"fix_available": True}) == ["CVE-2024-1"]
    assert matching({"fix_available": False}) == ["CVE-2024-2"]


def test_vulnerability_cursor_rejects_garbage() -> None:
    from prisma_cloud_mcp.domain import _parse_vuln_cursor

    assert _parse_vuln_cursor(None) == (0, 0)
    assert _parse_vuln_cursor("3:17") == (3, 17)
    for bad in ("3", "a:b", "3:", "-1:0"):
        with pytest.raises(MCPError):
            _parse_vuln_cursor(bad)


class _AuthTransport(httpx.AsyncBaseTransport):
    def __init__(self, responses: list[httpx.Response]) -> None:
        self._responses = list(responses)
        self.logins = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/login"):
            self.logins += 1
            return httpx.Response(200, json={"token": f"token-{self.logins}"})
        if self._responses:
            return self._responses.pop(0)
        return httpx.Response(200, json={"items": []})


def _client(transport: _AuthTransport) -> PrismaCloudClient:
    settings = Settings(
        PRISMA_API_URL="https://api.eu.prismacloud.io",
        PRISMA_ACCESS_KEY="x",
        PRISMA_SECRET_KEY="y",
    )
    client = PrismaCloudClient(settings)
    client._token = "stale"  # noqa: SLF001
    client._http = httpx.AsyncClient(  # noqa: SLF001
        base_url=str(settings.prisma_api_url), transport=transport
    )
    return client


@pytest.mark.asyncio
async def test_expired_token_triggers_exactly_one_relogin() -> None:
    transport = _AuthTransport([httpx.Response(401, json={"message": "unauthorized"})])
    client = _client(transport)

    result = await client.request_endpoint("policies_list")
    assert result.items == []
    assert transport.logins == 1
    await client.close()


@pytest.mark.asyncio
async def test_a_valid_token_is_not_thrown_away_on_every_call() -> None:
    transport = _AuthTransport([])
    client = _client(transport)

    await client.request_endpoint("policies_list")
    await client.request_endpoint("policies_list")
    assert transport.logins == 0
    await client.close()


@pytest.mark.asyncio
async def test_a_second_401_is_reported_not_retried_forever() -> None:
    transport = _AuthTransport(
        [httpx.Response(401, json={"m": "no"}), httpx.Response(401, json={"m": "no"})]
    )
    client = _client(transport)

    with pytest.raises(MCPError) as exc:
        await client.request_endpoint("policies_list")
    assert exc.value.error_type == "auth_error"
    assert transport.logins == 1
    await client.close()
