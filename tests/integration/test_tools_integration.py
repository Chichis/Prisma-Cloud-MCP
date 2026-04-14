from __future__ import annotations

import pytest

from prisma_cloud_mcp.adapter import PrismaResponse
from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.server import PrismaCloudMCPServer


class FakeService:
    async def list(self, _: dict[str, object]) -> PrismaResponse:
        return PrismaResponse(items=[{"id": "a1", "severity": "high"}], next_cursor="n1", raw={})

    async def search(self, _: dict[str, object]) -> PrismaResponse:
        return PrismaResponse(items=[{"id": "asset1"}], next_cursor=None, raw={})

    async def summary(self, _: dict[str, object]) -> PrismaResponse:
        return PrismaResponse(items=[{"framework": "cis", "score": 91}], next_cursor=None, raw={})

    async def get(self, policy_id: str) -> PrismaResponse:
        return PrismaResponse(
            items=[{"policyId": policy_id, "name": "Test"}],
            next_cursor=None,
            raw={},
        )


@pytest.mark.asyncio
async def test_tools_return_standard_envelope() -> None:
    settings = Settings(
        PRISMA_API_URL="https://api.prismacloud.io",
        PRISMA_ACCESS_KEY="x",
        PRISMA_SECRET_KEY="y",
    )
    server = PrismaCloudMCPServer(settings)
    fake = FakeService()
    server.alerts_service = fake  # type: ignore[assignment]
    server.assets_service = fake  # type: ignore[assignment]
    server.compliance_service = fake  # type: ignore[assignment]
    server.vulnerability_service = fake  # type: ignore[assignment]
    server.policy_service = fake  # type: ignore[assignment]

    alerts = await server.prisma_alerts_list({"limit": 10})
    assert "items" in alerts and "meta" in alerts and "page" in alerts
    assert alerts["page"]["limit"] == 10

    policy = await server.prisma_policy_get({"policy_id": "p-1"})
    assert policy["items"][0]["policyId"] == "p-1"
    health = server.health_snapshot()
    assert health["ready"] is True

    await server.close()


@pytest.mark.asyncio
async def test_disabled_tool_returns_auth_error_contract() -> None:
    settings = Settings(
        PRISMA_API_URL="https://api.prismacloud.io",
        PRISMA_ACCESS_KEY="x",
        PRISMA_SECRET_KEY="y",
        MCP_ENABLED_TOOLS="prisma_alerts_list",
    )
    server = PrismaCloudMCPServer(settings)
    result = await server.prisma_assets_search({"query": "host"})
    assert result["error"]["type"] == "auth_error"
    await server.close()
