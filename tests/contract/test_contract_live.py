from __future__ import annotations

import os

import pytest

from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.server import PrismaCloudMCPServer


def _live_enabled() -> bool:
    required = ["PRISMA_API_URL", "PRISMA_ACCESS_KEY", "PRISMA_SECRET_KEY", "PRISMA_CONTRACT_TESTS"]
    return all(os.getenv(key) for key in required)


@pytest.mark.asyncio
@pytest.mark.skipif(not _live_enabled(), reason="Live Prisma contract tests are disabled")
async def test_live_alerts_contract_shape() -> None:
    settings = Settings()
    server = PrismaCloudMCPServer(settings)
    result = await server.prisma_alerts_list({"limit": 1})
    assert "items" in result
    assert "page" in result
    assert "meta" in result
    await server.close()

