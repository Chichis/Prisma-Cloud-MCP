from __future__ import annotations

import httpx
import pytest

from prisma_cloud_mcp.adapter import PrismaCloudClient
from prisma_cloud_mcp.config import Settings


class SequenceTransport(httpx.AsyncBaseTransport):
    def __init__(self, responses: list[httpx.Response]):
        self._responses = responses
        self.calls = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        response = self._responses[min(self.calls, len(self._responses) - 1)]
        self.calls += 1
        return response


@pytest.mark.asyncio
async def test_retry_on_rate_limit() -> None:
    responses = [
        httpx.Response(429, headers={"Retry-After": "0"}, json={"error": "rate"}),
        httpx.Response(200, json={"items": [], "next_cursor": None}),
    ]
    transport = SequenceTransport(responses)
    settings = Settings(
        PRISMA_API_URL="https://api.prismacloud.io",
        PRISMA_ACCESS_KEY="x",
        PRISMA_SECRET_KEY="y",
    )
    client = PrismaCloudClient(settings)
    client._token = "token"  # noqa: SLF001
    client._http = httpx.AsyncClient(base_url=str(settings.prisma_api_url), transport=transport)  # noqa: SLF001

    result = await client.request_endpoint("alerts_list")
    assert result.items == []
    assert transport.calls == 2
    await client.close()

