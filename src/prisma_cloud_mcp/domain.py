from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from prisma_cloud_mcp.adapter import PrismaCloudClient, PrismaResponse


def _compact(payload: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in payload.items() if v is not None}


@dataclass(slots=True)
class AlertsService:
    client: PrismaCloudClient

    async def list(self, filters: dict[str, Any]) -> PrismaResponse:
        return await self.client.request_endpoint("alerts_list", params=_compact(filters))


@dataclass(slots=True)
class AssetsService:
    client: PrismaCloudClient

    async def search(self, filters: dict[str, Any]) -> PrismaResponse:
        return await self.client.request_endpoint("assets_search", params=_compact(filters))


@dataclass(slots=True)
class ComplianceService:
    client: PrismaCloudClient

    async def summary(self, filters: dict[str, Any]) -> PrismaResponse:
        return await self.client.request_endpoint("compliance_summary", params=_compact(filters))


@dataclass(slots=True)
class VulnerabilityService:
    client: PrismaCloudClient

    async def list(self, filters: dict[str, Any]) -> PrismaResponse:
        return await self.client.request_endpoint("vulnerabilities_list", params=_compact(filters))


@dataclass(slots=True)
class PolicyService:
    client: PrismaCloudClient

    async def list(self, filters: dict[str, Any]) -> PrismaResponse:
        return await self.client.request_endpoint("policies_list", params=_compact(filters))

    async def get(self, policy_id: str) -> PrismaResponse:
        return await self.client.request_endpoint("policy_get", path_params={"policyId": policy_id})

