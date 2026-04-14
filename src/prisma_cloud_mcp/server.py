from __future__ import annotations

import importlib
import time
from collections.abc import Awaitable, Callable
from typing import Any, cast
from uuid import uuid4

from prisma_cloud_mcp.adapter import PrismaCloudClient, PrismaResponse
from prisma_cloud_mcp.cache import TTLCache
from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.domain import (
    AlertsService,
    AssetsService,
    ComplianceService,
    PolicyService,
    VulnerabilityService,
)
from prisma_cloud_mcp.endpoints import get_endpoint_mapping_help
from prisma_cloud_mcp.errors import map_exception
from prisma_cloud_mcp.models import (
    AlertsListInput,
    AssetsSearchInput,
    ComplianceSummaryInput,
    PoliciesListInput,
    PolicyGetInput,
    StrictBaseModel,
    VulnerabilitiesListInput,
    parse_input,
    response_envelope,
)
from prisma_cloud_mcp.observability import AuditLogger, MetricsCollector, create_logger
from prisma_cloud_mcp.security import Redactor, ScopeGuard, ToolAuthorizer

fastmcp: Any = None
try:  # pragma: no cover
    fastmcp = importlib.import_module("fastmcp")
except ImportError:
    fastmcp = None


ToolExec = Callable[[dict[str, Any]], Awaitable[PrismaResponse]]


class PrismaCloudMCPServer:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings if settings is not None else Settings.model_validate({})
        self.logger = create_logger("prisma-cloud-mcp", self.settings.log_level)
        self.metrics = MetricsCollector()
        self.audit = AuditLogger()
        self.cache = TTLCache(self.settings.mcp_cache_ttl_seconds)
        self.client = PrismaCloudClient(self.settings)
        self.authorizer = ToolAuthorizer(self.settings.enabled_tools)
        self.scope_guard = ScopeGuard(self.settings.allowed_account_ids)
        self.redactor = Redactor()

        self.alerts_service = AlertsService(self.client)
        self.assets_service = AssetsService(self.client)
        self.compliance_service = ComplianceService(self.client)
        self.vulnerability_service = VulnerabilityService(self.client)
        self.policy_service = PolicyService(self.client)

        self._mcp = self._build_mcp()

    def _build_mcp(self) -> Any:
        if fastmcp is None:
            return None
        mcp = fastmcp.FastMCP(name="Prisma Cloud MCP")
        mcp.tool(
            name="prisma_alerts_list",
            description="List Prisma Cloud alerts (read-only)",
        )(self.prisma_alerts_list)
        mcp.tool(
            name="prisma_assets_search",
            description="Search Prisma Cloud assets (read-only)",
        )(self.prisma_assets_search)
        mcp.tool(
            name="prisma_compliance_summary",
            description="Get Prisma Cloud compliance summary (read-only)",
        )(self.prisma_compliance_summary)
        mcp.tool(
            name="prisma_vulnerabilities_list",
            description="List Prisma Cloud vulnerabilities (read-only)",
        )(self.prisma_vulnerabilities_list)
        mcp.tool(
            name="prisma_policies_list",
            description="List Prisma Cloud policies (read-only)",
        )(self.prisma_policies_list)
        mcp.tool(
            name="prisma_policy_get",
            description="Get Prisma Cloud policy details (read-only)",
        )(self.prisma_policy_get)
        return mcp

    async def close(self) -> None:
        await self.client.close()

    def health_snapshot(self) -> dict[str, Any]:
        profiles = get_endpoint_mapping_help()["profiles"]
        endpoint_keys = sorted(
            profiles[self.settings.prisma_endpoint_profile].keys()
        )
        return {
            "ready": self._mcp is not None,
            "service": "prisma-cloud-mcp",
            "enabled_tools": sorted(self.settings.enabled_tools),
            "endpoint_profile": self.settings.prisma_endpoint_profile,
            "endpoint_keys": endpoint_keys,
        }

    def run(self) -> None:
        if self._mcp is None:
            raise RuntimeError("fastmcp is not installed. Install dependencies first.")
        self._mcp.run()

    async def prisma_alerts_list(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._execute_tool(
            tool_name="prisma_alerts_list",
            model_type=AlertsListInput,
            payload=payload,
            executor=self.alerts_service.list,
            cache_enabled=True,
        )

    async def prisma_assets_search(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._execute_tool(
            tool_name="prisma_assets_search",
            model_type=AssetsSearchInput,
            payload=payload,
            executor=self.assets_service.search,
            cache_enabled=True,
        )

    async def prisma_compliance_summary(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._execute_tool(
            tool_name="prisma_compliance_summary",
            model_type=ComplianceSummaryInput,
            payload=payload,
            executor=self.compliance_service.summary,
            cache_enabled=True,
        )

    async def prisma_vulnerabilities_list(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._execute_tool(
            tool_name="prisma_vulnerabilities_list",
            model_type=VulnerabilitiesListInput,
            payload=payload,
            executor=self.vulnerability_service.list,
            cache_enabled=True,
        )

    async def prisma_policies_list(self, payload: dict[str, Any]) -> dict[str, Any]:
        return await self._execute_tool(
            tool_name="prisma_policies_list",
            model_type=PoliciesListInput,
            payload=payload,
            executor=self.policy_service.list,
            cache_enabled=True,
        )

    async def prisma_policy_get(self, payload: dict[str, Any]) -> dict[str, Any]:
        parsed_base = self._parse_payload("prisma_policy_get", PolicyGetInput, payload)
        parsed = cast(PolicyGetInput, parsed_base)
        return await self._execute_tool(
            tool_name="prisma_policy_get",
            model_type=PolicyGetInput,
            payload=payload,
            executor=lambda _: self.policy_service.get(parsed.policy_id),
            cache_enabled=False,
        )

    def _parse_payload(
        self,
        tool_name: str,
        model_type: type[StrictBaseModel],
        payload: dict[str, Any],
    ) -> StrictBaseModel:
        self.authorizer.ensure_enabled(tool_name)
        parsed = parse_input(
            model_type,
            payload,
            self.settings.mcp_default_limit,
            self.settings.mcp_max_limit,
        )
        account_id = getattr(parsed, "account_id", None)
        if isinstance(account_id, str) or account_id is None:
            self.scope_guard.validate_account_id(account_id)
        return parsed

    async def _execute_tool(
        self,
        *,
        tool_name: str,
        model_type: type[StrictBaseModel],
        payload: dict[str, Any],
        executor: ToolExec,
        cache_enabled: bool,
    ) -> dict[str, Any]:
        request_id = str(uuid4())
        start = time.perf_counter()
        parsed: StrictBaseModel | None = None

        try:
            parsed = self._parse_payload(tool_name, model_type, payload)
            payload_dict = parsed.model_dump(by_alias=True, exclude_none=True)
            cache_key = TTLCache.hash_key(tool_name, payload_dict)
            if cache_enabled:
                cached_response = self.cache.get(cache_key)
                if cached_response is not None:
                    duration_ms = (time.perf_counter() - start) * 1000
                    self.metrics.increment(f"mcp_requests_total:{tool_name}:ok")
                    self.metrics.increment(f"mcp_cache_hits_total:{tool_name}")
                    return response_envelope(
                        items=self.redactor.redact(cached_response["items"]),
                        next_cursor=cached_response["next_cursor"],
                        limit=int(payload_dict.get("limit", self.settings.mcp_default_limit)),
                        request_id=request_id,
                        cached=True,
                        duration_ms=duration_ms,
                    )

            response = await executor(payload_dict)
            if cache_enabled:
                self.cache.set(
                    cache_key,
                    {"items": response.items, "next_cursor": response.next_cursor},
                )

            duration_ms = (time.perf_counter() - start) * 1000
            limit = int(payload_dict.get("limit", self.settings.mcp_default_limit))
            envelope = response_envelope(
                items=self.redactor.redact(response.items),
                next_cursor=response.next_cursor,
                limit=limit,
                request_id=request_id,
                cached=False,
                duration_ms=duration_ms,
            )

            self.metrics.increment(f"mcp_requests_total:{tool_name}:ok")
            self.metrics.observe_ms(f"mcp_request_duration_ms:{tool_name}", duration_ms)
            self.audit.log(
                {
                    "tool_name": tool_name,
                    "status": "ok",
                    "result_count": len(response.items),
                    "duration_ms": round(duration_ms, 2),
                    "filters": payload_dict,
                }
            )
            return envelope
        except Exception as exc:
            mcp_error = map_exception(exc)
            duration_ms = (time.perf_counter() - start) * 1000
            self.metrics.increment(f"mcp_requests_total:{tool_name}:error")
            if mcp_error.error_type == "rate_limited":
                self.metrics.increment("mcp_rate_limit_events_total")
            parsed_dump = (
                parsed.model_dump(by_alias=True, exclude_none=True)
                if parsed is not None
                else payload
            )
            self.audit.log(
                {
                    "tool_name": tool_name,
                    "status": "error",
                    "duration_ms": round(duration_ms, 2),
                    "filters": parsed_dump,
                    "error_type": mcp_error.error_type,
                }
            )
            self.logger.error(
                f"Tool failed: {tool_name}",
                extra={
                    "extra_fields": {
                        "tool_name": tool_name,
                        "request_id": request_id,
                        "error": mcp_error.to_dict(),
                    }
                },
            )
            redacted = self.redactor.redact(mcp_error.to_dict())
            if not isinstance(redacted, dict):
                return {
                    "error": {
                        "type": "internal_error",
                        "message": "Unexpected error shape",
                        "retryable": False,
                        "details": {},
                    }
                }
            return redacted
