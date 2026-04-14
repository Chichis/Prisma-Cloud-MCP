from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any

import httpx

from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.errors import MCPError, map_http_error

ENDPOINTS: dict[str, tuple[str, str]] = {
    "alerts_list": ("GET", "/v2/alert"),
    "assets_search": ("GET", "/v2/inventory"),
    "compliance_summary": ("GET", "/compliance/posture"),
    "vulnerabilities_list": ("GET", "/vulnerability/list"),
    "policies_list": ("GET", "/policy"),
    "policy_get": ("GET", "/policy/{policyId}"),
}


@dataclass(slots=True)
class PrismaResponse:
    items: list[dict[str, Any]]
    next_cursor: str | None
    raw: dict[str, Any]


class PrismaCloudClient:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._token: str | None = None
        timeout_sec = settings.mcp_timeout_ms / 1000
        self._http = httpx.AsyncClient(base_url=str(settings.prisma_api_url), timeout=timeout_sec)

    async def close(self) -> None:
        await self._http.aclose()

    async def authenticate(self) -> str:
        if self._token:
            return self._token

        payload = {
            "username": self._settings.prisma_access_key,
            "password": self._settings.prisma_secret_key,
        }
        response = await self._http.post("/login", json=payload)
        if response.status_code != 200:
            raise map_http_error(status_code=response.status_code, response_text=response.text)
        body = response.json()
        token = body.get("token")
        if not isinstance(token, str) or not token:
            raise MCPError("auth_error", "Prisma Cloud login did not return a token", False, {})
        self._token = token
        return token

    async def request_endpoint(
        self,
        endpoint_key: str,
        *,
        params: dict[str, Any] | None = None,
        path_params: dict[str, str] | None = None,
    ) -> PrismaResponse:
        if endpoint_key not in ENDPOINTS:
            raise MCPError("internal_error", f"Unknown endpoint key: {endpoint_key}", False, {})

        method, endpoint_template = ENDPOINTS[endpoint_key]
        endpoint = endpoint_template
        if path_params:
            for key, value in path_params.items():
                endpoint = endpoint.replace(f"{{{key}}}", value)

        token = await self.authenticate()
        headers = {"x-redlock-auth": token}
        response = await self._request_with_retry(
            method=method,
            endpoint=endpoint,
            headers=headers,
            params=params,
        )
        body = response.json()

        items_raw = body.get("items")
        if isinstance(items_raw, list):
            items: list[dict[str, Any]] = [item for item in items_raw if isinstance(item, dict)]
        else:
            items = []
        next_cursor_raw = (
            body.get("next_cursor")
            or body.get("nextPageToken")
            or body.get("cursor")
        )
        next_cursor = str(next_cursor_raw) if next_cursor_raw else None
        return PrismaResponse(
            items=items,
            next_cursor=next_cursor,
            raw=body if isinstance(body, dict) else {},
        )

    async def _request_with_retry(
        self,
        *,
        method: str,
        endpoint: str,
        headers: dict[str, str],
        params: dict[str, Any] | None,
    ) -> httpx.Response:
        backoff = [0.25, 0.5, 1.0, 2.0]
        max_attempts = len(backoff) + 1

        for attempt in range(1, max_attempts + 1):
            start = time.perf_counter()
            try:
                response = await self._http.request(
                    method=method,
                    url=endpoint,
                    headers=headers,
                    params=params,
                )
                _ = time.perf_counter() - start
            except httpx.TimeoutException as exc:
                if attempt == max_attempts:
                    raise MCPError("upstream_error", "Prisma Cloud API timeout", True, {}) from exc
                await asyncio.sleep(backoff[attempt - 1])
                continue
            except httpx.HTTPError as exc:
                if attempt == max_attempts:
                    raise MCPError(
                        "upstream_error",
                        f"Prisma Cloud API network error: {exc}",
                        True,
                        {},
                    ) from exc
                await asyncio.sleep(backoff[attempt - 1])
                continue

            if response.status_code < 400:
                return response

            if response.status_code == 429 and attempt < max_attempts:
                retry_after_header = response.headers.get("Retry-After")
                retry_after = backoff[attempt - 1]
                if retry_after_header is not None:
                    try:
                        retry_after = float(retry_after_header)
                    except ValueError:
                        retry_after = backoff[attempt - 1]
                await asyncio.sleep(retry_after)
                continue

            if response.status_code >= 500 and attempt < max_attempts:
                await asyncio.sleep(backoff[attempt - 1])
                continue

            raise map_http_error(
                status_code=response.status_code,
                request_id=response.headers.get("x-request-id"),
                response_text=response.text,
            )

        raise MCPError("internal_error", "Unexpected retry loop exit", False, {})
