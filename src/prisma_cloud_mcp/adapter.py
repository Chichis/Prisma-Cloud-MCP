from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx

from prisma_cloud_mcp.config import Settings
from prisma_cloud_mcp.endpoints import COMPUTE_ENDPOINT_KEYS, load_endpoints
from prisma_cloud_mcp.errors import MCPError, map_http_error

# Shapes Prisma actually returns, verified against a live tenant:
# {"items": [...]}                 /v2/alert, /search/config/page
# {"data": {"items": [...]}}       /search/config
# {"complianceDetails": [...]}     /compliance/posture
# [...]                            /policy, /api/v1/images, /api/v1/hosts
_ITEM_KEYS = ("items", "complianceDetails")


def _extract_items(body: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Normalize a list response. An unknown shape is an error, never an empty page."""
    if isinstance(body, list):
        return [item for item in body if isinstance(item, dict)], None
    if isinstance(body, dict):
        for container in (body, body.get("data")):
            if not isinstance(container, dict):
                continue
            for key in _ITEM_KEYS:
                value = container.get(key)
                if isinstance(value, list):
                    items = [item for item in value if isinstance(item, dict)]
                    token = container.get("nextPageToken") or body.get("nextPageToken")
                    return items, str(token) if token else None
    raise MCPError(
        "upstream_error",
        "Unrecognized Prisma Cloud response shape",
        False,
        {
            "body_keys": sorted(body)[:10]
            if isinstance(body, dict)
            else type(body).__name__
        },
    )


@dataclass(slots=True)
class PrismaResponse:
    items: list[dict[str, Any]]
    next_cursor: str | None
    raw: dict[str, Any]


class PrismaCloudClient:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._endpoints = load_endpoints(
            endpoint_overrides_json=settings.prisma_endpoint_overrides_json
        )
        self._token: str | None = None
        self._timeout_sec = settings.mcp_timeout_ms / 1000
        self._http = httpx.AsyncClient(
            base_url=str(settings.prisma_api_url), timeout=self._timeout_sec
        )
        self._compute_http: httpx.AsyncClient | None = None
        self._compute_token: str | None = None

    async def close(self) -> None:
        await self._http.aclose()
        if self._compute_http is not None:
            await self._compute_http.aclose()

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

    async def _compute_client(self) -> httpx.AsyncClient:
        """The Compute console URL is tenant specific, so ask the tenant for it."""
        if self._compute_http is not None:
            return self._compute_http

        token = await self.authenticate()
        response = await self._http.get("/meta_info", headers={"x-redlock-auth": token})
        if response.status_code != 200:
            raise map_http_error(status_code=response.status_code, response_text=response.text)
        base_url = response.json().get("twistlockUrl")
        if not isinstance(base_url, str) or not base_url:
            raise MCPError(
                "upstream_error",
                "Prisma Cloud did not report a Compute console URL for this tenant",
                False,
                {},
            )
        self._compute_http = httpx.AsyncClient(base_url=base_url, timeout=self._timeout_sec)
        return self._compute_http

    async def authenticate_compute(self) -> str:
        if self._compute_token:
            return self._compute_token

        http = await self._compute_client()
        response = await http.post(
            "/api/v1/authenticate",
            json={
                "username": self._settings.prisma_access_key,
                "password": self._settings.prisma_secret_key,
            },
        )
        if response.status_code != 200:
            raise map_http_error(status_code=response.status_code, response_text=response.text)
        token = response.json().get("token")
        if not isinstance(token, str) or not token:
            raise MCPError("auth_error", "Compute login did not return a token", False, {})
        self._compute_token = token
        return token

    async def request_endpoint(
        self,
        endpoint_key: str,
        *,
        params: dict[str, Any] | None = None,
        path_params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        single_object: bool = False,
    ) -> PrismaResponse:
        is_compute = endpoint_key in COMPUTE_ENDPOINT_KEYS
        if endpoint_key not in self._endpoints:
            raise MCPError("internal_error", f"Unknown endpoint key: {endpoint_key}", False, {})

        method, endpoint_template = self._endpoints[endpoint_key]
        endpoint = endpoint_template
        if path_params:
            for key, value in path_params.items():
                endpoint = endpoint.replace(f"{{{key}}}", value)

        async def auth_headers(force: bool = False) -> dict[str, str]:
            if is_compute:
                if force:
                    self._compute_token = None
                return {"Authorization": f"Bearer {await self.authenticate_compute()}"}
            if force:
                self._token = None
            return {"x-redlock-auth": await self.authenticate()}

        http = await self._compute_client() if is_compute else self._http
        response = await self._request_with_retry(
            http=http,
            method=method,
            endpoint=endpoint,
            headers=await auth_headers(),
            params=params,
            json_body=json_body,
            refresh=lambda: auth_headers(force=True),
        )
        body = response.json()

        if single_object:
            if not isinstance(body, dict):
                raise MCPError(
                    "upstream_error",
                    "Prisma Cloud returned an unexpected shape for a single object",
                    False,
                    {"received": type(body).__name__},
                )
            return PrismaResponse(items=[body], next_cursor=None, raw=body)

        items, next_cursor = _extract_items(body)
        return PrismaResponse(
            items=items,
            next_cursor=next_cursor,
            raw=body if isinstance(body, dict) else {},
        )

    async def _request_with_retry(
        self,
        *,
        http: httpx.AsyncClient,
        method: str,
        endpoint: str,
        headers: dict[str, str],
        params: dict[str, Any] | None,
        json_body: dict[str, Any] | None = None,
        refresh: Callable[[], Awaitable[dict[str, str]]] | None = None,
    ) -> httpx.Response:
        backoff = [0.25, 0.5, 1.0, 2.0]
        max_attempts = len(backoff) + 1

        for attempt in range(1, max_attempts + 1):
            start = time.perf_counter()
            try:
                response = await http.request(
                    method=method,
                    url=endpoint,
                    headers=headers,
                    params=params,
                    json=json_body,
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

            # An expired token looks exactly like bad credentials; re-login once and retry.
            if response.status_code == 401 and refresh is not None and attempt < max_attempts:
                headers = await refresh()
                refresh = None
                continue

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
