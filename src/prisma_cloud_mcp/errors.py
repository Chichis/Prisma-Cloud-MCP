from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass(slots=True)
class MCPError(Exception):
    error_type: str
    message: str
    retryable: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "error": {
                "type": self.error_type,
                "message": self.message,
                "retryable": self.retryable,
                "details": self.details,
            }
        }


def map_http_error(
    *,
    status_code: int,
    request_id: str | None = None,
    response_text: str | None = None,
) -> MCPError:
    details: dict[str, Any] = {"upstream_status": status_code}
    if request_id:
        details["request_id"] = request_id
    if response_text:
        details["upstream_body"] = response_text[:500]

    if status_code in (401, 403):
        return MCPError(
            "auth_error",
            "Authentication/authorization failed for Prisma Cloud API",
            False,
            details,
        )
    if status_code == 404:
        return MCPError("not_found", "Requested object was not found", False, details)
    if status_code == 429:
        return MCPError("rate_limited", "Prisma Cloud API rate limit reached", True, details)
    if status_code >= 500:
        return MCPError("upstream_error", "Prisma Cloud API server error", True, details)
    return MCPError("upstream_error", "Prisma Cloud API request failed", False, details)


def map_exception(exc: Exception) -> MCPError:
    if isinstance(exc, MCPError):
        return exc
    if isinstance(exc, httpx.TimeoutException):
        return MCPError("upstream_error", "Prisma Cloud API request timed out", True, {})
    if isinstance(exc, httpx.HTTPError):
        return MCPError("upstream_error", f"Prisma Cloud API network error: {exc}", True, {})
    return MCPError("internal_error", f"Unexpected server error: {exc}", False, {})
