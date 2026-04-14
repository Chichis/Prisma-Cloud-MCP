from __future__ import annotations

from typing import Any

from prisma_cloud_mcp.errors import MCPError


class ToolAuthorizer:
    def __init__(self, enabled_tools: set[str]):
        self._enabled_tools = enabled_tools

    def ensure_enabled(self, tool_name: str) -> None:
        if tool_name not in self._enabled_tools:
            raise MCPError(
                "auth_error",
                f"Tool '{tool_name}' is disabled by server policy",
                False,
                {"tool": tool_name},
            )


class ScopeGuard:
    def __init__(self, allowed_account_ids: set[str]):
        self._allowed_account_ids = allowed_account_ids

    def validate_account_id(self, account_id: str | None) -> None:
        if not self._allowed_account_ids or account_id is None:
            return
        if account_id not in self._allowed_account_ids:
            raise MCPError(
                "auth_error",
                "Account is outside allowed scope",
                False,
                {"account_id": account_id},
            )


class Redactor:
    _sensitive_keys = {
        "token",
        "secret",
        "accesskey",
        "secretkey",
        "apikey",
        "password",
        "authorization",
    }

    def redact(self, payload: Any) -> Any:
        if isinstance(payload, dict):
            redacted: dict[str, Any] = {}
            for key, value in payload.items():
                normalized = key.lower().replace("_", "")
                if normalized in self._sensitive_keys:
                    redacted[key] = "***REDACTED***"
                else:
                    redacted[key] = self.redact(value)
            return redacted
        if isinstance(payload, list):
            return [self.redact(item) for item in payload]
        return payload

