from __future__ import annotations

from functools import cached_property

from pydantic import Field, HttpUrl, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    prisma_api_url: HttpUrl = Field(alias="PRISMA_API_URL")
    prisma_access_key: str = Field(alias="PRISMA_ACCESS_KEY")
    prisma_secret_key: str = Field(alias="PRISMA_SECRET_KEY")
    prisma_endpoint_profile: str = Field(default="default", alias="PRISMA_ENDPOINT_PROFILE")
    prisma_endpoint_overrides_json: str = Field(default="", alias="PRISMA_ENDPOINT_OVERRIDES_JSON")

    mcp_enabled_tools: str = Field(
        default=(
            "prisma_alerts_list,prisma_assets_search,prisma_compliance_summary,"
            "prisma_vulnerabilities_list,prisma_policies_list,prisma_policy_get"
        ),
        alias="MCP_ENABLED_TOOLS",
    )
    mcp_default_limit: int = Field(default=50, alias="MCP_DEFAULT_LIMIT")
    mcp_max_limit: int = Field(default=200, alias="MCP_MAX_LIMIT")
    mcp_timeout_ms: int = Field(default=10000, alias="MCP_TIMEOUT_MS")
    mcp_cache_ttl_seconds: int = Field(default=60, alias="MCP_CACHE_TTL_SECONDS")

    prisma_allowed_account_ids: str = Field(default="", alias="PRISMA_ALLOWED_ACCOUNT_IDS")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    healthcheck_host: str = Field(default="0.0.0.0", alias="HEALTHCHECK_HOST")
    healthcheck_port: int = Field(default=8080, alias="HEALTHCHECK_PORT")

    @field_validator("prisma_access_key", "prisma_secret_key")
    @classmethod
    def validate_non_empty_secret(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value

    @field_validator("mcp_default_limit")
    @classmethod
    def validate_default_limit(cls, value: int) -> int:
        if value < 1:
            raise ValueError("MCP_DEFAULT_LIMIT must be >= 1")
        return value

    @field_validator("mcp_max_limit")
    @classmethod
    def validate_max_limit(cls, value: int) -> int:
        if value < 1:
            raise ValueError("MCP_MAX_LIMIT must be >= 1")
        return value

    @field_validator("mcp_timeout_ms")
    @classmethod
    def validate_timeout(cls, value: int) -> int:
        if value < 100:
            raise ValueError("MCP_TIMEOUT_MS must be >= 100")
        return value

    @field_validator("healthcheck_port")
    @classmethod
    def validate_health_port(cls, value: int) -> int:
        if value < 1 or value > 65535:
            raise ValueError("HEALTHCHECK_PORT must be between 1 and 65535")
        return value

    @cached_property
    def enabled_tools(self) -> set[str]:
        return {entry.strip() for entry in self.mcp_enabled_tools.split(",") if entry.strip()}

    @cached_property
    def allowed_account_ids(self) -> set[str]:
        if not self.prisma_allowed_account_ids.strip():
            return set()
        return {
            entry.strip()
            for entry in self.prisma_allowed_account_ids.split(",")
            if entry.strip()
        }
