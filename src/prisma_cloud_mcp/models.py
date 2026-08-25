from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from prisma_cloud_mcp.errors import MCPError

CloudType = Literal["aws", "azure", "gcp", "alibaba_cloud", "oci"]
SeverityType = Literal["low", "medium", "high", "critical"]


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CommonListFilters(StrictBaseModel):
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None
    limit: int = 50
    cursor: str | None = None
    cloud: CloudType | None = None
    severity: SeverityType | None = None

    @field_validator("limit")
    @classmethod
    def validate_limit(cls, value: int) -> int:
        if value < 1 or value > 200:
            raise ValueError("limit must be between 1 and 200")
        return value


class AlertsListInput(CommonListFilters):
    status: Literal["open", "resolved", "dismissed"] | None = None
    account_id: str | None = None
    policy_id: str | None = None


class AssetsSearchInput(CommonListFilters):
    query: str
    asset_types: (
        list[
            Literal[
                "vm",
                "container",
                "kubernetes",
                "iam",
                "storage",
                "database",
                "serverless",
                "network",
            ]
        ]
        | None
    ) = None
    account_id: str | None = None

    @field_validator("query")
    @classmethod
    def validate_query(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.lower().startswith("config from"):
            raise ValueError(
                "query must be a config RQL statement, e.g. "
                'config from cloud.resource where cloud.type = "azure"'
            )
        return cleaned


class ComplianceSummaryInput(StrictBaseModel):
    framework: Literal["cis", "nist", "pci_dss", "iso_27001", "soc2", "custom"] | None = None
    cloud: CloudType | None = None
    account_id: str | None = None
    from_: datetime | None = Field(default=None, alias="from")
    to: datetime | None = None


class VulnerabilitiesListInput(CommonListFilters):
    resource_type: Literal["host", "container_image"] | None = None
    fix_available: bool | None = None
    package: str | None = None
    cve: str | None = None

    @field_validator("cve")
    @classmethod
    def validate_cve(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.startswith("CVE-"):
            raise ValueError("cve must match CVE-YYYY-NNNN")
        return value


class PoliciesListInput(CommonListFilters):
    policy_type: Literal["config", "network", "iam", "runtime", "vulnerability"] | None = None
    enabled_only: bool = True


class PolicyGetInput(StrictBaseModel):
    policy_id: str

    @field_validator("policy_id")
    @classmethod
    def validate_policy_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("policy_id must not be empty")
        return value.strip()


ModelT = TypeVar("ModelT", bound=StrictBaseModel)


def parse_input(
    model_type: type[ModelT],
    payload: dict[str, Any],
    default_limit: int,
    max_limit: int,
) -> ModelT:
    try:
        merged = dict(payload)
        if "limit" in model_type.model_fields and "limit" not in merged:
            merged["limit"] = default_limit
        parsed = model_type.model_validate(merged)
        if "limit" in model_type.model_fields:
            limit_value = parsed.model_dump().get("limit")
            if isinstance(limit_value, int) and limit_value > max_limit:
                raise MCPError(
                    "validation_error",
                    f"limit must be <= {max_limit}",
                    False,
                    {"limit": limit_value, "max_limit": max_limit},
                )
        return parsed
    except MCPError:
        raise
    except Exception as exc:  # pydantic ValidationError and similar
        raise MCPError(
            "validation_error",
            "Invalid tool input",
            False,
            {"reason": str(exc)},
        ) from exc


def response_envelope(
    *,
    items: list[dict[str, Any]],
    next_cursor: str | None,
    limit: int,
    request_id: str,
    cached: bool,
    duration_ms: float,
) -> dict[str, Any]:
    return {
        "items": items,
        "page": {"next_cursor": next_cursor, "returned": len(items), "limit": limit},
        "meta": {
            "request_id": request_id,
            "source": "prisma-cloud",
            "cached": cached,
            "duration_ms": round(duration_ms, 2),
        },
    }
