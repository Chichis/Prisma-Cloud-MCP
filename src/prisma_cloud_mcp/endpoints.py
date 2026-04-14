from __future__ import annotations

import json
from typing import Any

from prisma_cloud_mcp.errors import MCPError

EndpointMap = dict[str, tuple[str, str]]

DEFAULT_ENDPOINTS: EndpointMap = {
    "alerts_list": ("GET", "/v2/alert"),
    "assets_search": ("GET", "/v2/inventory"),
    "compliance_summary": ("GET", "/compliance/posture"),
    "vulnerabilities_list": ("GET", "/vulnerability/list"),
    "policies_list": ("GET", "/policy"),
    "policy_get": ("GET", "/policy/{policyId}"),
}

# Optional fallback profile for tenants that expose legacy/list endpoints with pluralized paths.
LEGACY_ENDPOINTS: EndpointMap = {
    "alerts_list": ("GET", "/v2/alerts"),
    "assets_search": ("GET", "/v2/inventory"),
    "compliance_summary": ("GET", "/compliance/posture"),
    "vulnerabilities_list": ("GET", "/vulnerabilities/list"),
    "policies_list": ("GET", "/policies"),
    "policy_get": ("GET", "/policy/{policyId}"),
}

ENDPOINT_PROFILES: dict[str, EndpointMap] = {
    "default": DEFAULT_ENDPOINTS,
    "legacy": LEGACY_ENDPOINTS,
}


def load_endpoints(
    *,
    profile: str,
    endpoint_overrides_json: str,
) -> EndpointMap:
    if profile not in ENDPOINT_PROFILES:
        raise MCPError(
            "validation_error",
            f"Unknown endpoint profile '{profile}'",
            False,
            {"allowed_profiles": sorted(ENDPOINT_PROFILES.keys())},
        )

    merged = dict(ENDPOINT_PROFILES[profile])
    if not endpoint_overrides_json.strip():
        return merged

    try:
        payload = json.loads(endpoint_overrides_json)
    except json.JSONDecodeError as exc:
        raise MCPError(
            "validation_error",
            "PRISMA_ENDPOINT_OVERRIDES_JSON is not valid JSON",
            False,
            {"reason": str(exc)},
        ) from exc

    if not isinstance(payload, dict):
        raise MCPError(
            "validation_error",
            "PRISMA_ENDPOINT_OVERRIDES_JSON must be an object",
            False,
            {},
        )

    for key, value in payload.items():
        if key not in merged:
            raise MCPError(
                "validation_error",
                f"Unknown endpoint override key '{key}'",
                False,
                {"known_keys": sorted(merged.keys())},
            )
        if not isinstance(value, dict):
            raise MCPError(
                "validation_error",
                f"Override for '{key}' must be an object",
                False,
                {},
            )
        method = value.get("method", merged[key][0])
        path = value.get("path", merged[key][1])
        if not isinstance(method, str) or not isinstance(path, str):
            raise MCPError(
                "validation_error",
                f"Override for '{key}' must have string 'method' and 'path'",
                False,
                {},
            )
        merged[key] = (method.upper(), path)

    return merged


def get_endpoint_mapping_help() -> dict[str, Any]:
    return {
        "profiles": {
            name: {key: {"method": method, "path": path} for key, (method, path) in mapping.items()}
            for name, mapping in ENDPOINT_PROFILES.items()
        }
    }

