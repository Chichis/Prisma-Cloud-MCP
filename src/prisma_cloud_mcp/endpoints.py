from __future__ import annotations

import json
from typing import Any

from prisma_cloud_mcp.errors import MCPError

EndpointMap = dict[str, tuple[str, str]]

# Served by the tenant's Compute console (CWPP), which has its own base URL and its own
# login. Every other key is CSPM.
COMPUTE_ENDPOINT_KEYS = frozenset({"vulnerabilities_images", "vulnerabilities_hosts"})

DEFAULT_ENDPOINTS: EndpointMap = {
    "alerts_list": ("POST", "/v2/alert"),
    "assets_search": ("POST", "/search/config"),
    "assets_search_page": ("POST", "/search/config/page"),
    "compliance_summary": ("GET", "/compliance/posture"),
    "vulnerabilities_images": ("GET", "/api/v1/images"),
    "vulnerabilities_hosts": ("GET", "/api/v1/hosts"),
    "policies_list": ("GET", "/policy"),
    "policy_get": ("GET", "/policy/{policyId}"),
}

def load_endpoints(*, endpoint_overrides_json: str) -> EndpointMap:
    merged = dict(DEFAULT_ENDPOINTS)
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
        "endpoints": {
            key: {"method": method, "path": path}
            for key, (method, path) in DEFAULT_ENDPOINTS.items()
        }
    }

