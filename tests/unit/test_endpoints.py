from __future__ import annotations

import pytest

from prisma_cloud_mcp.endpoints import load_endpoints
from prisma_cloud_mcp.errors import MCPError


def test_load_default_profile() -> None:
    endpoints = load_endpoints(profile="default", endpoint_overrides_json="")
    assert endpoints["alerts_list"] == ("GET", "/v2/alert")


def test_load_legacy_profile() -> None:
    endpoints = load_endpoints(profile="legacy", endpoint_overrides_json="")
    assert endpoints["policies_list"] == ("GET", "/policies")


def test_load_overrides() -> None:
    endpoints = load_endpoints(
        profile="default",
        endpoint_overrides_json='{"alerts_list": {"method": "POST", "path": "/v2/alert/search"}}',
    )
    assert endpoints["alerts_list"] == ("POST", "/v2/alert/search")


def test_invalid_override_key() -> None:
    with pytest.raises(MCPError) as exc:
        load_endpoints(
            profile="default",
            endpoint_overrides_json='{"unknown": {"method": "GET", "path": "/x"}}',
        )
    assert exc.value.error_type == "validation_error"

