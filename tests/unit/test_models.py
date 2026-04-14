from __future__ import annotations

import pytest
from pydantic import ValidationError

from prisma_cloud_mcp.errors import MCPError
from prisma_cloud_mcp.models import (
    AlertsListInput,
    PolicyGetInput,
    VulnerabilitiesListInput,
    parse_input,
)


def test_limit_default_and_bounds() -> None:
    parsed = AlertsListInput.model_validate({})
    assert parsed.limit == 50

    with pytest.raises(ValidationError):
        AlertsListInput.model_validate({"limit": 0})

    with pytest.raises(ValidationError):
        AlertsListInput.model_validate({"limit": 201})


def test_policy_id_required() -> None:
    with pytest.raises(ValidationError):
        PolicyGetInput.model_validate({"policy_id": ""})


def test_cve_validation() -> None:
    parsed = VulnerabilitiesListInput.model_validate({"cve": "CVE-2024-12345"})
    assert parsed.cve == "CVE-2024-12345"

    with pytest.raises(ValidationError):
        VulnerabilitiesListInput.model_validate({"cve": "NOT-CVE"})


def test_parse_input_enforces_server_max_limit() -> None:
    with pytest.raises(MCPError) as exc:
        parse_input(AlertsListInput, {"limit": 999}, default_limit=50, max_limit=200)
    assert exc.value.error_type == "validation_error"
