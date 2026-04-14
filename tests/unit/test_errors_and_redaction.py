from __future__ import annotations

from prisma_cloud_mcp.errors import map_http_error
from prisma_cloud_mcp.security import Redactor


def test_http_error_mapping() -> None:
    assert map_http_error(status_code=401).error_type == "auth_error"
    assert map_http_error(status_code=429).error_type == "rate_limited"
    assert map_http_error(status_code=500).error_type == "upstream_error"
    assert map_http_error(status_code=404).error_type == "not_found"


def test_redaction_masks_sensitive_fields() -> None:
    payload = {
        "token": "abc",
        "nested": {"secret_key": "def", "safe": "ok"},
        "items": [{"accessKey": "ghi"}],
    }
    redacted = Redactor().redact(payload)
    assert redacted["token"] == "***REDACTED***"
    assert redacted["nested"]["secret_key"] == "***REDACTED***"
    assert redacted["nested"]["safe"] == "ok"
    assert redacted["items"][0]["accessKey"] == "***REDACTED***"
