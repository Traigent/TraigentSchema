"""Contract tests for the platform-admin tenant quota-overrides operations."""

from __future__ import annotations

import json

import pytest

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir()
ENDPOINTS = SCHEMAS / "billing" / "admin_quota_overrides_endpoints.json"
PATH = "/api/v1/admin/tenants/{tenant_id}/quota-overrides"
REQUEST = "admin_quota_overrides_update_request_schema"
RESPONSE = "admin_quota_overrides_response_schema"


def _paths() -> dict:
    return json.loads(ENDPOINTS.read_text(encoding="utf-8"))["paths"]


def _response(version: str | None = "2026-12-08T10:00:00.123456") -> dict:
    return {
        "success": True,
        "message": "Quota overrides retrieved successfully",
        "data": {
            "tenant_id": "tenant-a",
            "grandfather_limits": {"trials": 200},
            "grandfather_expires_at": None,
            "effective_limits": {"trials": 200, "api_calls": 1000, "benchmarks": None},
            "version": version,
        },
    }


def test_both_operations_are_declared_with_register_ids() -> None:
    path = _paths()[PATH]
    assert set(path) == {"get", "patch"}
    assert path["get"]["operationId"] == "admin.get_tenant_quota_overrides"
    assert path["patch"]["operationId"] == "admin.update_tenant_quota_overrides"
    for method in ("get", "patch"):
        assert path[method]["parameters"][0]["name"] == "tenant_id"
        assert {"401", "403", "404", "409", "429", "500"} <= set(path[method]["responses"])
    assert {"400", "422"} <= set(path["patch"]["responses"])


def test_catalog_lists_the_endpoint_module() -> None:
    mep = json.loads((SCHEMAS / "mep_endpoints.json").read_text(encoding="utf-8"))
    files = {m["paths_file"] for m in mep["x-endpoint-modules"]}
    assert "./billing/admin_quota_overrides_endpoints.json" in files


@pytest.mark.parametrize("version", ["2026-12-08T10:00:00.123456", None])
def test_response_accepts_contract_shape(version: str | None) -> None:
    assert SchemaValidator().validate_json(_response(version), RESPONSE) == []


def test_response_rejects_unknown_resource_and_extra_fields() -> None:
    bad = _response()
    bad["data"]["grandfather_limits"] = {"made_up": 1}
    assert SchemaValidator().validate_json(bad, RESPONSE) != []
    extra = _response()
    extra["data"]["enforcement_mode"] = "enforce"
    assert SchemaValidator().validate_json(extra, RESPONSE) != []


@pytest.mark.parametrize(
    "body",
    [
        {
            "expected_version": None,
            "grandfather_limits": {"trials": -1, "api_calls": 10.5},
            "grandfather_expires_at": "2027-01-01T00:00:00Z",
        },
        {"expected_version": "v1", "grandfather_limits": {}, "grandfather_expires_at": None},
        {"expected_version": "v1", "clear": True},
    ],
)
def test_request_accepts_both_shapes(body: dict) -> None:
    assert SchemaValidator().validate_json(body, REQUEST) == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"grandfather_limits": {}, "grandfather_expires_at": None},
        {"expected_version": "v1", "clear": False},
        {"expected_version": "v1", "clear": True, "grandfather_limits": {}},
        {
            "expected_version": "v1",
            "grandfather_limits": {"trials": -2},
            "grandfather_expires_at": None,
        },
        {
            "expected_version": "v1",
            "grandfather_limits": {"made_up": 1},
            "grandfather_expires_at": None,
        },
        {
            "expected_version": "v1",
            "grandfather_limits": {},
            "grandfather_expires_at": None,
            "enforcement_mode": "enforce",
        },
    ],
)
def test_request_rejects_everything_else(body: dict) -> None:
    assert SchemaValidator().validate_json(body, REQUEST) != []
