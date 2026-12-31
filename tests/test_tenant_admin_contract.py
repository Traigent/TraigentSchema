"""Tenant administration: tenants, memberships and single sign-on configuration."""

from __future__ import annotations

from typing import Any

import pytest

from tests._schema_refs import SCHEMA_ID_BASE, build_registry, load_json, ref_errors
from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir()
INVENTORY = "tenants/tenant_admin_endpoints.json"
ROOT = "/api/v1beta/admin/tenants"
TENANT = ROOT + "/{tenant_id}"

OPERATIONS = {
    (ROOT, "get"): "enterprise_admin.list_tenants",
    (ROOT, "post"): "enterprise_admin.create_tenant",
    (TENANT, "get"): "enterprise_admin.get_tenant",
    (TENANT, "patch"): "enterprise_admin.update_tenant",
    (TENANT + "/memberships", "get"): "enterprise_admin.list_tenant_memberships",
    (TENANT + "/memberships", "post"): "enterprise_admin.create_tenant_membership",
    (TENANT + "/memberships/{membership_id}", "patch"): "enterprise_admin.update_tenant_membership",
    (TENANT + "/sso", "get"): "enterprise_admin.get_tenant_sso_config",
    (TENANT + "/sso", "put"): "enterprise_admin.upsert_tenant_sso_config",
}

WHEN = "2026-01-02T03:04:05+00:00"
TENANT_RECORD = {
    "id": "tenant_example",
    "name": "Example",
    "slug": "example",
    "status": "active",
    "tier": "professional",
    "quotas": {"seats": 5},
    "metadata": {},
    "optimization_only": False,
    "created_by": "user_example",
    "updated_by": None,
    "created_at": WHEN,
    "updated_at": WHEN,
    "membership_count": 1,
    "has_sso_config": True,
}
MEMBERSHIP = {
    "id": "membership_example",
    "tenant_id": "tenant_example",
    "user_id": "user_example",
    "role": "member",
    "status": "active",
    "is_default": False,
    "created_by": "user_example",
    "updated_by": "user_example",
    "created_at": WHEN,
    "updated_at": WHEN,
    "user": {"id": "user_example", "email": "person@example.com", "name": None},
}
SSO = {
    "id": "sso_example",
    "tenant_id": "tenant_example",
    "provider_type": "oidc",
    "enabled": True,
    "enforce_sso": False,
    "require_idp_mfa": False,
    "settings": {"client_id": "example-client", "client_secret": "__REDACTED__"},
    "allowed_domains": ["example.com"],
    "created_by": "user_example",
    "updated_by": "user_example",
    "created_at": WHEN,
    "updated_at": WHEN,
    "redirect_uri": "https://api.example.com/callback",
}
PAGINATION = {
    "page": 1,
    "per_page": 20,
    "total": 1,
    "total_pages": 1,
    "has_next": False,
    "has_prev": False,
}


def _ok(message: str, data: Any) -> dict[str, Any]:
    return {"success": True, "message": message, "data": data}


def _page(message: str, item: dict[str, Any]) -> dict[str, Any]:
    return _ok(message, {"items": [item], "pagination": PAGINATION})


# schema file -> (good, bad, bad)
CASES: dict[str, tuple[Any, Any, Any]] = {
    "tenant_list_response_schema.json": (
        _page("Tenants retrieved successfully", TENANT_RECORD),
        _page("Tenants retrieved successfully", {**TENANT_RECORD, "extra": 1}),
        _ok("Tenants retrieved successfully", {"items": []}),
    ),
    "tenant_create_response_schema.json": (
        _ok("Tenant created successfully", TENANT_RECORD),
        _ok("Tenant created successfully", {**TENANT_RECORD, "tier": "other"}),
        _ok("Tenant created successfully", None),
    ),
    "tenant_read_response_schema.json": (
        _ok("Tenant retrieved successfully", TENANT_RECORD),
        _ok("Tenant retrieved successfully", {**TENANT_RECORD, "membership_count": -1}),
        TENANT_RECORD,
    ),
    "tenant_update_response_schema.json": (
        _ok("Tenant updated successfully", TENANT_RECORD),
        _ok("Tenant updated successfully", {**TENANT_RECORD, "status": "unknown"}),
        _ok("Tenant updated successfully", {"id": "tenant_example"}),
    ),
    "tenant_membership_list_response_schema.json": (
        _page("Tenant memberships retrieved successfully", MEMBERSHIP),
        _page("Tenant memberships retrieved successfully", {**MEMBERSHIP, "role": "guest"}),
        _ok("Tenant memberships retrieved successfully", []),
    ),
    "tenant_membership_create_response_schema.json": (
        _ok("Tenant membership created successfully", MEMBERSHIP),
        _ok(
            "Tenant membership created successfully",
            {**MEMBERSHIP, "user": {**MEMBERSHIP["user"], "password": "x"}},
        ),
        _ok("Tenant membership created successfully", {**MEMBERSHIP, "status": "gone"}),
    ),
    "tenant_membership_update_response_schema.json": (
        _ok("Tenant membership updated successfully", {**MEMBERSHIP, "user": None}),
        _ok("Tenant membership updated successfully", {**MEMBERSHIP, "is_default": "no"}),
        _ok("Tenant membership updated successfully", None),
    ),
    "tenant_sso_config_read_response_schema.json": (
        _ok("Tenant SSO config retrieved successfully", None),
        _ok(
            "Tenant SSO config retrieved successfully",
            {**SSO, "settings": {"client_secret": "plain-value"}},
        ),
        _ok("Tenant SSO config retrieved successfully", {**SSO, "provider_type": "other"}),
    ),
    "tenant_sso_config_update_response_schema.json": (
        _ok("Tenant SSO config updated successfully", SSO),
        _ok("Tenant SSO config updated successfully", {**SSO, "client_secret": "plain-value"}),
        _ok("Tenant SSO config updated successfully", None),
    ),
    "tenant_create_request_schema.json": (
        {"name": "Example", "slug": "example"},
        {"name": "Example"},
        {"name": "Example", "slug": "example", "optimization_only": True},
    ),
    "tenant_update_request_schema.json": (
        {"name": "Example", "tier": None},
        {},
        {"name": None},
    ),
    "tenant_membership_create_request_schema.json": (
        {"email": "person@example.com", "role": "viewer"},
        {"email": "person@example.com", "user_id": "user_example"},
        {"role": "member"},
    ),
    "tenant_membership_update_request_schema.json": (
        {"role": "admin", "expected_role": "member"},
        {"expected_role": "member"},
        {"role": "guest"},
    ),
    "tenant_sso_config_request_schema.json": (
        {"provider_type": "oidc", "allowed_domains": ["example.com"]},
        {"enabled": True},
        {"provider_type": "oidc", "unknown": 1},
    ),
    "tenant_admin_validation_error_schema.json": (
        {
            "success": False,
            "message": "Invalid tenant create payload",
            "error": "Invalid tenant create payload",
            "error_code": "VALIDATION_ERROR",
            "details": {"errors": [{"loc": ["name"], "msg": "Field required", "type": "missing"}]},
        },
        {
            "success": False,
            "message": "m",
            "error": "e",
            "error_code": "VALIDATION_ERROR",
            "details": {"errors": [{"loc": ["name"], "msg": "m", "type": "t", "input": "x"}]},
        },
        {"success": False, "message": "m", "error": "e", "error_code": "VALIDATION_ERROR"},
    ),
}


@pytest.fixture(scope="module")
def registry():
    return build_registry()


@pytest.fixture(scope="module")
def inventory() -> dict[str, Any]:
    return load_json(SCHEMAS / INVENTORY)


def test_inventory_is_listed_and_declares_exactly_the_nine_operations(inventory) -> None:
    listed = [
        m["paths_file"] for m in load_json(SCHEMAS / "mep_endpoints.json")["x-endpoint-modules"]
    ]
    assert f"./{INVENTORY}" in listed
    declared = {
        (path, method): operation["operationId"]
        for path, item in inventory["paths"].items()
        for method, operation in item.items()
    }
    assert declared == OPERATIONS
    for item in inventory["paths"].values():
        for operation in item.values():
            assert "x-asserted-against-backend" not in operation


def _refs(node: Any):
    if isinstance(node, dict):
        if "$ref" in node:
            yield node["$ref"]
        for value in node.values():
            yield from _refs(value)
    elif isinstance(node, list):
        for value in node:
            yield from _refs(value)


def test_every_ref_resolves(registry, inventory) -> None:
    resolver = registry.resolver(base_uri=SCHEMA_ID_BASE + INVENTORY)
    refs = set(_refs(inventory))
    assert refs
    for ref in refs:
        resolver.lookup(ref)


@pytest.mark.parametrize("name", sorted(CASES))
def test_one_good_body_passes_and_two_bad_bodies_fail(registry, name: str) -> None:
    good, first_bad, second_bad = CASES[name]
    ref = f"{SCHEMA_ID_BASE}tenants/{name}"
    assert ref_errors(registry, ref, good) == []
    assert ref_errors(registry, ref, first_bad)
    assert ref_errors(registry, ref, second_bad)
