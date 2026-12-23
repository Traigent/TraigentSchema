"""Contract of the auth context read."""

from __future__ import annotations

import copy

from tests._schema_refs import build_registry, load_json, ref_errors
from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir()
REF = "https://schemas.traigent.ai/auth/auth_context_response_schema.json"
REGISTRY = build_registry()
GOOD = {
    "success": True,
    "message": "ok",
    "data": {
        "principal": {"type": "api_key", "id": "key-1"},
        "tenant_id": "tenant-1",
        "credential": {
            "type": "api_key",
            "key_id": "key-1",
            "key_type": "user",
            "bound_project_id": None,
            "scopes": ["read"],
            "expires_at": None,
        },
    },
}


def test_the_entry_exists_and_names_the_response_schema() -> None:
    catalog = load_json(SCHEMAS / "auth" / "auth_endpoints.json")
    operation = catalog["paths"]["/api/v1/auth/context"]["get"]
    assert operation["operationId"] == "auth.get_auth_context"
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": "./auth_context_response_schema.json"}


def test_a_good_answer_passes() -> None:
    assert ref_errors(REGISTRY, REF, GOOD) == []


def test_key_material_is_not_a_field() -> None:
    body = copy.deepcopy(GOOD)
    body["data"]["credential"]["key"] = "value"
    assert ref_errors(REGISTRY, REF, body)


def test_the_bound_project_is_always_present() -> None:
    body = copy.deepcopy(GOOD)
    del body["data"]["credential"]["bound_project_id"]
    assert ref_errors(REGISTRY, REF, body)


def test_the_401_answer_may_omit_the_success_flag() -> None:
    catalog = load_json(SCHEMAS / "auth" / "auth_endpoints.json")
    responses = catalog["paths"]["/api/v1/auth/context"]["get"]["responses"]
    schema = responses["401"]["content"]["application/json"]["schema"]
    assert {"error", "message"} == set(schema["anyOf"][1]["required"])
