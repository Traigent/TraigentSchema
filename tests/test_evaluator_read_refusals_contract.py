"""The refusals of the evaluator reads, as they are served."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).parent.parent / "traigent_schema" / "schemas"
ENDPOINTS = SCHEMAS / "observability" / "observability_endpoints.json"
BASE = "/api/v1/projects/{project_id}/evaluators/{evaluator_id}"
ADDRESSES = [BASE, BASE + "/versions", BASE + "/versions/{version_id}"]

BAD_QUERY = {
    "success": False,
    "message": "Invalid evaluation query parameters",
    "error": "version: Invalid value (uuid_parsing)",
    "error_code": "VALIDATION_ERROR",
    "details": {"version": ["Invalid value (uuid_parsing)"]},
}
NO_TENANT = {
    "success": False,
    "message": "tenant context required",
    "error": "TENANT_CONTEXT_REQUIRED",
    "error_code": "TENANT_CONTEXT_REQUIRED",
    "details": {"_global": ["Invalid request"]},
}


def _validator(address):
    resources = []
    for path in SCHEMAS.rglob("*.json"):
        contents = json.loads(path.read_text())
        if isinstance(contents, dict) and "$schema" in contents:
            resource = Resource.from_contents(contents)
            resources.append((path.resolve().as_uri(), resource))
            if "$id" in contents:
                resources.append((contents["$id"], resource))
    response = json.loads(ENDPOINTS.read_text())["paths"][address]["get"]["responses"]["422"]
    schema = {
        "$id": ENDPOINTS.resolve().as_uri(),
        **response["content"]["application/json"]["schema"],
    }
    return Draft7Validator(schema, registry=Registry().with_resources(resources))


@pytest.mark.parametrize("address", ADDRESSES)
@pytest.mark.parametrize("body", [BAD_QUERY, NO_TENANT])
def test_both_served_refusals_are_accepted(address, body):
    assert list(_validator(address).iter_errors(body)) == []


@pytest.mark.parametrize("address", ADDRESSES)
def test_an_invented_field_is_refused(address):
    assert not _validator(address).is_valid({**BAD_QUERY, "invented": 1})
