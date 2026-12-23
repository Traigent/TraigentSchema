"""Refusals for a request that names a project the credential cannot use."""

from __future__ import annotations

from urllib.parse import urljoin

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import (
    SCHEMA_ID_BASE,
    build_registry,
    get_schemas_dir,
    load_json,
    ref_errors,
)

CLOSED = SCHEMA_ID_BASE + "closed_request_error_schema.json#/definitions/"
CONTEXT = SCHEMA_ID_BASE + "projects/project_context_error_schema.json"
CATALOG = "certification/process_records_endpoints.json"
RECORD = "/api/v1/projects/{project_id}/process-records/"
FORMER_MESSAGE = "API key is not scoped to the requested project"

MISMATCH = {
    "success": False,
    "message": (
        "This API key belongs to a different project than the one requested. "
        "Sign in again with the project set, or use a key of that project."
    ),
    "error": "API_KEY_PROJECT_MISMATCH",
    "error_code": "API_KEY_PROJECT_MISMATCH",
}
ACCESS_DENIED = {
    "success": False,
    "message": "API key project scope is invalid",
    "error": "PROJECT_ACCESS_DENIED",
    "error_code": "PROJECT_ACCESS_DENIED",
}


@pytest.fixture(scope="module")
def registry():
    return build_registry()


def test_the_mismatch_body_is_accepted(registry) -> None:
    assert ref_errors(registry, CLOSED + "ApiKeyProjectMismatch", MISMATCH) == []


@pytest.mark.parametrize(
    "change",
    [
        {"message": "Another message"},
        {"message": FORMER_MESSAGE},
        {"error": "PROJECT_ACCESS_DENIED"},
        {"error_code": "PROJECT_ACCESS_DENIED"},
        {"project_id": "project_demo"},
    ],
)
def test_the_mismatch_body_is_closed(registry, change: dict) -> None:
    assert ref_errors(registry, CLOSED + "ApiKeyProjectMismatch", {**MISMATCH, **change})


def test_access_denied_no_longer_carries_the_former_message(registry) -> None:
    ref = CLOSED + "ProjectAccessDenied"
    assert ref_errors(registry, ref, ACCESS_DENIED) == []
    assert ref_errors(registry, ref, {**ACCESS_DENIED, "message": FORMER_MESSAGE})


def test_project_context_codes_include_the_mismatch(registry) -> None:
    body = {"error_code": "API_KEY_PROJECT_MISMATCH", "message": MISMATCH["message"]}
    assert ref_errors(registry, CONTEXT, body) == []


def _record_refusals() -> list[dict]:
    document = load_json(get_schemas_dir() / CATALOG)
    paths = document["paths"]
    return [
        paths[RECORD + "{process_record_ref}"]["get"]["responses"]["403"]["content"][
            "application/json"
        ]["schema"],
        paths[RECORD + "verify"]["post"]["responses"]["403"]["content"]["application/json"][
            "schema"
        ],
        document["components"]["schemas"]["ProcessRecordWriteForbidden"],
    ]


def _absolute_refs(node, base: str):
    """Refs written inside a catalog are relative to the catalog file."""
    if isinstance(node, list):
        return [_absolute_refs(item, base) for item in node]
    if not isinstance(node, dict):
        return node
    out = {key: _absolute_refs(value, base) for key, value in node.items()}
    if "$ref" in out:
        out["$ref"] = urljoin(base, out["$ref"])
    return out


@pytest.mark.parametrize("position", range(3))
def test_process_record_refusals_accept_the_mismatch(registry, position: int) -> None:
    schema = _absolute_refs(_record_refusals()[position], SCHEMA_ID_BASE + CATALOG)
    validator = Draft7Validator(schema, registry=registry)
    assert validator.is_valid(MISMATCH)
    assert not validator.is_valid({**MISMATCH, "message": "Another message"})
    assert not validator.is_valid({**ACCESS_DENIED, "message": FORMER_MESSAGE})
