"""Pins the production requirement create, revise and retire operations to path, id and shape."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from jsonschema import Draft7Validator

from tests._schema_refs import SCHEMA_ID_BASE, build_registry
from traigent_schema.utils import get_schemas_dir

SCHEMAS = Path(get_schemas_dir())
P = "/api/v1/projects/{project_id}"
WRITES_FILE = json.loads(
    (SCHEMAS / "production_requirements/production_requirement_write_endpoints.json").read_text()
)
WRITES = WRITES_FILE["paths"]
COMPONENTS = WRITES_FILE["components"]["schemas"]
REQ = P + "/production-requirements"
WRITES_ID = SCHEMA_ID_BASE + "production_requirements/production_requirement_write_endpoints.json"
RETIRED_V1BETA = [
    "/api/v1beta/projects/{project_id}/production-requirements",
    "/api/v1beta/projects/{project_id}/production-requirements/{head_id}/revisions",
    "/api/v1beta/projects/{project_id}/production-requirements/{head_id}/retire",
]


def _catch_all_500_body() -> dict:
    schema = json.loads((SCHEMAS / "global_error_schema.json").read_text())
    sample = {"success": False, "error": "Internal server error", "code": "INTERNAL_ERROR"}
    assert set(schema["required"]) == set(sample)
    return sample


def test_the_three_writes_are_declared_at_the_project_address() -> None:
    assert set(WRITES) == {REQ, REQ + "/{head_id}/revisions", REQ + "/{head_id}/retire"}
    assert not set(WRITES) & set(RETIRED_V1BETA)


WRITE_OPS = [
    (REQ, "project_production_requirements.create_project_requirement", ["project_id"]),
    (
        REQ + "/{head_id}/revisions",
        "project_production_requirements.revise_project_requirement",
        ["project_id", "head_id"],
    ),
    (
        REQ + "/{head_id}/retire",
        "project_production_requirements.retire_project_requirement",
        ["project_id", "head_id"],
    ),
]


@pytest.mark.parametrize("path,op_id,params", WRITE_OPS)
def test_requirement_writes_pin_path_id_and_response(path, op_id, params) -> None:
    assert set(WRITES[path]) == {"post"}
    op = WRITES[path]["post"]
    assert op["operationId"] == op_id
    assert [p["name"] for p in op["parameters"]] == [*params, "Idempotency-Key"]
    assert "role editor" in op["description"]
    # 422 is not declared: a body that fails validation answers 400, never 422.
    assert set(op["responses"]) == {
        "201",
        "400",
        "401",
        "403",
        "404",
        "409",
        "429",
        "500",
        "503",
    }
    validator = Draft7Validator(
        {"$id": WRITES_ID, **op["responses"]["500"]["content"]["application/json"]["schema"]},
        registry=build_registry(),
    )
    catch_all = _catch_all_500_body()
    assert validator.is_valid(catch_all)
    assert not validator.is_valid({**catch_all, "message": "echoed", "detail": "x"})
    assert not validator.is_valid({**catch_all, "echo": "client value"})
    created = op["responses"]["201"]["content"]["application/json"]["schema"]
    assert created == {"$ref": "#/components/schemas/ProductionRequirement"}


def test_requirement_response_is_closed_and_complete() -> None:
    schema = COMPONENTS["ProductionRequirement"]
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == set(schema["properties"])
    assert {"head_id", "revision_id", "revision_number", "status", "created_at"} <= set(
        schema["properties"]
    )
    assert schema["properties"]["status"]["enum"] == ["active", "retired"]


def test_requirement_request_bodies() -> None:
    create = COMPONENTS["CreateProductionRequirementRequest"]
    assert create["additionalProperties"] is False
    assert set(create["required"]) == {
        "agent_id",
        "kind",
        "latency_threshold_ms",
        "max_violation_rate",
    }
    assert create["properties"]["kind"]["enum"] == ["latency_violation_rate"]
    revise = COMPONENTS["ReviseProductionRequirementRequest"]
    assert revise["required"] == ["expected_current_revision_id"]
    assert revise["additionalProperties"] is False
    assert not {"kind", "latency_threshold_ms", "environment", "agent_id"} & set(
        revise["properties"]
    )
    retire = COMPONENTS["RetireProductionRequirementRequest"]
    assert retire["required"] == ["expected_current_revision_id"]
    assert set(retire["properties"]) == {"expected_current_revision_id"}


def test_requirement_errors_are_closed_codes() -> None:
    for status in ("400", "401", "403", "404", "409"):
        err = COMPONENTS["ProductionRequirementError" + status]
        assert err["additionalProperties"] is False
        assert err["properties"]["error"]["enum"] == err["properties"]["error_code"]["enum"]
    assert (
        "revision_conflict"
        in COMPONENTS["ProductionRequirementError409"]["properties"]["error"]["enum"]
    )


def test_requirement_environment_matches_the_service_rules() -> None:
    import re

    env = COMPONENTS["CreateProductionRequirementRequest"]["properties"]["environment"]
    assert env["type"] == "string"
    assert env["minLength"] == 1
    assert "maxLength" not in env
    assert "cannot express" in env["description"]
    pattern = re.compile(env["pattern"])
    for ok in ("production", "staging-1", "  prod  ", "a\u200db"):
        assert pattern.search(ok), ok
    for bad in (
        " ",
        "\t  ",
        "",
        "a\x00b",
        "a\x1fb",
        "a\x7fb",
        "a\x85b",
        "a\u2028b",
        "a\u200bb",
        "a\u202eb",
        "\ufeffa",
        "a\u061cb",
    ):
        assert not pattern.search(bad), repr(bad)


@pytest.mark.parametrize("path,op_id,params", WRITE_OPS)
def test_requirement_writes_declare_the_idempotency_layer(path, op_id, params) -> None:
    op = WRITES[path]["post"]
    header = next(p for p in op["parameters"] if p["name"] == "Idempotency-Key")
    assert header["in"] == "header"
    assert header["required"] is False
    assert header["schema"]["maxLength"] == 200
    mw = {"$ref": "#/components/schemas/IdempotencyMiddlewareError"}
    for status in ("400", "409"):
        service = "ProductionRequirementError" + status
        any_of = op["responses"][status]["content"]["application/json"]["schema"]["oneOf"]
        assert {"$ref": "#/components/schemas/" + service} in any_of
        assert mw in any_of
    assert op["responses"]["503"]["content"]["application/json"]["schema"] == mw


def test_idempotency_middleware_error_is_closed_with_free_text_values() -> None:
    err = COMPONENTS["IdempotencyMiddlewareError"]
    assert err["additionalProperties"] is False
    assert set(err["required"]) == {"error", "message"} == set(err["properties"])
    for name in ("error", "message"):
        assert err["properties"][name] == {"type": "string"}, name


@pytest.mark.parametrize("path,op_id,params", WRITE_OPS)
def test_idempotency_retry_after_is_optional(path, op_id, params) -> None:
    op = WRITES[path]["post"]
    header = next(p for p in op["parameters"] if p["name"] == "Idempotency-Key")
    assert "may carry Retry-After" in header["description"]


def test_write_module_is_registered_in_mep_endpoints() -> None:
    mep = json.loads((SCHEMAS / "mep_endpoints.json").read_text())
    assert "./production_requirements/production_requirement_write_endpoints.json" in json.dumps(mep)
