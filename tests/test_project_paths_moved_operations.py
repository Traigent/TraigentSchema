"""Operations moved to project paths: declared there, absent at the root."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

SCHEMAS = Path(__file__).resolve().parent.parent / "traigent_schema" / "schemas"
P = "/api/v1/projects/{project_id}"

EXEC = "execution/execution_endpoints.json"
IDENT = "datasets/content_identity_endpoints.json"
AGENTS = "agents/agents_endpoints.json"

ADDED = [
    (IDENT, "get", P + "/datasets/versions/by-root/{root}"),
    (EXEC, "get", P + "/harness/sessions/{session_id}"),
    (EXEC, "post", P + "/harness/sessions/{session_id}/backfill"),
    (EXEC, "post", P + "/harness/sessions/{session_id}/events"),
    (EXEC, "post", P + "/harness/telemetry/v1/logs"),
    (EXEC, "post", P + "/harness/telemetry/v1/metrics"),
    (AGENTS, "post", P + "/model-parameters"),
    (EXEC, "get", P + "/search"),
]

REMOVED = [
    "/api/v1/datasets/{dataset_id}/public-benchmark",
    "/api/v1/datasets/{dataset_id}/versions/{version_id}/content-identity",
    "/api/v1/datasets/versions/by-root/{dataset_root}",
    "/api/v1/model-parameters",
    "/api/v1/traces/graphs/{graph_id}",
    "/api/v1/traces/experiments/{experiment_id}/graphs",
    "/api/v1/harness/sessions",
    "/api/v1/harness/sessions/{session_id}",
    "/api/v1/harness/sessions/{session_id}/backfill",
    "/api/v1/harness/sessions/{session_id}/events",
    "/api/v1/harness/telemetry/v1/logs",
    "/api/v1/harness/telemetry/v1/metrics",
    "/api/v1/search",
    # deleted by the backend with no successor; also absent at the project address
    P + "/traces/graphs/{graph_id}",
    P + "/traces/experiments/{experiment_id}/graphs",
    P + "/harness/sessions",
]


def _paths(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))["paths"]


@pytest.mark.parametrize("name,method,path", ADDED)
def test_moved_operation_is_declared_under_the_project(name, method, path):
    op = _paths(name)[path][method]
    params = {p["name"]: p for p in op["parameters"]}
    assert params["project_id"]["in"] == "path" and params["project_id"]["required"] is True
    assert "429" in op["responses"]


@pytest.mark.parametrize("path", REMOVED)
def test_root_declaration_is_gone(path):
    for name in (EXEC, IDENT, AGENTS, "datasets/datasets_endpoints.json"):
        assert path not in _paths(name), (name, path)


def test_search_requires_the_query_text():
    op = _paths(EXEC)[P + "/search"]["get"]
    params = {p["name"]: p for p in op["parameters"] if p["in"] == "query"}
    assert set(params) == {"q", "resources", "limit", "page"}
    assert params["q"]["required"] is True


@pytest.mark.parametrize("name,method,path", [row for row in ADDED if "harness" in row[2] or row[2].endswith("/search")])
def test_shapes_taken_from_the_handlers_are_not_marked_unasserted(name, method, path):
    op = _paths(name)[path][method]
    assert "x-asserted-against-backend" not in op
    assert "200" in op["responses"] or "201" in op["responses"]


def test_harness_writes_declare_request_bodies():
    paths = _paths(EXEC)
    for suffix in ("/sessions/{session_id}/backfill", "/sessions/{session_id}/events", "/telemetry/v1/logs", "/telemetry/v1/metrics"):
        body = paths[P + "/harness" + suffix]["post"]["requestBody"]
        assert body["required"] is True
        assert body["content"]["application/json"]["schema"] != {"type": "object"}


DATASETS = "datasets/datasets_endpoints.json"
ALL_SEVENTEEN = ADDED + [
    (DATASETS, "get", P + "/datasets/{dataset_id}/versions"),
    (DATASETS, "post", P + "/datasets/{dataset_id}/versions"),
    (DATASETS, "get", P + "/datasets/{dataset_id}/versions/{version_id}"),
    (DATASETS, "get", P + "/datasets/{dataset_id}/versions/{version_id}/snapshot"),
    (IDENT, "get", P + "/datasets/{dataset_id}/versions/{version_id}/content-identity"),
    (IDENT, "put", P + "/datasets/{dataset_id}/public-benchmark"),
]


def test_the_fourteen_operations_are_all_listed():
    assert len(ALL_SEVENTEEN) == 14 and len({(m, p) for _n, m, p in ALL_SEVENTEEN}) == 14


@pytest.mark.parametrize("name,method,path", ALL_SEVENTEEN)
def test_project_guard_denial_is_the_closed_not_found_problem(name, method, path):
    response = _paths(name)[path][method]["responses"]["404"]
    schema = response["content"]["application/problem+json"]["schema"]
    assert schema["$ref"].endswith("configuration_run_problem_schema.json#/definitions/NotFoundProblem")


@pytest.mark.parametrize("name,method,path", ALL_SEVENTEEN)
def test_no_403_describes_a_project_role_denial(name, method, path):
    description = _paths(name)[path][method]["responses"].get("403", {}).get("description", "")
    assert "viewer role denied" not in description
    assert "editor role denied" not in description


def test_search_blank_text_and_unknown_type_are_422_validation_errors():
    responses = _paths(EXEC)[P + "/search"]["get"]["responses"]
    assert responses["422"]["content"]["application/json"]["schema"]["$ref"].endswith("validation_error_schema.json")
    assert "text" not in responses["400"]["description"].lower()


def test_search_resources_pattern_allows_whitespace_after_commas():
    import re

    op = _paths(EXEC)[P + "/search"]["get"]
    pattern = next(p for p in op["parameters"] if p["name"] == "resources")["schema"]["pattern"]
    assert re.search(pattern, "agents, experiments")
    assert re.search(pattern, "agents")
    assert not re.search(pattern, "agents,bogus")


def test_model_parameters_create_201_is_the_success_envelope_and_unknown_model_is_404():
    op = _paths(AGENTS)[P + "/model-parameters"]["post"]
    created = json.loads((SCHEMAS / "agents/standalone_model_parameters_create_response_schema.json").read_text(encoding="utf-8"))
    assert created["required"] == ["success", "message", "data"]
    assert set(created["properties"]["data"]["required"]) == {"modelParametersId", "modelParameters"}
    assert "modelId" in op["responses"]["404"]["description"]


def test_hook_event_optional_fields_accept_null():
    op = _paths(EXEC)[P + "/harness/sessions/{session_id}/events"]["post"]
    props = op["requestBody"]["content"]["application/json"]["schema"]["properties"]
    for name in ("session_id", "harness_name", "reason", "tool_name", "error_category", "repo_id_hash", "branch_category"):
        assert "null" in props[name]["type"], name


@pytest.mark.parametrize("name,method,path", ALL_SEVENTEEN)
def test_middleware_401_and_404_declare_the_application_json_envelope(name, method, path):
    """The security middleware answers before the project guard, with the error envelope."""
    responses = _paths(name)[path][method]["responses"]
    for status in ("401", "404"):
        schema = responses[status]["content"]["application/json"]["schema"]
        assert schema["$ref"].endswith("error_envelope_schema.json"), (path, status)
