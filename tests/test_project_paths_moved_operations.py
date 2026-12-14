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
    (EXEC, "get", P + "/harness/sessions"),
    (EXEC, "get", P + "/harness/sessions/{session_id}"),
    (EXEC, "post", P + "/harness/sessions/{session_id}/backfill"),
    (EXEC, "post", P + "/harness/sessions/{session_id}/events"),
    (EXEC, "post", P + "/harness/telemetry/v1/logs"),
    (EXEC, "post", P + "/harness/telemetry/v1/metrics"),
    (AGENTS, "post", P + "/model-parameters"),
    (EXEC, "get", P + "/search"),
    (EXEC, "get", P + "/traces/experiments/{experiment_id}/graphs"),
    (EXEC, "get", P + "/traces/graphs/{graph_id}"),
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
