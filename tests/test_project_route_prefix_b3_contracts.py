"""Pins the project-scoped operations of the third route-prefix batch to path, id and shape."""

from __future__ import annotations

import json
from pathlib import Path

from traigent_schema.utils import get_schemas_dir

SCHEMAS = Path(get_schemas_dir())
P = "/api/v1/projects/{project_id}"


def _paths(rel: str) -> dict:
    return json.loads((SCHEMAS / rel).read_text())["paths"]


EXEC = _paths("execution/execution_endpoints.json")
OBS = _paths("observability/observability_endpoints.json")
RETIRED_V1BETA = [
    "/api/v1beta/projects/{project_id}/production-requirements",
    "/api/v1beta/projects/{project_id}/production-requirements/tvl-import",
    "/api/v1beta/projects/{project_id}/production-requirements/{head_id}/revisions",
    "/api/v1beta/projects/{project_id}/production-requirements/{head_id}/retire",
    "/api/v1beta/projects/{project_id}/experiments/{experiment_id}/export",
    "/api/v1beta/projects/{project_id}/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace",
    "/api/v1beta/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace",
]
FROM_TRACE = P + "/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace"
EXPORT = P + "/experiments/{experiment_id}/export"


def test_the_retired_beta_paths_are_not_declared() -> None:
    declared = set(EXEC) | set(OBS)
    assert not declared & set(RETIRED_V1BETA)


def test_export_takes_the_stored_experiment_id() -> None:
    op = EXEC[EXPORT]["get"]
    assert op["operationId"] == "experiment.export_experiment"
    params = {p["name"]: p for p in op["parameters"]}
    assert list(params) == ["project_id", "experiment_id", "format"]
    assert params["experiment_id"]["in"] == "path"
    assert params["experiment_id"]["schema"]["type"] == "string"
    assert "$ref" not in params["experiment_id"]["schema"]
    assert "stored experiment id" in params["experiment_id"]["description"]
    assert "is still served" in op["description"]
    assert "Replaces GET" not in op["description"]
    assert set(op["responses"]["200"]["content"]) == {
        "text/csv",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }


def test_from_trace_201_is_the_envelope_with_operation_id_and_role() -> None:
    op = OBS[FROM_TRACE]["post"]
    assert op["operationId"] == (
        "project_trace_datasets.create_evaluation_dataset_example_from_trace"
    )
    assert "role editor" in op["description"]
    names = [p["name"] for p in op["parameters"]]
    assert names == ["project_id", "evaluation_dataset_id"]
    schema = op["responses"]["201"]["content"]["application/json"]["schema"]
    assert set(schema["required"]) == {"success", "message", "data"}
    assert set(schema["properties"]) == {"success", "message", "data"}
    data = schema["properties"]["data"]
    assert "example_id" not in schema["properties"]
    assert {"example_id", "evaluation_dataset_id", "source_trace_id"} <= set(data["properties"])
    assert "data.source_trace_id" in data["properties"]["source_trace_id"]["description"]
    assert "top-level" not in data["properties"]["source_trace_id"]["description"]


def test_from_trace_lists_the_refusals_in_prose_without_a_403_body() -> None:
    op = OBS[FROM_TRACE]["post"]
    assert "403" not in op["responses"]
    for text in ("optimization", "observability read grant"):
        assert text in op["description"], text
    assert (
        "when dataset authoring is disabled for the deployment, requests from a login session"
        in op["description"]
    )
    assert "a project with dataset authoring disabled" not in op["description"]


def test_export_description_has_no_internal_rollout_label() -> None:
    description = EXEC[EXPORT]["get"]["description"]
    assert "a later backend cutover will enforce" in description
