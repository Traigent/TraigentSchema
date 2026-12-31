"""Create, read and fill an example set, and create a dataset with queued generation."""

from __future__ import annotations

from typing import Any

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import SCHEMA_ID_BASE, build_registry, load_json
from traigent_schema.utils import get_schemas_dir

CATALOG_PATH = "datasets/datasets_endpoints.json"
CATALOG = load_json(get_schemas_dir() / CATALOG_PATH)
REGISTRY = build_registry()

SETS = "/api/v1/example-sets"
SET = "/api/v1/example-sets/{set_id}"
UPLOAD = "/api/v1/example-sets/{set_id}/upload"
GENERATE = "/api/v1/datasets/generate"
TIME = "2026-01-01T00:00:00+00:00"


def _errors(schema: dict, instance: Any) -> list[str]:
    validator = Draft7Validator(
        {"$id": SCHEMA_ID_BASE + CATALOG_PATH, "allOf": [schema]}, registry=REGISTRY
    )
    return [error.message for error in validator.iter_errors(instance)]


def _schema(path: str, method: str, status: str | None = None) -> dict:
    operation = CATALOG["paths"][path][method]
    holder = operation["requestBody"] if status is None else operation["responses"][status]
    return holder["content"]["application/json"]["schema"]


EXAMPLE_SET = {
    "id": "set_1",
    "example_set_id": "set_1",
    "tenant_id": "tenant_1",
    "project_id": "project_1",
    "agent_id": "agent_1",
    "name": "Greetings",
    "description": "",
    "type": "input-output",
    "selection_method": "all",
    "num_examples": None,
    "similarity_threshold": None,
    "tags": [],
    "created_at": "2026-01-01T00:00:00",
    "updated_at": "2026-01-01T00:00:00",
}
EXAMPLE = {
    "example_id": "example_1",
    "tenant_id": "tenant_1",
    "project_id": "project_1",
    "example_set_id": "set_1",
    "input": "hi",
    "output": "hello",
    "explanation": "",
    "tags": [],
}
DETAIL = {**EXAMPLE_SET, "examples": [EXAMPLE]}
UPLOADED = {
    "message": "Examples uploaded successfully",
    "stats": {"added": 1, "skipped": 1, "invalid": 0},
    "row_errors": [{"row": 2, "reason": "duplicate input"}],
}
GENERATED = {
    "success": True,
    "message": "Benchmark created and generation job queued",
    "data": {
        "status": "queued",
        "benchmark": {
            "id": "dataset_1",
            "dataset_id": "dataset_1",
            "benchmark_id": "dataset_1",
            "tenant_id": "tenant_1",
            "project_id": "project_1",
            "name": "greetings",
            "dataset_name": "greetings",
            "benchmark_name": "greetings",
            "label": "Short greetings",
            "description": "Short greetings",
            "type": "input-output",
            "use_case": "generation",
            "examples_count": 0,
            "has_examples": False,
            "external_generation_allowed": None,
            "examples": None,
            "metadata": {},
            "agent_types": [],
            "generator_config": {
                "config_id": "config_1",
                "benchmark_id": "dataset_1",
                "model_id": "model_1",
                "instructions": "Write greetings.",
                "context_type": "description",
                "context_source": "Short greetings",
                "parameters": None,
                "created_at": TIME,
                "updated_at": TIME,
            },
            "evaluator_config": None,
            "created_at": TIME,
            "updated_at": TIME,
            "archived_at": None,
        },
        "generation": {
            "job_id": "job_1",
            "session_id": "generation_1",
            "task_id": None,
            "tenant_id": "tenant_1",
            "project_id": "project_1",
            "benchmark_id": "dataset_1",
            "status": "queued",
            "progress": {"current_example": 0, "total_examples": 2},
            "result": None,
            "error": None,
            "retry_count": 0,
            "created_at": "2026-01-01T00:00:00",
            "updated_at": "2026-01-01T00:00:00",
            "started_at": None,
            "completed_at": None,
        },
    },
}
NEW_SET = {"name": "Greetings", "agent_id": "agent_1", "examples": [{"input": "hi"}]}
NEW_DATASET = {"description": "Short greetings", "use_case": "generation", "count": 2}


@pytest.mark.parametrize(
    ("path", "method", "operation_id"),
    [
        (SETS, "post", "createExampleSet"),
        (SET, "get", "getExampleSet"),
        (UPLOAD, "post", "uploadExampleSetExamples"),
        (GENERATE, "post", "generateDataset"),
    ],
)
def test_entry_is_declared(path: str, method: str, operation_id: str) -> None:
    operation = CATALOG["paths"][path][method]
    assert operation["operationId"] == operation_id
    assert "x-asserted-against-backend" not in operation


@pytest.mark.parametrize(
    ("path", "method", "status", "good"),
    [
        (SETS, "post", None, NEW_SET),
        (SETS, "post", "201", EXAMPLE_SET),
        (SET, "get", "200", DETAIL),
        (SET, "get", "404", {"success": False, "error": "Example set not found"}),
        (UPLOAD, "post", "200", UPLOADED),
        (GENERATE, "post", None, NEW_DATASET),
        (GENERATE, "post", "202", GENERATED),
    ],
)
def test_good_body_passes(path: str, method: str, status: str | None, good: dict) -> None:
    assert _errors(_schema(path, method, status), good) == []


@pytest.mark.parametrize(
    ("path", "method", "status", "bad"),
    [
        (SETS, "post", None, {"name": "Greetings"}),
        (SETS, "post", None, {**NEW_SET, "examples": [{"output": "hello"}]}),
        (SETS, "post", "201", {**EXAMPLE_SET, "examples": []}),
        (SETS, "post", "201", {**EXAMPLE_SET, "extra": 1}),
        (SET, "get", "200", EXAMPLE_SET),
        (SET, "get", "200", {**DETAIL, "examples": [{"input": "hi"}]}),
        (UPLOAD, "post", "200", {"message": "done"}),
        (UPLOAD, "post", "200", {**UPLOADED, "row_errors": [{"row": 2, "reason": "other"}]}),
        (GENERATE, "post", None, {"use_case": "generation"}),
        (GENERATE, "post", None, {**NEW_DATASET, "count": 101}),
        (GENERATE, "post", "202", {**GENERATED, "data": {"status": "queued"}}),
        (GENERATE, "post", "202", {**GENERATED, "extra": 1}),
    ],
)
def test_bad_body_fails(path: str, method: str, status: str | None, bad: dict) -> None:
    assert _errors(_schema(path, method, status), bad)
