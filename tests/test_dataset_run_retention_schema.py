"""A run keeps the dataset it used: the run record says which, and a used dataset is archived."""

import copy
import json

import pytest

from tests.test_experiment_run_record_response import PLAIN
from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

PROJECT = "/api/v1/projects/{project_id}"
DATASET = PROJECT + "/datasets/{dataset_id}"
RUN_DATASET = {
    "dataset_id": "dataset-1",
    "revision_at_start": 1,
    "changed_since": False,
    "version_id": None,
}


def _load(*parts: str) -> dict:
    return json.loads(get_schemas_dir().joinpath(*parts).read_text(encoding="utf-8"))


def _record_errors(dataset: object) -> list:
    return SchemaValidator(contract="backend").validate_json(
        {**PLAIN, "dataset": dataset}, "experiment_run_record_response_schema"
    )


@pytest.mark.parametrize(
    "dataset", [None, RUN_DATASET, {**RUN_DATASET, "version_id": "version-1", "changed_since": True}]
)
def test_the_run_record_names_the_dataset_it_started_from(dataset: object) -> None:
    assert _record_errors(dataset) == []


@pytest.mark.parametrize(
    "dataset",
    [
        {},
        "dataset-1",
        {**RUN_DATASET, "revision_at_start": 0},
        {**RUN_DATASET, "revision_at_start": None},
        {**RUN_DATASET, "version_id": 1},
        {**RUN_DATASET, "name": "x"},
        {k: v for k, v in RUN_DATASET.items() if k != "version_id"},
        {k: v for k, v in RUN_DATASET.items() if k != "changed_since"},
    ],
)
def test_the_run_dataset_is_closed(dataset: object) -> None:
    assert _record_errors(dataset)


def test_the_run_record_always_says_whether_it_has_a_dataset() -> None:
    body = copy.deepcopy(PLAIN)
    del body["dataset"]
    assert SchemaValidator(contract="backend").validate_json(
        body, "experiment_run_record_response_schema"
    )


def _delete_errors(body: dict) -> list:
    return SchemaValidator(contract="backend").validate_json(body, "dataset_delete_response_schema")


def test_deleting_a_dataset_answers_what_happened_to_it() -> None:
    responses = _load("datasets", "datasets_endpoints.json")["paths"][DATASET]["delete"][
        "responses"
    ]
    assert "204" not in responses
    assert responses["200"]["content"]["application/json"]["schema"] == {
        "$ref": "./dataset_delete_response_schema.json"
    }
    for outcome in ("archived", "deleted"):
        body = {
            "success": True,
            "message": f"Benchmark {outcome} successfully",
            "data": {"outcome": outcome},
        }
        assert _delete_errors(body) == []
        assert _delete_errors({**body, "data": {"outcome": "kept"}})
        assert _delete_errors({**body, "data": {"outcome": outcome, "runs": 1}})
        assert _delete_errors({**body, "extra": 1})


@pytest.mark.parametrize(
    "catalog, path, method",
    [
        ("datasets", DATASET, "patch"),
        ("datasets", DATASET + "/examples", "post"),
        ("datasets", DATASET + "/examples/{example_id}", "patch"),
        ("datasets", DATASET + "/examples/{example_id}", "delete"),
        ("datasets", DATASET + "/files", "post"),
        ("datasets", PROJECT + "/dataset-generations", "post"),
        (
            "observability",
            "/api/v1beta/projects/{project_id}/evaluation-datasets/{evaluation_dataset_id}/examples",
            "post",
        ),
        ("optimization", "/api/v1/sessions", "post"),
    ],
)
def test_a_content_write_to_an_archived_dataset_is_a_declared_409(
    catalog: str, path: str, method: str
) -> None:
    operation = _load(catalog, f"{catalog}_endpoints.json")["paths"][path][method]
    refusal = operation["responses"]["409"]
    assert "archived" in refusal["description"]
    assert refusal["content"]["application/json"]["schema"] == {
        "$ref": "../error_envelope_schema.json"
    }
