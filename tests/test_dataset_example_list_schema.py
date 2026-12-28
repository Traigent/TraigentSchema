"""The stored examples of a dataset, and the mark on an example an upload manages."""

import json

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from traigent_schema.utils import get_schemas_dir

NAME = "dataset_example_list_response_schema.json"
PATH = "/api/v1/projects/{project_id}/datasets/{dataset_id}/examples"


def _load(*parts):
    return json.loads(get_schemas_dir().joinpath(*parts).read_text(encoding="utf-8"))


def _errors(item):
    documents = [_load("success_envelope_schema.json"), _load("pagination_schema.json")]
    registry = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in documents])
    body = {
        "success": True,
        "message": "ok",
        "data": {
            "items": [item],
            "pagination": {
                "page": 1,
                "per_page": 20,
                "total": 1,
                "total_pages": 1,
                "has_next": False,
                "has_prev": False,
            },
        },
    }
    return list(Draft7Validator(_load("datasets", NAME), registry=registry).iter_errors(body))


_EXAMPLE = {
    "example_id": "e1",
    "tenant_id": "t1",
    "project_id": "p1",
    "benchmark_id": "d1",
    "file": None,
    "generator_id": None,
    "input_text": "What is 2+2?",
    "expected_output": "4",
    "tags": None,
    "score": None,
    "status": None,
    "confidence": None,
    "created_at": "2026-01-01T00:00:00",
    "updated_at": None,
}


@pytest.mark.parametrize(
    "item",
    [
        _EXAMPLE,
        {**_EXAMPLE, "from_upload": True},
        {**_EXAMPLE, "from_upload": False},
        {key: value for key, value in _EXAMPLE.items() if key != "expected_output"},
    ],
)
def test_a_stored_example_conforms(item):
    assert _errors(item) == []


@pytest.mark.parametrize(
    "item",
    [
        {**_EXAMPLE, "from_upload": None},
        {**_EXAMPLE, "from_upload": "true"},
        {**_EXAMPLE, "run_rows": []},
        {key: value for key, value in _EXAMPLE.items() if key != "input_text"},
    ],
)
def test_an_example_outside_the_contract_is_refused(item):
    assert _errors(item)


def test_the_list_read_answers_this_schema_and_says_what_the_mark_means():
    response = _load("datasets", "datasets_endpoints.json")["paths"][PATH]["get"]["responses"]
    assert response["200"]["content"]["application/json"]["schema"] == {"$ref": f"./{NAME}"}
    mark = _load("datasets", NAME)["definitions"]["StoredExample"]["properties"]["from_upload"]
    assert "replaced" in mark["description"] and "removed" in mark["description"]
