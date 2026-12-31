"""The paged read of the experiment runs linked to a dataset."""

import copy
import json

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from traigent_schema.utils import get_schemas_dir

NAME = "dataset_experiment_run_list_response_schema.json"
PATH = "/api/v1/projects/{project_id}/datasets/{dataset_id}/experiment-runs"


def _load(folder, name):
    return json.loads((get_schemas_dir() / folder / name).read_text(encoding="utf-8"))


def _errors(body):
    referenced = [
        json.loads((get_schemas_dir() / name).read_text(encoding="utf-8"))
        for name in ("success_envelope_schema.json", "execution/run_visibility_schema.json")
    ]
    registry = Registry().with_resources(
        [(schema["$id"], Resource.from_contents(schema)) for schema in referenced]
    )
    return list(Draft7Validator(_load("datasets", NAME), registry=registry).iter_errors(body))


_ITEM = {
    "experiment_run_ref": "experiment_run_" + "a" * 32,
    "dataset_version_id": "version-1",
    "started_at": "2026-01-01T00:00:00Z",
    "name": "a run name",
    "configuration_count": 3,
    "example_results": {"measured": 7, "failed": 2, "not_run": 1},
    "changed_examples": 1,
    "hidden": False,
}
_BODY = {
    "success": True,
    "message": "Dataset experiment runs retrieved successfully.",
    "data": {
        "items": [_ITEM],
        "pagination": {"limit": 20, "next_cursor": None, "has_more": False},
    },
}


def _with_item(**item):
    body = copy.deepcopy(_BODY)
    body["data"]["items"][0].update(item)
    return body


def test_a_page_and_an_unchanged_dataset_conform():
    assert _errors(_BODY) == []
    assert _errors(_with_item(dataset_version_id=None)) == []


@pytest.mark.parametrize("field", ["name", "example_results", "changed_examples"])
def test_unknown_is_null(field):
    assert _errors(_with_item(**{field: None})) == []


@pytest.mark.parametrize(
    "item",
    [
        {"experiment_run_ref": None},
        {"experiment_run_ref": "run-1"},
        {"started_at": None},
        {"agent_id": "agent-1"},
        {"configuration_count": None},
        {"changed_examples": -1},
        {"example_results": {"measured": 1, "failed": 0}},
    ],
)
def test_an_item_outside_the_contract_is_refused(item):
    assert _errors(_with_item(**item))


@pytest.mark.parametrize("field", sorted(_ITEM))
def test_every_item_field_is_always_sent(field):
    body = copy.deepcopy(_BODY)
    del body["data"]["items"][0][field]
    assert _errors(body)


def test_a_page_is_bounded():
    body = copy.deepcopy(_BODY)
    body["data"]["items"] = [_ITEM] * 101
    assert _errors(body)


@pytest.mark.parametrize(
    ("has_more", "next_cursor", "valid"),
    [(True, "c", True), (False, None, True), (True, None, False), (False, "c", False)],
)
def test_there_is_a_cursor_exactly_when_there_is_more(has_more, next_cursor, valid):
    body = copy.deepcopy(_BODY)
    body["data"]["pagination"].update(has_more=has_more, next_cursor=next_cursor)
    assert (_errors(body) == []) is valid


def test_the_read_pages_and_refuses_like_the_candidate_list_beside_it():
    paths = _load("datasets", "datasets_endpoints.json")["paths"]
    operation = paths[PATH]["get"]
    neighbour = paths[PATH.replace("experiment-runs", "example-candidates")]["get"]
    assert operation["parameters"] == neighbour["parameters"]
    assert sorted(operation["responses"]) == sorted(neighbour["responses"])
    for status in ("403", "404", "422", "429"):
        assert (
            operation["responses"][status]["content"] == neighbour["responses"][status]["content"]
        )
    assert operation["responses"]["200"]["content"]["application/json"]["schema"] == {
        "$ref": f"./{NAME}"
    }
