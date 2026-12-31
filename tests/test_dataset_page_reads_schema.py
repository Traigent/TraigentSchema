"""The dataset list and the single dataset read, each dataset with its summary."""

import copy
import json

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from traigent_schema.utils import get_schemas_dir

LIST = "dataset_list_response_schema.json"
GET = "dataset_get_response_schema.json"
PATH = "/api/v1/projects/{project_id}/datasets"


def _load(*parts):
    return json.loads(get_schemas_dir().joinpath(*parts).read_text(encoding="utf-8"))


def _errors(name, body):
    documents = [
        _load("success_envelope_schema.json"),
        *(_load("datasets", part) for part in ("dataset_record_schema.json", "dataset_summary_schema.json")),
    ]
    registry = Registry().with_resources([(d["$id"], Resource.from_contents(d)) for d in documents])
    return list(Draft7Validator(_load("datasets", name), registry=registry).iter_errors(body))


_SUMMARY = {
    "waiting_count": 3,
    "missing_answer_count": 0,
    "last_run": {
        "experiment_run_ref": "experiment_run_" + "a" * 32,
        "name": None,
        "started_at": "2026-01-01T00:00:00Z",
    },
}
_RECORD = {
    "id": "d1",
    "name": "n",
    "label": "L",
    "type": "input-output",
    "examples_count": 4,
    "summary": _SUMMARY,
}
_PAGINATION = {
    "page": 1,
    "per_page": 25,
    "total": 1,
    "total_pages": 1,
    "has_next": False,
    "has_prev": False,
}


def _bodies(record):
    envelope = {"success": True, "message": "ok"}
    return {
        GET: {**envelope, "data": record},
        LIST: {**envelope, "data": {"items": [record], "pagination": _PAGINATION}},
    }


def _record(**summary):
    record = copy.deepcopy(_RECORD)
    record["summary"].update(summary)
    return record


@pytest.mark.parametrize("name", [LIST, GET])
def test_a_dataset_with_its_summary_conforms(name):
    assert _errors(name, _bodies(_RECORD)[name]) == []
    assert _errors(name, _bodies(_record(last_run=None))[name]) == []


@pytest.mark.parametrize("name", [LIST, GET])
@pytest.mark.parametrize(
    "record",
    [
        {key: value for key, value in _RECORD.items() if key != "summary"},
        _record(waiting_count=None),
        _record(missing_answer_count=-1),
        _record(last_run={"name": "x", "started_at": "2026-01-01T00:00:00Z"}),
        _record(total_runs=2),
    ],
)
def test_a_dataset_outside_the_contract_is_refused(name, record):
    assert _errors(name, _bodies(record)[name])


def test_the_two_reads_answer_these_schemas():
    paths = _load("datasets", "datasets_endpoints.json")["paths"]
    for path, name in ((PATH, LIST), (PATH + "/{dataset_id}", GET)):
        content = paths[path]["get"]["responses"]["200"]["content"]
        assert content["application/json"]["schema"] == {"$ref": f"./{name}"}
