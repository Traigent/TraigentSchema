"""One dataset row: which settings its result was seen to change with."""

import copy
import json

import pytest
from jsonschema import Draft7Validator

from traigent_schema.utils import get_schemas_dir

RESPONSE = "experiment_run_example_setting_changes_response_schema.json"
PATH = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/example-setting-changes"


def _load(name):
    return json.loads((get_schemas_dir() / "execution" / name).read_text(encoding="utf-8"))


def _errors(body):
    return list(Draft7Validator(_load(RESPONSE)).iter_errors(body))


_BODY = {
    "success": True,
    "message": "Experiment run example setting changes retrieved successfully.",
    "data": {
        "row": 3,
        "data_split": "unknown",
        "configurations": {"solved": 4, "not_solved": 4, "mixed": 0, "not_measured": 0},
        "settings": [
            {"setting": "model", "pairs": 4, "opposite": 4},
            {"setting": "temperature", "pairs": 4, "opposite": 0},
        ],
        "left_out": 0,
        "settings_status": "compared",
        "content": "same",
    },
}


def _changed(**data):
    body = copy.deepcopy(_BODY)
    body["data"].update(data)
    return body


_NO_PAIRS = {"settings": [], "settings_status": "no_pairs", "left_out": 2}
_UNCOUNTED = {"settings": [], "configurations": None, "left_out": None, "content": "unknown"}


def test_each_of_the_four_statuses_conforms():
    assert _errors(_BODY) == []
    assert _errors(_changed(**_NO_PAIRS)) == []
    assert _errors(_changed(settings_status="settings_incomplete", **_UNCOUNTED)) == []
    assert _errors(_changed(settings_status="too_many", **_UNCOUNTED)) == []
    for content in ("differs", "unknown"):
        assert _errors(_changed(content=content)) == []


@pytest.mark.parametrize(
    "data",
    [
        {"settings_status": "no_pairs"},
        {"settings": []},
        {"settings_status": "settings_incomplete"},
        {"configurations": None},
        {"left_out": None},
        {"data_split": "test"},
        {"content": "matched"},
        {**_UNCOUNTED, "settings_status": "too_many", "content": "same"},
        {"cause": "model"},
        {"settings": [{"setting": "model", "pairs": 0, "opposite": 0}]},
        {"settings": [{"setting": "model", "pairs": 1, "opposite": 0, "values": ["a", "b"]}]},
        {"configurations": {"solved": 1, "not_solved": 0, "mixed": 0}},
    ],
)
def test_what_is_outside_the_contract_is_refused(data):
    assert _errors(_changed(**data))


def test_the_content_verdict_is_required():
    body = copy.deepcopy(_BODY)
    del body["data"]["content"]
    assert _errors(body)


def test_the_operation_is_declared_with_its_closed_query_and_refusals():
    read = _load("execution_endpoints.json")["paths"][PATH]["get"]
    assert read["operationId"] == "configuration_run.get_example_setting_changes"
    query = {p["name"]: p for p in read["parameters"] if p["in"] == "query"}
    assert sorted(query) == ["direction", "metric", "pass_mark", "row"]
    assert all(p["required"] for p in query.values())
    assert sorted(read["responses"]) == ["200", "400", "403", "404", "429"]
    refused = read["responses"]["400"]["content"]["application/problem+json"]["schema"]
    assert refused["$ref"].endswith("/BadRequestProblem")
