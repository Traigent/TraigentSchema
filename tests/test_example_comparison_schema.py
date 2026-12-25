"""Two configuration runs of one experiment run compared on the rows both measured."""

import copy
import json

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from traigent_schema.utils import get_schemas_dir

NAME = "experiment_run_example_comparison_response_schema.json"
GRID = "experiment_run_example_measurements_response_schema.json"
SINGLE = "configuration_run_measurement_response_schema.json"
PATH = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/example-comparison"


def _load(name):
    return json.loads((get_schemas_dir() / "execution" / name).read_text(encoding="utf-8"))


def _errors(body):
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema))
        for schema in map(_load, (NAME, GRID, SINGLE))
    )
    return list(Draft7Validator(_load(NAME), registry=registry).iter_errors(body))


_COVERAGE = {
    "declared": True,
    "split": "train",
    "complete": True,
    "expected": 2,
    "measured": 2,
    "failed": 0,
    "skipped": 0,
    "not_run": 0,
    "missing": 0,
}
_COLUMN = {
    "configuration_run_ref": "trial_" + "a" * 16,
    "comparable": True,
    "reason": None,
    "coverage": _COVERAGE,
}
_COMPARED_FIELDS = (
    "mean_a",
    "mean_b",
    "a_better",
    "b_better",
    "ties",
    "leader",
    "lead_holds_without_any_one",
)
_BODY = {
    "success": True,
    "message": "Experiment run example comparison retrieved successfully.",
    "data": {
        "columns": [_COLUMN, {**_COLUMN, "configuration_run_ref": "trial_" + "b" * 16}],
        "metric": "accuracy",
        "direction": "maximize",
        "status": "compared",
        "counts": {
            "shared": 2,
            "content_differs": 0,
            "only_a": 0,
            "only_b": 0,
            "neither": 0,
            "content_unknown": 2,
        },
        "mean_a": 1.0,
        "mean_b": 0.5,
        "a_better": 1,
        "b_better": 0,
        "ties": 1,
        "leader": "a",
        "lead_holds_without_any_one": False,
    },
}


def _changed(**data):
    body = copy.deepcopy(_BODY)
    body["data"].update(data)
    return body


def test_a_comparison_a_tie_and_a_refusal_to_compare_conform():
    assert _errors(_BODY) == []
    assert _errors(_changed(leader="none", lead_holds_without_any_one=None)) == []
    for status in ("not_comparable", "not_enough"):
        assert _errors(_changed(status=status, **dict.fromkeys(_COMPARED_FIELDS))) == []


@pytest.mark.parametrize(
    "data",
    [
        {"status": "not_enough"},
        {"mean_a": None},
        {"leader": "none"},
        {"lead_holds_without_any_one": None},
        {"leader": "c"},
        {"direction": "up"},
        {"metric": "a b"},
        {"metric": "a" * 65},
        {"p_value": 0.01},
        {"rows": []},
        {"columns": [_COLUMN]},
    ],
)
def test_what_is_outside_the_contract_is_refused(data):
    assert _errors(_changed(**data))


def test_the_query_is_declared_closed_and_bounded():
    operation = _load("execution_endpoints.json")["paths"][PATH]["get"]
    query = [p for p in operation["parameters"] if p["in"] == "query"]
    assert sorted(p["name"] for p in query) == ["configuration_run_ref", "direction", "metric"]
    assert all(p["required"] for p in query)
    params = {p["name"]: p["schema"] for p in query}
    refs = params["configuration_run_ref"]
    assert (refs["minItems"], refs["maxItems"], refs["uniqueItems"]) == (2, 2, True)
    assert params["direction"]["enum"] == ["maximize", "minimize"]
    assert params["metric"]["maxLength"] == 64
