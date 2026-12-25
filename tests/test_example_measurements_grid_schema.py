"""The row-by-row read of chosen configuration runs of one experiment run."""

import copy
import json

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from traigent_schema.utils import get_schemas_dir

NAME = "experiment_run_example_measurements_response_schema.json"
SINGLE = "configuration_run_measurement_response_schema.json"
PATH = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/example-measurements"


def _load(name):
    return json.loads((get_schemas_dir() / "execution" / name).read_text(encoding="utf-8"))


def _errors(body):
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in map(_load, (NAME, SINGLE))
    )
    return list(Draft7Validator(_load(NAME), registry=registry).iter_errors(body))


_COVERAGE = {
    "declared": True,
    "split": "train",
    "complete": True,
    "expected": 1,
    "measured": 1,
    "failed": 0,
    "skipped": 0,
    "not_run": 0,
    "missing": 0,
}
_BODY = {
    "success": True,
    "message": "Experiment run example measurements retrieved successfully.",
    "data": {
        "columns": [
            {
                "configuration_run_ref": "trial_" + "a" * 16,
                "comparable": True,
                "reason": None,
                "coverage": _COVERAGE,
            }
        ],
        "rows": [
            {
                "row": 0,
                "content": "unknown",
                "cells": [{"status": "measured", "metrics": {"score": 1}}],
            }
        ],
        "pagination": {"limit": 25, "next_cursor": None, "has_more": False, "total": 1},
    },
}


def test_an_answer_and_an_absent_cell_conform():
    assert _errors(_BODY) == []
    body = copy.deepcopy(_BODY)
    body["data"]["rows"][0]["cells"] = [None]
    assert _errors(body) == []


@pytest.mark.parametrize(
    "path, value",
    [
        (("columns", 0, "reason"), "no_manifest"),
        (("columns", 0, "comparable"), False),
        (("rows", 0, "content"), "probably"),
        (("rows", 0, "cells", 0, "example_digest"), "a" * 64),
        (("rows", 0, "cells", 0, "example_id"), "example_0"),
        (("rows", 0, "cells", 0, "status"), "missing"),
        (("pagination", "limit"), 51),
        (("pagination", "has_more"), True),
    ],
)
def test_what_is_outside_the_contract_is_refused(path, value):
    body = copy.deepcopy(_BODY)
    target = body["data"]
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = value
    assert _errors(body)


def test_the_query_is_declared_closed_and_bounded():
    operation = _load("execution_endpoints.json")["paths"][PATH]["get"]
    params = {p["name"]: p["schema"] for p in operation["parameters"] if p["in"] == "query"}
    assert sorted(params) == ["configuration_run_ref", "cursor", "limit"]
    refs = params["configuration_run_ref"]
    assert (refs["minItems"], refs["maxItems"], refs["uniqueItems"]) == (1, 10, True)
    assert (params["limit"]["maximum"], params["limit"]["default"]) == (50, 25)
