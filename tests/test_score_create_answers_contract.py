"""The two answers of the score create address, each tied to its request form."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

ROOT = Path(__file__).parent.parent / "traigent_schema" / "schemas" / "observability"
ADDRESS = "/api/v1/projects/{project_id}/scores"


def _load(name):
    return json.loads((ROOT / name).read_text())


def _registry():
    """Every schema file under its own id and its file address, so no reference leaves the tree."""
    resources = []
    for path in ROOT.parent.rglob("*.json"):
        contents = json.loads(path.read_text())
        if not isinstance(contents, dict) or "$schema" not in contents:
            continue
        resource = Resource.from_contents(contents)
        resources.append((path.resolve().as_uri(), resource))
        if "$id" in contents:
            resources.append((contents["$id"], resource))
    return Registry().with_resources(resources)


def _validator(schema, name):
    schema = {"$id": (ROOT / name).resolve().as_uri(), **schema}
    return Draft7Validator(schema, registry=_registry())


def _data_validator():
    content = _load("observability_endpoints.json")["paths"][ADDRESS]["post"]["responses"]["201"]
    schema = content["content"]["application/json"]["schema"]["allOf"][1]["properties"]["data"]
    return _validator(schema, "observability_endpoints.json")


def _form_validator(form):
    schema = _load("review_score_create_request_schema.json")
    return _validator(
        {"$ref": f"#/definitions/{form}", "definitions": schema["definitions"]},
        "review_score_create_request_schema.json",
    )


def _request_validator():
    return _validator(
        _load("review_score_create_request_schema.json"),
        "review_score_create_request_schema.json",
    )


RECORD = {
    "id": "score_1",
    "tenant_id": "tenant_1",
    "project_id": "project_1",
    "measure_id": "measure_1",
    "measure_label": "Judge",
    "evaluator_run_id": None,
    "target_type": "observability_trace",
    "target_id": "ot_1",
    "source": "manual",
    "value": 0.7,
    "numeric_value": 0.7,
    "categorical_value": None,
    "boolean_value": None,
    "value_type": "numeric",
    "categories": [],
    "comment": "synthetic score",
    "correction_output": {"expected": "synthetic"},
    "metadata": {"note": "synthetic"},
    "actor_user_id": "user_1",
    "created_at": "2026-01-01T00:00:00+00:00",
    "updated_at": "2026-01-01T00:00:00+00:00",
}
LIST = {
    "accepted": 1,
    "score_ids": ["score_1"],
    "scores": [
        {
            "id": "score_1",
            "measure_id": "helpfulness",
            "target_type": "observability_trace",
            "target_id": "ot_1",
            "source": "api",
            "value_type": "numeric",
            "value": 1.0,
        }
    ],
    "errors": [],
}


@pytest.mark.parametrize("data", [RECORD, LIST])
def test_each_answer_is_accepted(data):
    assert list(_data_validator().iter_errors(data)) == []


@pytest.mark.parametrize(
    "data",
    [
        {**RECORD, "invented": 1},
        {**LIST, "invented": 1},
        {**RECORD, **LIST},
        {key: value for key, value in RECORD.items() if key != "tenant_id"},
    ],
)
def test_invented_mixed_or_incomplete_answers_are_refused(data):
    assert not _data_validator().is_valid(data)


MEASURE_BODY = {
    "measure_id": "measure_1",
    "target_type": "observability_trace",
    "target_id": "ot_1",
    "numeric_value": 0.7,
}
ALL_VALUES_SENT = {
    **MEASURE_BODY,
    "categorical_value": None,
    "boolean_value": None,
    "comment": None,
    "correction_output": None,
    "metadata": {},
}


@pytest.mark.parametrize("body", [MEASURE_BODY, ALL_VALUES_SENT])
def test_the_measure_form_is_accepted(body):
    assert _request_validator().is_valid(body)
    assert _form_validator("MeasureScoreRequest").is_valid(body)
    assert not _form_validator("TraceScoreRequest").is_valid(body)


@pytest.mark.parametrize(
    "body",
    [
        {"trace_id": "ot_1", "name": "helpfulness", "value": 1.0},
        {"scores": [{"trace_id": "ot_1", "name": "helpfulness", "value": 1.0}]},
    ],
)
def test_the_trace_form_is_accepted(body):
    assert _request_validator().is_valid(body)
    assert _form_validator("TraceScoreRequest").is_valid(body)
    assert not _form_validator("MeasureScoreRequest").is_valid(body)


def test_a_measure_form_needs_exactly_one_typed_value():
    two = copy.deepcopy(MEASURE_BODY)
    two["boolean_value"] = True
    assert not _form_validator("MeasureScoreRequest").is_valid(two)
