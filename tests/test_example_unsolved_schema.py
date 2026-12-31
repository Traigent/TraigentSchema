"""The rows of an experiment run no comparable configuration solved, and their diagnosis."""

import copy
import json

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from traigent_schema.utils import get_schemas_dir

LIST = "experiment_run_unsolved_examples_response_schema.json"
REQUEST = "example_diagnosis_request_schema.json"
STORED = "example_diagnosis_response_schema.json"
REMOVED = "example_diagnosis_delete_response_schema.json"
SINGLE = "configuration_run_measurement_response_schema.json"
PROBLEMS = "configuration_run_problem_schema.json"
PATH = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/unsolved-examples"


def _load(name):
    return json.loads((get_schemas_dir() / "execution" / name).read_text(encoding="utf-8"))


def _errors(name, body):
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema))
        for schema in map(_load, (name, SINGLE))
    )
    return list(Draft7Validator(_load(name), registry=registry).iter_errors(body))


_BODY = {
    "success": True,
    "message": "Experiment run unsolved examples retrieved successfully.",
    "data": {
        "status": "listed",
        "configurations": {"total": 4, "usable": 3, "distinct": 3},
        "metric": "accuracy",
        "direction": "maximize",
        "pass_mark": 1,
        "counts": {"solved_by_some": 1, "solved_by_all": 2, "unsolved": 1, "not_decided": 0},
        "rows": [
            {"row": 3, "content": "unknown", "diagnosis": None},
            {
                "row": 7,
                "content": "same",
                "diagnosis": {"cause": "truly_hard", "state": "confirmed"},
            },
        ],
        "pagination": {"limit": 100, "next_cursor": None, "has_more": False, "total": 2},
    },
}


def _changed(**data):
    body = copy.deepcopy(_BODY)
    body["data"].update(data)
    return body


def test_a_list_and_the_two_answers_without_rows_conform():
    assert _errors(LIST, _BODY) == []
    none = {"counts": None, "rows": []}
    assert _errors(LIST, _changed(status="not_enough", **none)) == []
    assert _errors(LIST, _changed(status="too_many", configurations=None, **none)) == []


@pytest.mark.parametrize(
    "data",
    [
        {"status": "not_enough"},
        {"status": "too_many", "counts": None, "rows": []},
        {"counts": None},
        {"pass_mark": None},
        {"direction": "up"},
        {"evaluator": "same"},
        {"rows": [{"row": 1, "content": "differs", "diagnosis": None}]},
        {"rows": [{"row": 1, "content": "same", "diagnosis": None, "example_id": "x"}]},
        {
            "rows": [
                {"row": 1, "content": "same", "diagnosis": {"cause": "typo", "state": "suggested"}}
            ]
        },
    ],
)
def test_what_is_outside_the_list_contract_is_refused(data):
    assert _errors(LIST, _changed(**data))


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"cause": "truly_hard"},
        {"cause": "truly_hard", "state": "approved"},
        {"cause": "other", "state": "suggested"},
        {"cause": "truly_hard", "state": "suggested", "note": "text"},
    ],
)
def test_the_diagnosis_body_is_closed(body):
    assert _errors(REQUEST, body)
    assert _errors(REQUEST, {"cause": "run_broke", "state": "suggested"}) == []


def test_the_write_answers_conform():
    stored = {
        "success": True,
        "message": "Example diagnosis stored successfully.",
        "data": {"row": 0, "cause": "evaluator_fault", "state": "suggested"},
    }
    removed = {
        "success": True,
        "message": "Example diagnosis removed successfully.",
        "data": {"row": 0},
    }
    assert _errors(STORED, stored) == []
    assert _errors(REMOVED, removed) == []


def test_the_operations_are_declared_with_their_closed_query_and_refusals():
    paths = _load("execution_endpoints.json")["paths"]
    read = paths[PATH]["get"]
    query = {p["name"]: p for p in read["parameters"] if p["in"] == "query"}
    assert sorted(query) == ["cursor", "direction", "limit", "metric", "pass_mark"]
    assert [n for n, p in sorted(query.items()) if p["required"]] == [
        "direction",
        "metric",
        "pass_mark",
    ]
    write = paths[PATH + "/{row}/diagnosis"]
    assert sorted(write) == ["delete", "put"]
    assert {"403", "404", "409"} <= set(write["put"]["responses"])
    assert {"403", "404"} <= set(write["delete"]["responses"])
    problems = _load(PROBLEMS)["definitions"]
    for name, code, status in (
        ("ForbiddenProblem", "forbidden", 403),
        ("DiagnosisConfirmedProblem", "diagnosis_confirmed", 409),
        ("RowContentDiffersProblem", "row_content_differs", 409),
    ):
        properties = problems[name]["properties"]
        assert (properties["code"]["const"], properties["status"]["const"]) == (code, status)


def test_a_refused_list_question_is_one_of_two_closed_problems():
    answer = _load("execution_endpoints.json")["paths"][PATH]["get"]["responses"]["400"]
    schema = answer["content"]["application/problem+json"]["schema"]
    assert [item["$ref"].rsplit("/", 1)[1] for item in schema["oneOf"]] == [
        "BadRequestProblem",
        "InvalidCursorProblem",
    ]
