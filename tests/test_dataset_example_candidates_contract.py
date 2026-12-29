"""Generated examples wait for approval: the two operations and their bodies."""

import json

import pytest

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

DATASET = "/api/v1/projects/{project_id}/datasets/{dataset_id}"
CANDIDATES = DATASET + "/example-candidates"
ID = "11111111-2222-4333-8444-555555555555"
CANDIDATE = {
    "candidate_id": ID,
    "input_text": "question",
    "expected_output": None,
    "generator_id": None,
    "generation_job_id": None,
    "tags": None,
    "replaced_correction": False,
    "created_at": "2026-01-01T00:00:00Z",
}


def _errors(body: object, name: str) -> list:
    return SchemaValidator(contract="backend").validate_json(body, name)


def _paths() -> dict:
    text = get_schemas_dir().joinpath("datasets", "datasets_endpoints.json").read_text("utf-8")
    return json.loads(text)["paths"]


def test_the_two_operations_are_declared() -> None:
    paths = _paths()
    assert paths[CANDIDATES]["get"]["operationId"] == "dataset.get_dataset_example_candidates"
    decide = paths[CANDIDATES + "/decisions"]["post"]
    assert decide["operationId"] == "dataset.decide_dataset_example_candidates"
    assert {"200", "403", "404", "409", "422"} <= set(decide["responses"])


@pytest.mark.parametrize(
    "body",
    [
        {"approve": [{"id": ID}]},
        {"reject": [ID]},
        {"approve": [{"id": ID, "input_text": "edited", "expected_output": ""}], "reject": []},
    ],
)
def test_a_decision_request_is_accepted(body: dict) -> None:
    assert _errors(body, "dataset_example_candidate_decision_request_schema") == []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"approve": [ID]},
        {"approve": [{}]},
        {"approve": [{"id": ID, "status": "x"}]},
        {"approve": [{"id": ID, "input_text": ""}]},
        {"approve": [{"id": ID, "input_text": "x" * 50001}]},
        {"reject": [ID, ID]},
        {"reject": [ID] * 101},
        {"reject": [ID], "other": 1},
    ],
)
def test_the_decision_request_is_closed(body: dict) -> None:
    assert _errors(body, "dataset_example_candidate_decision_request_schema")


def _page(item: dict) -> dict:
    return {
        "success": True,
        "message": "ok",
        "data": {
            "items": [item],
            "pagination": {"limit": 20, "next_cursor": None, "has_more": False},
            "waiting_total": 1,
        },
    }


def test_a_candidate_page_is_closed() -> None:
    name = "dataset_example_candidate_list_response_schema"
    assert _errors(_page(CANDIDATE), name) == []
    assert _errors(_page({**CANDIDATE, "status": "pending"}), name)
    assert _errors(_page({k: v for k, v in CANDIDATE.items() if k != "input_text"}), name)


def test_the_decision_answer_counts() -> None:
    name = "dataset_example_candidate_decision_response_schema"
    body = {"success": True, "message": "ok", "data": {"approved": 1, "rejected": 0}}
    assert _errors(body, name)
    body["data"]["waiting_total"] = 0
    assert _errors(body, name) == []


def test_a_waiting_row_says_whether_it_is_a_replaced_correction() -> None:
    schema = json.loads(
        get_schemas_dir()
        .joinpath("datasets", "dataset_example_candidate_list_response_schema.json")
        .read_text("utf-8")
    )["definitions"]["DatasetExampleCandidateV1"]
    assert "replaced_correction" in schema["required"]
    assert schema["properties"]["replaced_correction"]["type"] == "boolean"
    decide = _paths()[CANDIDATES + "/decisions"]["post"]
    assert "can only be rejected" in decide["responses"]["409"]["description"]
