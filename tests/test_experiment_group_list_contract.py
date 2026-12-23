"""The experiment group list is declared at its project address."""

from __future__ import annotations

import pytest

from tests._schema_refs import build_registry, load_json, ref_errors
from traigent_schema.utils import get_schemas_dir

PATH = "/api/v1/projects/{project_id}/experiment-groups"
SCHEMAS = get_schemas_dir()
CATALOG = load_json(SCHEMAS / "execution" / "execution_endpoints.json")
OPERATION = CATALOG["paths"][PATH]["get"]
BASE = "https://schemas.traigent.ai/execution/experiment_group_schema.json#/definitions/"
REGISTRY = build_registry()
EMPTY_PAGE = {
    "success": True,
    "message": "ok",
    "data": {
        "items": [],
        "pagination": {
            "page": 1,
            "per_page": 20,
            "total": 0,
            "total_pages": 1,
            "has_next": False,
            "has_prev": False,
        },
    },
}
EMPTY_CURSOR = {
    "success": True,
    "message": "ok",
    "data": {"items": [], "cursor": {"next_cursor": None, "has_more": False}},
}


def _query() -> dict:
    return {p["name"]: p["schema"] for p in OPERATION["parameters"] if p["in"] == "query"}


def test_the_list_is_declared_and_the_search_operation_is_gone() -> None:
    assert OPERATION["operationId"] == "experiment_group.list_groups"
    assert OPERATION["x-asserted-against-backend"] is False
    assert PATH + "/search" not in CATALOG["paths"]


def test_filters_and_both_kinds_of_paging() -> None:
    query = _query()
    assert list(query) == [
        "agent_id",
        "dataset_id",
        "dataset_scope",
        "search",
        "sort_by",
        "sort_order",
        "page",
        "per_page",
        "limit",
        "cursor",
    ]
    assert query["per_page"]["maximum"] == 100
    assert query["limit"]["maximum"] == 200


def test_mixing_the_two_kinds_of_paging_is_a_400() -> None:
    assert "400 validation.malformed_request" in OPERATION["description"]
    schema = OPERATION["responses"]["400"]["content"]["application/json"]["schema"]
    assert schema["$ref"].endswith("ExperimentGroupErrorEnvelope")
    refusal = {
        "success": False,
        "message": "The request could not be processed.",
        "error": "bad_request",
        "error_code": "validation.malformed_request",
    }
    assert ref_errors(REGISTRY, BASE + "ExperimentGroupErrorEnvelope", refusal) == []


@pytest.mark.parametrize("body", [EMPTY_PAGE, EMPTY_CURSOR], ids=["pages", "cursor"])
def test_both_answers_pass(body: dict) -> None:
    assert ref_errors(REGISTRY, BASE + "ExperimentGroupListResponse", body) == []


@pytest.mark.parametrize(
    "data",
    [
        {"items": []},
        {**EMPTY_PAGE["data"], "cursor": {"next_cursor": None, "has_more": False}},
    ],
    ids=["no-paging-block", "both-paging-blocks"],
)
def test_an_answer_with_no_or_both_paging_blocks_fails(data: dict) -> None:
    body = {"success": True, "message": "ok", "data": data}
    assert ref_errors(REGISTRY, BASE + "ExperimentGroupListResponse", body)
