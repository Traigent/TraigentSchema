"""The closed ``evaluation_examples`` block of a typed session create."""

import json

import pytest
from jsonschema import Draft7Validator

from traigent_schema.utils import get_schemas_dir

SCHEMA = json.loads(
    (get_schemas_dir() / "datasets" / "session_evaluation_examples_schema.json").read_text(
        encoding="utf-8"
    )
)
ROW = {"row": 0, "input": "a question", "expected_output": ""}
BLOCK = {"row_count": 1, "rows": [ROW]}


def _valid(block):
    return Draft7Validator(SCHEMA).is_valid(block)


def test_the_schema_is_well_formed():
    Draft7Validator.check_schema(SCHEMA)


@pytest.mark.parametrize(
    "block",
    [
        BLOCK,
        {"row_count": 1, "rows": [{"row": 0, "input": "q"}]},
        {"row_count": 1, "rows": [{**ROW, "input": "x" * 50000, "expected_output": "y" * 50000}]},
        {"row_count": 1000, "rows": [{"row": i, "input": "q"} for i in range(1000)]},
    ],
)
def test_accepted(block):
    assert _valid(block)


@pytest.mark.parametrize(
    "block",
    [
        {},
        {"row_count": 0, "rows": []},
        {"row_count": 1001, "rows": [ROW]},
        {"row_count": 1, "rows": [ROW] * 1001},
        {**BLOCK, "tags": []},
        {"row_count": 1, "rows": [{**ROW, "id": "mine"}]},
        {"row_count": 1, "rows": [{"input": "q"}]},
        {"row_count": 1, "rows": [{"row": 0}]},
        {"row_count": 1, "rows": [{**ROW, "row": -1}]},
        {"row_count": 1, "rows": [{**ROW, "row": 1000}]},
        {"row_count": 1, "rows": [{**ROW, "input": ""}]},
        {"row_count": 1, "rows": [{**ROW, "input": "x" * 50001}]},
        {"row_count": 1, "rows": [{**ROW, "input": "a\x00b"}]},
        {"row_count": 1, "rows": [{**ROW, "expected_output": "y" * 50001}]},
        {"row_count": 1, "rows": [{**ROW, "expected_output": None}]},
    ],
)
def test_refused(block):
    assert not _valid(block)


@pytest.mark.parametrize(
    "body, accepted",
    [
        ({}, True),
        ({"evaluation_examples": BLOCK, "dataset_id": "d", "dataset_id_source": "declared"}, True),
        ({"evaluation_examples": BLOCK}, False),
        ({"evaluation_examples": BLOCK, "dataset_id": "d"}, False),
        ({"evaluation_examples": BLOCK, "dataset_id": " ", "dataset_id_source": "declared"}, False),
        ({"evaluation_examples": BLOCK, "dataset_id": "d", "dataset_id_source": "derived"}, False),
    ],
)
def test_the_block_needs_an_explicit_declared_dataset_id(body, accepted):
    requirement = SCHEMA["definitions"]["SessionCreateRequirement"]
    assert Draft7Validator(requirement).is_valid(body) is accepted


def _answer_property():
    path = get_schemas_dir() / "optimization" / "session_create_response_schema.json"
    return json.loads(path.read_text(encoding="utf-8"))["properties"]["evaluation_examples_stored"]


def test_the_create_answer_confirms_with_a_bounded_count():
    validator = Draft7Validator(_answer_property())
    assert validator.is_valid(1) and validator.is_valid(1000)
    for value in (0, 1001, "1", None):
        assert not validator.is_valid(value)


def test_the_endpoint_inventory_states_the_same_confirmation():
    path = get_schemas_dir() / "optimization" / "optimization_endpoints.json"
    inventory = json.loads(path.read_text(encoding="utf-8"))
    created = inventory["paths"]["/api/v1/sessions"]["post"]["responses"]["201"]
    declared = created["content"]["application/json"]["schema"]["properties"]
    assert declared["evaluation_examples_stored"] == _answer_property()
