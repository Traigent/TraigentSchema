"""``example_manifest`` (session submit) and the per-row measurement read."""

import copy
import json

import pytest
from jsonschema import Draft7Validator

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

SUBMIT = "session_submit_results_request_schema"

_ENTRY = {"row": 3, "status": "measured", "example_id": "example_3"}
_MANIFEST = {"dataset_row_count": 10, "complete": True, "split": "train", "entries": [_ENTRY]}


def _submit_errors(manifest):
    payload = {"trial_id": "t", "metrics": {}, "example_manifest": manifest}
    return SchemaValidator(contract="sdk_tuning").validate_json(payload, SUBMIT)


def test_submit_accepts_a_manifest_and_none():
    assert _submit_errors(_MANIFEST) == []
    for status in ("failed", "skipped", "not_run"):
        entry = {**_ENTRY, "status": status, "example_id": None}
        assert _submit_errors({**_MANIFEST, "entries": [entry]}) == []


@pytest.mark.parametrize(
    "manifest",
    [
        {**_MANIFEST, "note": "x"},
        {**_MANIFEST, "entries": [{**_ENTRY, "error": "boom"}]},
        {**_MANIFEST, "entries": [{**_ENTRY, "status": "missing"}]},
        {**_MANIFEST, "entries": [{**_ENTRY, "example_id": "Alice"}]},
        {**_MANIFEST, "entries": [{**_ENTRY, "row": -1}]},
        {**_MANIFEST, "entries": [{"row": 0, "status": "failed"}]},
        {**_MANIFEST, "entries": [_ENTRY] * 1001},
        {**_MANIFEST, "dataset_row_count": 1_000_001},
        {"dataset_row_count": 1, "entries": []},
        None,
        # Held-out results never arrive per example.
        {**_MANIFEST, "split": "test"},
        {**_MANIFEST, "split": "dev"},
        {**_MANIFEST, "split": None},
        {key: value for key, value in _MANIFEST.items() if key != "split"},
    ],
)
def test_submit_refuses_what_is_outside_the_closed_manifest(manifest):
    assert _submit_errors(manifest)


@pytest.mark.parametrize("split", ["train", "selection", "undeclared"])
def test_submit_accepts_each_split(split):
    assert _submit_errors({**_MANIFEST, "split": split}) == []


def _response_validator():
    path = get_schemas_dir() / "execution" / "configuration_run_measurement_response_schema.json"
    return Draft7Validator(json.loads(path.read_text(encoding="utf-8")))


_ITEM = {"example_id": "example_3", "row": 3, "status": "measured", "metrics": {"score": 1}}
_COVERAGE = {
    "declared": True,
    "split": "selection",
    "complete": True,
    "expected": 1,
    "measured": 1,
    "failed": 0,
    "skipped": 0,
    "not_run": 0,
    "missing": 0,
}
_UNDECLARED = {
    "declared": False,
    "split": "undeclared",
    "complete": False,
    "expected": None,
    "measured": 1,
    "failed": None,
    "skipped": None,
    "not_run": None,
    "missing": None,
}


def _response(item=_ITEM, coverage=_COVERAGE):
    return {
        "success": True,
        "message": "Configuration run measurement retrieved successfully.",
        "data": {
            "configuration_run_ref": "trial_0123456789abcdef",
            "shape": "per_example",
            "items": [copy.deepcopy(item)],
            "coverage": copy.deepcopy(coverage),
            "pagination": {"limit": 100, "next_cursor": None, "has_more": False, "total": 1},
        },
    }


def test_response_accepts_declared_and_undeclared_pages():
    validator = _response_validator()
    assert validator.is_valid(_response())
    bare = {**_ITEM, "example_id": None, "row": None}
    assert validator.is_valid(_response(bare, _UNDECLARED))
    assert validator.is_valid(
        _response(coverage={**_COVERAGE, "complete": False, "expected": None})
    )
    for status in ("failed", "skipped", "not_run", "missing"):
        assert validator.is_valid(_response({**_ITEM, "status": status, "metrics": {}}))
    # A stored result is shown beside the status the run reported for its row.
    for status in ("failed", "skipped", "not_run"):
        assert validator.is_valid(_response({**_ITEM, "status": status}))


@pytest.mark.parametrize(
    "item",
    [
        {"score": 1},
        {key: value for key, value in _ITEM.items() if key != "row"},
        {**_ITEM, "status": "missing"},
        {**_ITEM, "example_id": "Alice"},
        {**_ITEM, "input_id": "x"},
    ],
)
def test_response_refuses_other_items(item):
    assert not _response_validator().is_valid(_response(item))


@pytest.mark.parametrize(
    "coverage",
    [
        {**_UNDECLARED, "missing": 0},
        {**_UNDECLARED, "expected": 1},
        {**_UNDECLARED, "complete": True},
        {**_COVERAGE, "complete": False},
        {**_COVERAGE, "failed": None},
    ],
)
def test_response_refuses_counts_the_declaration_does_not_support(coverage):
    assert not _response_validator().is_valid(_response(coverage=coverage))


def test_a_flat_page_carries_no_coverage():
    body = _response()
    del body["data"]["items"]
    body["data"].update(shape="flat", measures={})
    assert not _response_validator().is_valid(body)
    del body["data"]["coverage"]
    assert _response_validator().is_valid(body)


@pytest.mark.parametrize(
    "coverage",
    [
        {**_COVERAGE, "split": "test"},
        {key: value for key, value in _COVERAGE.items() if key != "split"},
        {**_UNDECLARED, "split": "train"},
    ],
)
def test_response_states_the_split_of_the_declaration(coverage):
    assert not _response_validator().is_valid(_response(coverage=coverage))
