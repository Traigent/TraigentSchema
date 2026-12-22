"""Refusals that are served, one body of each kind."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

SCHEMAS = Path(__file__).parent.parent / "traigent_schema" / "schemas"
ENDPOINTS = SCHEMAS / "observability" / "observability_endpoints.json"
PROJECT = "/api/v1/projects/{project_id}"
EVALUATOR = PROJECT + "/evaluators/{evaluator_id}"
OBSERVABILITY = "/api/v1beta/projects/{project_id}/observability"
SENTENCE = "start_time, end_time, or limit is invalid"

NOT_FOUND = {
    "success": False,
    "message": "Evaluator not found",
    "error": "Not found",
    "error_code": "NOT_FOUND",
}
REFUSED_FIELD = {
    "success": False,
    "message": "Invalid evaluator backfill payload",
    "error": "limit: Invalid value (int_parsing)",
    "error_code": "VALIDATION_ERROR",
    "details": {"limit": ["Invalid value (int_parsing)"]},
}
REFUSED_WINDOW = {
    "success": False,
    "message": "Invalid query parameters",
    "error": SENTENCE,
    "error_code": "VALIDATION_ERROR",
    "details": {"_global": [SENTENCE]},
}
PAGE_SIZE = {
    "success": False,
    "message": "Invalid pagination parameter",
    "error": "Invalid pagination parameter",
    "error_code": "invalid_page_size",
    "details": {},
}

CASES = [
    (EVALUATOR, "get", "404", NOT_FOUND),
    (EVALUATOR, "patch", "404", NOT_FOUND),
    (EVALUATOR, "patch", "422", REFUSED_FIELD),
    (PROJECT + "/evaluators", "post", "404", NOT_FOUND),
    (PROJECT + "/evaluators", "post", "422", REFUSED_FIELD),
    (EVALUATOR + "/execute", "post", "404", NOT_FOUND),
    (EVALUATOR + "/execute", "post", "422", REFUSED_FIELD),
    (EVALUATOR + "/backfill", "post", "404", NOT_FOUND),
    (EVALUATOR + "/backfill", "post", "422", REFUSED_FIELD),
    (PROJECT + "/scores", "post", "404", NOT_FOUND),
    (PROJECT + "/scores", "post", "422", REFUSED_FIELD),
    (OBSERVABILITY + "/analysis/insights", "get", "422", REFUSED_WINDOW),
    (OBSERVABILITY + "/analysis/tools", "get", "422", REFUSED_WINDOW),
    (OBSERVABILITY + "/traces/{trace_id}/projection", "get", "400", PAGE_SIZE),
]


def _validator(address, method, status):
    resources = []
    for path in SCHEMAS.rglob("*.json"):
        contents = json.loads(path.read_text())
        if isinstance(contents, dict) and "$schema" in contents:
            resource = Resource.from_contents(contents)
            resources.append((path.resolve().as_uri(), resource))
            if "$id" in contents:
                resources.append((contents["$id"], resource))
    response = json.loads(ENDPOINTS.read_text())["paths"][address][method]["responses"][status]
    declared = response["content"]["application/json"]["schema"]
    schema = {"$id": ENDPOINTS.resolve().as_uri(), "allOf": [declared]}
    return Draft7Validator(schema, registry=Registry().with_resources(resources))


@pytest.mark.parametrize(("address", "method", "status", "body"), CASES)
def test_the_served_refusal_is_accepted_and_closed(address, method, status, body):
    validator = _validator(address, method, status)
    assert list(validator.iter_errors(body)) == []
    assert not validator.is_valid({**body, "invented": 1})


@pytest.mark.parametrize("leaf", ["insights", "tools"])
def test_the_window_sentence_is_fixed(leaf):
    validator = _validator(OBSERVABILITY + "/analysis/" + leaf, "get", "422")
    other = {**REFUSED_WINDOW, "error": "another sentence"}
    assert not validator.is_valid(other)
