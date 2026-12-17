# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Search text, example ids and end-user ids travel in a JSON body, never in a URL.

Three reads used to carry customer-chosen text in the path or query string. Each is now a POST
whose text is a declared request-body property; the old GET address is absent from the catalog and
no URL parameter of the new declaration can carry the text.
"""

from __future__ import annotations

import json

import pytest

from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()

# (catalog, removed GET path, new POST path, operation id, body properties that carry the text)
MOVES = [
    (
        "execution/execution_endpoints.json",
        "/api/v1/projects/{project_id}/search",
        "/api/v1/search",
        "search.power_search",
        {"query", "resources", "limit", "page"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/projects/{project_id}/example-scoring/{experiment_run_id}/scores",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/scores/query",
        "example_scoring.get_example_scores",
        {"example_ids", "limit", "offset"},
    ),
    (
        "observability/observability_endpoints.json",
        "/api/v1beta/projects/{project_id}/observability/users/{user_id}",
        "/api/v1beta/projects/{project_id}/observability/users/lookup",
        "getProjectObservabilityUserSummary",
        {"user_id"},
    ),
]
IDS = [new for _, _, new, _, _ in MOVES]


def _paths(rel: str) -> dict:
    return json.loads((S / rel).read_text(encoding="utf-8"))["paths"]


@pytest.mark.parametrize(("rel", "old", "new", "op_id", "body_props"), MOVES, ids=IDS)
def test_the_read_is_a_post_with_its_text_in_a_closed_json_body(rel, old, new, op_id, body_props):
    declared = _paths(rel)[new]
    assert set(declared) == {"post"}
    operation = declared["post"]
    assert operation["operationId"] == op_id
    schema = operation["requestBody"]["content"]["application/json"]["schema"]
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == body_props
    # Path parameters are limited to server-issued identifiers: nothing customer-chosen remains.
    assert all(p["in"] == "path" for p in operation.get("parameters", []))
    assert not {"q", "query", "example_ids", "user_id"} & {
        p["name"] for p in operation.get("parameters", [])
    }


@pytest.mark.parametrize(("rel", "old", "new", "op_id", "body_props"), MOVES, ids=IDS)
def test_the_old_get_address_is_gone(rel, old, new, op_id, body_props):
    assert old not in _paths(rel)


def test_search_declares_blank_text_and_unknown_type_as_validation_errors():
    responses = _paths("execution/execution_endpoints.json")["/api/v1/search"]["post"]["responses"]
    assert responses["422"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "validation_error_schema.json"
    )
    assert "text" not in responses["400"]["description"].lower()
