# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""The project analytics summary (with its dashboard views) and pricing catalog sit on project-scoped paths."""

from __future__ import annotations

import json

import pytest

from traigent_schema.utils import get_schemas_dir

CATALOG = json.loads(
    (get_schemas_dir() / "analytics" / "analytics_endpoints.json").read_text(encoding="utf-8")
)
PATHS = CATALOG["paths"]
PROJECT_SUFFIXES = {
    "summary": "get_project_analytics_summary",
    "pricing-catalog": "get_project_pricing_catalog",
}
RETIRED_DASHBOARDS = (
    "optimization-overview",
    "evaluator-quality",
    "project-usage",
    "observability-summary",
)
SUMMARY_VIEWS = ["summary", *RETIRED_DASHBOARDS]
SUMMARY_FILES = {
    "summary": "project_analytics_summary_response_schema.json",
    "optimization-overview": "optimization_overview_dashboard_response_schema.json",
    "evaluator-quality": "project_evaluator_quality_dashboard_response_schema.json",
    "project-usage": "project_usage_dashboard_response_schema.json",
    "observability-summary": "project_observability_summary_dashboard_response_schema.json",
}
PROJECT_OPS = [
    (
        f"/api/v1/analytics/{s}",
        f"/api/v1/projects/{{project_id}}/analytics/{s}",
        "get",
        f"analytics.{n}",
    )
    for s, n in PROJECT_SUFFIXES.items()
]
ALL_OPS = PROJECT_OPS


def _non_path(op: dict) -> list:
    return [p for p in op.get("parameters", []) if p["in"] != "path"]


def _query(name: str, description: str, maximum: int, default: int) -> dict:
    return {
        "name": name,
        "in": "query",
        "required": False,
        "description": description,
        "schema": {"type": "integer", "minimum": 1, "maximum": maximum, "default": default},
    }


DAYS = _query("days", "Look-back window in days.", 3660, 30)
LIMIT = _query("limit", "Maximum number of ranked rows in the dashboard.", 25, 5)
_C = "#/components/responses/"
_ANALYTICS_429 = {
    "description": "Too many requests: rate limit exceeded.",
    "content": {"application/json": {"schema": {"$ref": "../rate_limit_info_schema.json"}}},
}


def _ok(description: str, schema_ref: str) -> dict:
    return {
        "description": description,
        "content": {"application/json": {"schema": {"$ref": schema_ref}}},
    }


def _analytics_responses(ok: dict, *, with_422: bool) -> dict:
    out = {
        "200": ok,
        "401": {"$ref": _C + "AnalyticsUnauthenticated"},
        "403": {"$ref": _C + "AnalyticsForbidden"},
        "404": {"$ref": _C + "AnalyticsProjectNotFound"},
    }
    if with_422:
        out["422"] = {"$ref": _C + "AnalyticsValidationFailed"}
    out["429"] = _ANALYTICS_429
    out["500"] = {"$ref": _C + "AnalyticsInternalError"}
    return out


_BODY_SUFFIX = (
    " The body is the success envelope {success, message, data} with the payload under data."
)
# Exact non-path parameters, request body and responses of the six reads.
EXPECTED = {}
_P = "/api/v1/projects/{project_id}/analytics/"
EXPECTED[_P + "summary"] = {
    "non_path": [
        {
            "name": "view",
            "in": "query",
            "required": False,
            "description": "Which summary or dashboard to return.",
            "schema": {"type": "string", "enum": SUMMARY_VIEWS, "default": "summary"},
        },
        DAYS,
        _query("limit", "Dashboard views only: maximum rows in each ranked list.", 25, 5),
    ],
    "requestBody": None,
    "responses": _analytics_responses(
        {
            "description": "The summary or dashboard chosen by view.",
            "content": {
                "application/json": {
                    "schema": {
                        "oneOf": [{"$ref": "./" + SUMMARY_FILES[v]} for v in SUMMARY_VIEWS],
                        "discriminator": {
                            "propertyName": "view",
                            "mapping": {v: "./" + SUMMARY_FILES[v] for v in SUMMARY_VIEWS},
                        },
                    }
                }
            },
        },
        with_422=True,
    ),
}
EXPECTED[_P + "pricing-catalog"] = {
    "non_path": [],
    "requestBody": None,
    "responses": _analytics_responses(
        _ok(
            "Pricing catalog retrieved successfully." + _BODY_SUFFIX,
            "./project_pricing_catalog_response_schema.json",
        ),
        with_422=False,
    ),
}

@pytest.mark.parametrize("legacy,canonical,method,op_id", ALL_OPS)
def test_canonical_path_exists_with_only_that_method(legacy, canonical, method, op_id):
    assert list(PATHS[canonical]) == [method]
    assert PATHS[canonical][method]["operationId"] == op_id


@pytest.mark.parametrize("legacy,canonical,method,op_id", ALL_OPS)
def test_non_path_parameters_request_body_and_responses_are_exact(legacy, canonical, method, op_id):
    op = PATHS[canonical][method]
    expected = EXPECTED[canonical]
    assert _non_path(op) == expected["non_path"]
    assert op.get("requestBody") == expected["requestBody"]
    assert op["responses"] == expected["responses"]
    assert {p["name"] for p in op["parameters"] if p["in"] == "path"} == {"project_id"}
    assert len(op["parameters"]) == len(expected["non_path"]) + 1


def test_expected_table_covers_exactly_the_two_ops():
    assert set(EXPECTED) == {canonical for _, canonical, _, _ in ALL_OPS}


@pytest.mark.parametrize("legacy,canonical,method,op_id", ALL_OPS)
def test_project_id_parameter(legacy, canonical, method, op_id):
    params = {p["name"]: p for p in PATHS[canonical][method]["parameters"] if p["in"] == "path"}
    pid = params["project_id"]
    assert pid["required"] is True
    assert pid["schema"] == {"type": "string", "minLength": 1, "maxLength": 128}


@pytest.mark.parametrize("legacy,canonical,method,op_id", ALL_OPS)
def test_canonical_op_is_not_deprecated_and_has_no_replacement_text(
    legacy, canonical, method, op_id
):
    op = PATHS[canonical][method]
    assert "deprecated" not in op
    assert "DEPRECATED" not in op["description"]
    assert "requestBody" in op or method == "get"
    assert "200" in op["responses"] or "201" in op["responses"]


@pytest.mark.parametrize("legacy,canonical,method,op_id", PROJECT_OPS)
def test_project_ops_declare_project_not_found(legacy, canonical, method, op_id):
    responses = PATHS[canonical][method]["responses"]
    assert responses["404"] == {"$ref": "#/components/responses/AnalyticsProjectNotFound"}


@pytest.mark.parametrize("legacy,canonical,method,op_id", ALL_OPS)
def test_legacy_path_is_absent(legacy, canonical, method, op_id):
    assert legacy not in PATHS


def test_no_legacy_analytics_paths_reappear():
    legacy_exact = {legacy for legacy, _, _, _ in PROJECT_OPS}
    for path in PATHS:
        assert path not in legacy_exact


def test_exactly_these_two_ids_sit_on_the_canonical_paths():
    for _, canonical, method, op_id in ALL_OPS:
        assert PATHS[canonical][method]["operationId"] == op_id
    assert len(ALL_OPS) == 2
    assert len({op_id for *_, op_id in ALL_OPS}) == 2


def test_dashboards_are_views_of_the_summary_not_paths():
    for suffix in RETIRED_DASHBOARDS:
        assert f"{_P}dashboards/{suffix}" not in PATHS


def test_operation_ids_are_unique():
    ids = [
        op["operationId"] for item in PATHS.values() for op in item.values() if "operationId" in op
    ]
    assert len(ids) == len(set(ids))


def test_beta_project_mount_declares_none_of_the_reads():
    for suffix in PROJECT_SUFFIXES:
        assert f"/api/v1beta/projects/{{project_id}}/analytics/{suffix}" not in PATHS
