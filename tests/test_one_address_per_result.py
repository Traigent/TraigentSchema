# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""A different result has its own address: no operation selects its result with a view argument."""

from __future__ import annotations

import json
import re
from collections import Counter

import pytest

from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
P = "/api/v1/projects/{project_id}"
B = "/api/v1beta/projects/{project_id}"
RUN = P + "/analytics/runs/{run_id}"
TRACE = B + "/observability/traces/{trace_id}"
EVALUATOR = P + "/evaluators/{evaluator_id}"
METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")

# (method, path, operationId)
ADDED = [
    *(
        ("get", f"{RUN}/{slug}", f"project_analytics_runs.get_run_{slug.replace('-', '_')}")
        for slug in (
            "correlations",
            "evaluator-quality",
            "example-insights",
            "leaderboard",
            "parameter-insights",
            "pareto",
            "provenance",
            "reference-review",
        )
    ),
    ("get", P + "/analytics/optimization-overview",
     "analytics.get_project_optimization_overview_dashboard"),
    ("get", P + "/analytics/evaluator-quality",
     "analytics.get_project_evaluator_quality_dashboard"),
    ("get", P + "/analytics/project-usage", "analytics.get_project_usage_dashboard"),
    ("get", P + "/analytics/observability-summary",
     "analytics.get_project_observability_summary_dashboard"),
    ("get", P + "/analytics/export-jobs/{job_id}/artifact",
     "project_analytics.get_project_export_artifact"),
    ("get", TRACE + "/analysis", "getProjectTraceAnalysis"),
    ("get", TRACE + "/lineage", "getProjectTraceLineage"),
    ("get", TRACE + "/projection", "getProjectTraceProjection"),
    ("get", TRACE + "/score-summary", "getProjectTraceScoreSummary"),
    ("get", B + "/observability/analysis/insights", "getProjectObservabilityAnalysisInsights"),
    ("get", B + "/observability/analysis/tools", "getProjectObservabilityToolAnalysis"),
    ("get", EVALUATOR + "/versions", "project_evaluation.list_evaluator_versions"),
    ("get", EVALUATOR + "/versions/{version_id}", "project_evaluation.get_evaluator_version"),
    ("post", EVALUATOR + "/versions", "project_evaluation.create_evaluator_version"),
    ("get", "/api/v1/audit/health", "audit.get_audit_health"),
    ("get", "/api/v1/audit/statistics", "audit.get_audit_statistics"),
    ("get", "/api/v1/audit/retention-policies", "audit.get_retention_policies"),
]

# Moved to the key address family: (method, path, operationId)
MOVED = [
    ("patch", "/api/v1/keys/{key_id}", "p2_targets.patch_api_key"),
    ("get", "/api/v1/keys/{key_id}/resources", "p2_targets.get_api_key_resources"),
    ("get", "/api/v1/keys/{key_id}/usage", "p2_targets.get_api_key_usage"),
]

REMOVED = [
    ("get", RUN),
    ("get", B + "/observability/analysis"),
    ("get", "/api/v1/audit/summaries"),
]


def _documents() -> list[dict]:
    documents = [json.loads(file.read_text(encoding="utf-8")) for file in S.rglob("*.json")]
    return [d for d in documents if isinstance(d.get("paths"), dict)]


def _operations():
    for document in _documents():
        for path, item in document["paths"].items():
            for method, operation in item.items():
                if method in METHODS:
                    yield document, path, method, item, operation


def _declared(method: str, path: str) -> list[dict]:
    return [o for _, p, m, _, o in _operations() if (m, p) == (method, path)]


def _resolve(document: dict, parameter: dict) -> dict:
    """A parameter given inline or by $ref, into this document or another schema file."""
    while "$ref" in parameter:
        target, _, pointer = parameter["$ref"].partition("#")
        if target:
            document = next(
                json.loads(file.read_text(encoding="utf-8"))
                for file in S.rglob("*.json")
                if file.name == target.rsplit("/", 1)[-1]
            )
        node = document
        for part in pointer.strip("/").split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        parameter = node
    return parameter


# The single experiment run read still selects its result with a view argument.
STILL_SELECTS = {f"GET {P}/experiment-runs/{{experiment_run_ref}}"}


def test_only_the_single_run_read_declares_a_view_query_parameter() -> None:
    offenders = []
    for document, path, method, item, operation in _operations():
        for declared in item.get("parameters", []) + operation.get("parameters", []):
            parameter = _resolve(document, declared)
            if (parameter["in"], parameter["name"]) == ("query", "view"):
                offenders.append(f"{method.upper()} {path}")
    assert set(offenders) == STILL_SELECTS


def test_parameter_references_are_resolved() -> None:
    document = {"components": {"parameters": {"V": {"name": "view", "in": "query"}}}}
    assert _resolve(document, {"$ref": "#/components/parameters/V"})["name"] == "view"


@pytest.mark.parametrize(("method", "path", "operation_id"), ADDED)
def test_address_is_declared_with_one_success_type(
    method: str, path: str, operation_id: str
) -> None:
    (operation,) = _declared(method, path)
    assert operation["operationId"] == operation_id
    success = [code for code in operation["responses"] if code.startswith("2")]
    assert success == (["201"] if method == "post" else ["200"])
    for media in operation["responses"][success[0]]["content"].values():
        assert not {"oneOf", "anyOf", "discriminator"} & set(media["schema"])


@pytest.mark.parametrize(("method", "path", "operation_id"), MOVED)
def test_moved_key_operation_is_at_its_address(method: str, path: str, operation_id: str) -> None:
    (operation,) = _declared(method, path)
    assert operation["operationId"] == operation_id
    old = path.replace("/keys/", "/api-keys/").removesuffix("/resources")
    assert _declared(method, old) == []


@pytest.mark.parametrize(("method", "path", "operation_id"), ADDED + MOVED)
def test_every_path_parameter_is_declared(method: str, path: str, operation_id: str) -> None:
    ((document, item, operation),) = [
        (d, i, o) for d, p, m, i, o in _operations() if (m, p) == (method, path)
    ]
    declared = [
        _resolve(document, p)
        for p in item.get("parameters", []) + operation.get("parameters", [])
    ]
    path_parameters = {p["name"]: p for p in declared if p["in"] == "path"}
    assert set(path_parameters) == set(re.findall(r"{([^}]+)}", path)), operation_id
    assert all(p["required"] for p in path_parameters.values())


@pytest.mark.parametrize(("method", "path"), REMOVED)
def test_selector_address_is_not_declared(method: str, path: str) -> None:
    assert _declared(method, path) == []


def test_added_operation_ids_are_unique_in_every_catalog() -> None:
    ids = Counter(o["operationId"] for *_, o in _operations() if "operationId" in o)
    assert [i for *_, i in ADDED if ids[i] != 1] == []
    assert [name for name, count in ids.items() if count > 1] == []
