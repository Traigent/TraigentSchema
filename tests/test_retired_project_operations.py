# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Retired operations stay undeclared, and their surviving counterparts stay declared."""

from __future__ import annotations

import json

import pytest

from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
P = "/api/v1/projects/{project_id}"
B = "/api/v1beta/projects/{project_id}"
ANALYTICS = "analytics/analytics_endpoints.json"
OBSERVABILITY = "observability/observability_endpoints.json"

RETIRED = [
    (ANALYTICS, "get", P + "/example-scoring/{experiment_run_id}/curation-advice"),
    (ANALYTICS, "post", P + "/analytics/experiments/{experiment_run_id}/fit-irt"),
    (ANALYTICS, "get", P + "/analytics/experiments/{experiment_run_id}/next-steps"),
    (
        ANALYTICS,
        "post",
        P + "/analytics/experiments/{experiment_run_id}/next-steps/{decision_id}/receipt",
    ),
    (OBSERVABILITY, "post", B + "/evaluators"),
    (OBSERVABILITY, "get", B + "/evaluators/{evaluator_id}"),
    (OBSERVABILITY, "patch", B + "/evaluators/{evaluator_id}"),
    (OBSERVABILITY, "post", B + "/evaluators/{evaluator_id}/execute"),
    (OBSERVABILITY, "post", B + "/evaluators/{evaluator_id}/backfill"),
    (OBSERVABILITY, "post", B + "/scores"),
]


def _paths(rel: str) -> dict:
    return json.loads((S / rel).read_text(encoding="utf-8"))["paths"]


@pytest.mark.parametrize(("rel", "method", "path"), RETIRED)
def test_retired_operation_is_not_declared(rel: str, method: str, path: str) -> None:
    assert method not in _paths(rel).get(path, {})


@pytest.mark.parametrize(
    ("method", "path"),
    [(method, path.replace(B, P)) for rel, method, path in RETIRED if rel == OBSERVABILITY],
)
def test_project_counterpart_is_declared(method: str, path: str) -> None:
    assert method in _paths(OBSERVABILITY)[path]


@pytest.mark.parametrize("path", [P + "/evaluators", P + "/scores"])
def test_list_read_on_a_shared_path_is_kept(path: str) -> None:
    assert "get" in _paths(OBSERVABILITY)[path]


def test_agent_conflict_body_names_no_retired_archive_address() -> None:
    body = json.loads((S / "agents/agent_conflict_error_schema.json").read_text(encoding="utf-8"))
    assert not {"can_archive", "archive_url_template"} & set(body["properties"])
