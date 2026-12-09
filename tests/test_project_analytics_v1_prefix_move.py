# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Pin the prefix-only move of six project analytics operations.

Each operation moved from `/api/v1beta/projects/{project_id}/analytics/...` to
`/api/v1/projects/{project_id}/analytics/...`. The committed baseline fixture holds the six
declarations as they were before the move; the new declaration must equal its baseline in every
part (parameters, request, every response), with only the path differing, and the old path
must be gone from every catalog.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from traigent_schema.utils import get_schemas_dir

OLD_PREFIX = "/api/v1beta/projects/{project_id}/analytics/"
NEW_PREFIX = "/api/v1/projects/{project_id}/analytics/"
FIXTURE = Path(__file__).parent / "fixtures" / "project_analytics_v1_prefix_move_baseline.json"

BASELINE = json.loads(FIXTURE.read_text(encoding="utf-8"))["operations"]
SUFFIXES = [path[len(OLD_PREFIX):] for path in BASELINE]
CATALOG = json.loads(
    (get_schemas_dir() / "analytics" / "analytics_endpoints.json").read_text(encoding="utf-8")
)
PLANNED = json.loads(
    (get_schemas_dir() / "planned_projects_endpoints.json").read_text(encoding="utf-8")
)


def test_the_baseline_holds_exactly_the_six_moved_operations():
    assert SUFFIXES == [
        "trends/run-volume",
        "distributions/measures/{measure_key}",
        "exports/fine-tuning.manifest",
        "export-jobs",
        "export-jobs/{job_id}",
        "runs/{run_id}/evaluator-quality",
    ]


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_new_declaration_equals_the_baseline_with_only_the_path_changed(suffix):
    old = BASELINE[OLD_PREFIX + suffix]
    new = CATALOG["paths"][NEW_PREFIX + suffix]
    assert new == old
    # name the shape parts explicitly so a failure points at the part that moved
    for part in ("operationId", "parameters", "requestBody", "responses"):
        assert new["get"].get(part) == old["get"].get(part), part


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_old_path_is_absent_from_the_catalogs(suffix):
    assert OLD_PREFIX + suffix not in CATALOG["paths"]
    assert OLD_PREFIX + suffix not in PLANNED["paths"]


def test_old_404_envelope_is_kept_as_declared_before_the_move():
    for suffix in SUFFIXES:
        new = CATALOG["paths"][NEW_PREFIX + suffix]["get"]["responses"]
        old = BASELINE[OLD_PREFIX + suffix]["get"]["responses"]
        assert new.get("404") == old.get("404"), suffix


# The shared 404 components the moved operations reference must keep their body, not only their name.
EXPECTED_404_BODY = {"application/json": {"schema": {"$ref": "../error_envelope_schema.json"}}}


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_moved_operations_404_component_body_is_pinned(suffix):
    ref = CATALOG["paths"][NEW_PREFIX + suffix]["get"]["responses"]["404"]["$ref"]
    name = ref.rsplit("/", 1)[-1]
    assert ref == f"#/components/responses/{name}"
    assert CATALOG["components"]["responses"][name]["content"] == EXPECTED_404_BODY, name


def test_no_other_beta_project_analytics_declaration_moved():
    still_beta = sorted(
        p for p in CATALOG["paths"] if p.startswith("/api/v1beta/projects/{project_id}/analytics/")
    )
    assert still_beta == [
        OLD_PREFIX + "dashboards/evaluator-quality",
        OLD_PREFIX + "dashboards/observability-summary",
        OLD_PREFIX + "dashboards/optimization-overview",
        OLD_PREFIX + "dashboards/project-usage",
        OLD_PREFIX + "pricing-catalog",
        OLD_PREFIX + "summary",
    ]
