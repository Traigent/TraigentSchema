# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Pin the in-place moves of operations to their /api/v1/projects/{project_id}/ paths.

The committed baseline fixture holds each declaration as it was before the move. The new
declaration must equal its baseline except for the added path parameters: `project_id`
first, then any path parameter the old declaration left undeclared. The operation id, the
request body and every response are unchanged, and the old path is gone from every catalog
(no alias is kept).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from traigent_schema.utils import _CONTRACT_FILES as CONTRACT_FILES
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
FIXTURE = Path(__file__).parent / "fixtures" / "project_prefix_moves_b5_b8_baseline.json"
_FIXTURE = json.loads(FIXTURE.read_text(encoding="utf-8"))
BASELINE = _FIXTURE["operations"]
ADDED = _FIXTURE["added_path_parameters"]

P = "/api/v1/projects/{project_id}"
# (catalog, old path, new path, operation ids by method)
MOVES = [
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/runs/{run_id}/evaluator-promotion/evaluate",
        P + "/analytics/runs/{run_id}/evaluator-promotion/evaluate",
        {"post": "evaluator_promotion.evaluate_evaluator_promotion"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/runs/{run_id}/evaluator-promotion",
        P + "/analytics/runs/{run_id}/evaluator-promotion",
        {"get": "evaluator_promotion.list_evaluator_promotion_decisions"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/compute",
        P + "/example-scoring/{experiment_run_id}/compute",
        {"post": "example_scoring.compute_example_scores"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/features",
        P + "/example-scoring/{experiment_run_id}/features",
        {"post": "example_scoring.upload_example_features"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/jobs/{job_id}",
        P + "/example-scoring/jobs/{job_id}",
        {"get": "example_scoring.get_job_status"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/scores",
        P + "/example-scoring/{experiment_run_id}/scores",
        {"get": "example_scoring.get_example_scores"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/dataset-quality",
        P + "/example-scoring/{experiment_run_id}/dataset-quality",
        {"get": "example_scoring.get_dataset_quality"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/curation-advice",
        P + "/example-scoring/{experiment_run_id}/curation-advice",
        {"get": "example_scoring.get_curation_advice"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/example-scoring/{experiment_run_id}/summary",
        P + "/example-scoring/{experiment_run_id}/summary",
        {"get": "example_scoring.get_scoring_summary"},
    ),
    (
        "guidance/guidance_endpoints.json",
        "/api/v1/sessions/{session_id}/guidance-plan",
        P + "/sessions/{session_id}/guidance-plan",
        {"post": "guidance.create_guidance_plan"},
    ),
    (
        "guidance/guidance_endpoints.json",
        "/api/v1/sessions/{session_id}/guidance-results",
        P + "/sessions/{session_id}/guidance-results",
        {"post": "guidance.submit_guidance_results"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/experiments/{experiment_run_id}/next-steps",
        P + "/analytics/experiments/{experiment_run_id}/next-steps",
        {"get": "next_steps.get_next_steps"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/experiments/{experiment_run_id}/fit-irt",
        P + "/analytics/experiments/{experiment_run_id}/fit-irt",
        {"post": "next_steps.fit_irt_model"},
    ),
    (
        "analytics/analytics_endpoints.json",
        "/api/v1/analytics/experiments/{experiment_run_id}/next-steps/{decision_id}/receipt",
        P + "/analytics/experiments/{experiment_run_id}/next-steps/{decision_id}/receipt",
        {"post": "next_steps.record_next_step_receipt"},
    ),
]
IDS = [old for _, old, _, _ in MOVES]
# Old declarations that carried no operationId: the move declares the backend operation id.
OPERATION_ID_ADDED = {
    "/api/v1/sessions/{session_id}/guidance-plan",
    "/api/v1/sessions/{session_id}/guidance-results",
}


def _catalog(rel: str) -> dict:
    return json.loads((S / rel).read_text(encoding="utf-8"))


def test_the_baseline_holds_exactly_the_moved_operations():
    assert sorted(BASELINE) == sorted(IDS)
    assert sorted(ADDED) == sorted(IDS)


@pytest.mark.parametrize(("rel", "old", "new", "op_ids"), MOVES, ids=IDS)
def test_new_declaration_equals_the_baseline_plus_path_parameters(rel, old, new, op_ids):
    declared = _catalog(rel)["paths"][new]
    before = BASELINE[old]
    assert sorted(declared) == sorted(before) == sorted(op_ids)
    for method, op_id in op_ids.items():
        new_op, old_op = declared[method], before[method]
        assert new_op["operationId"] == op_id
        if old in OPERATION_ID_ADDED:
            assert "operationId" not in old_op
        else:
            assert old_op["operationId"] == op_id
        for part in set(new_op) | set(old_op):
            if part not in ("parameters", "operationId"):
                assert new_op.get(part) == old_op.get(part), (method, part)
        old_params = old_op.get("parameters", [])
        added = new_op["parameters"][: len(new_op["parameters"]) - len(old_params)]
        assert new_op["parameters"][len(added):] == old_params
        # every added declaration is pinned whole: name, location, required, description and schema
        assert added == ADDED[old][method], (method, "added path parameters")
        assert added[0]["name"] == "project_id"
        assert all(p["in"] == "path" and p["required"] for p in added)
        path_names = re.findall(r"{([^}]+)}", new)
        declared_path = [p["name"] for p in new_op["parameters"] if p["in"] == "path"]
        assert sorted(declared_path) == sorted(path_names)


def _normalized(template: str) -> str:
    """Placeholder names do not matter for matching: `{id}` and `{job_id}` are the same segment."""
    return re.sub(r"\{[^/{}]*\}", "{}", template)


def _loaded_catalogs() -> dict[str, dict]:
    """Every catalog the validator loads: each contract root plus its endpoint modules, transitively."""
    found: dict[str, dict] = {}
    pending = [CONTRACT_FILES[name] for name in sorted(CONTRACT_FILES)]
    while pending:
        rel = Path(pending.pop()).as_posix()
        if rel in found:
            continue
        spec = _catalog(rel)
        found[rel] = spec
        for module in spec.get("x-endpoint-modules", []):
            paths_file = module.get("paths_file") if isinstance(module, dict) else None
            if isinstance(paths_file, str):
                target = (S / Path(rel).parent / paths_file).resolve().relative_to(S.resolve())
                pending.append(target.as_posix())
    return found


CATALOGS = _loaded_catalogs()


def test_the_loaded_catalogs_include_the_ones_a_filename_glob_misses():
    assert "certification/certification_endpoints_v0.json" in CATALOGS
    for _, _, new, _ in MOVES:
        assert any(new in spec.get("paths", {}) for spec in CATALOGS.values()), new


@pytest.mark.parametrize("old", IDS)
def test_old_path_is_absent_from_every_loaded_catalog(old):
    target = _normalized(old)
    escaped = old.replace("~", "~0").replace("/", "~1")
    for rel, spec in CATALOGS.items():
        declared = {_normalized(path) for path in spec.get("paths", {})}
        assert target not in declared, rel
        assert escaped not in json.dumps(spec), rel
