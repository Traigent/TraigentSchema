# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Path move of the project-scoped measure operations.

Each moved operation must equal its pre-move operation (committed fixture, commit 8df49e21)
after removing exactly two differences: the path key, and the added project_id path parameter.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
NP = "/api/v1/projects/{project_id}"
FIXTURE = Path(__file__).parent / "fixtures" / "project_measure_report_overview_move_baseline.json"

MOVED = {
    ("get", NP + "/measures"),
    ("post", NP + "/measures"),
    ("post", NP + "/measures/default"),
    ("get", NP + "/measures/{measure_id}"),
    ("put", NP + "/measures/{measure_id}"),
    ("delete", NP + "/measures/{measure_id}"),
}
PROJECT_ID = {
    "name": "project_id",
    "in": "path",
    "required": True,
    "schema": {"type": "string", "minLength": 1, "maxLength": 128},
}
RETIRED_PATHS = [
    "/api/v1/measures",
    "/api/v1/measures/default",
    "/api/v1/measures/{measure_id}",
    "/api/v1beta/projects/{project_id}/measures",
    "/api/v1beta/projects/{project_id}/measures/default",
    "/api/v1beta/projects/{project_id}/measures/{measure_id}",
    "/api/v1beta/projects/{project_id}/core-metrics/overview",
    "/api/v1beta/core-metrics/overview",
    "/api/v1/projects/{project_id}/core-metrics/overview",
]


def _load(rel: str) -> dict:
    return json.loads((S / rel).read_text(encoding="utf-8"))


def _catalogs() -> dict[str, dict]:
    return {
        "measures/measures_endpoints.json": _load("measures/measures_endpoints.json")["paths"],
        "planned_projects_endpoints.json": _load("planned_projects_endpoints.json")["paths"],
    }


def _fixture() -> list[dict]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["entries"]


def _head_op(method: str, path: str) -> dict:
    for paths in _catalogs().values():
        if path in paths and method in paths[path]:
            return paths[path][method]
    raise AssertionError(f"{method} {path} is not declared")


def test_the_moved_operations_are_declared_on_the_project_paths() -> None:
    declared = {
        (m, p)
        for paths in _catalogs().values()
        for p, item in paths.items()
        for m in item
        if p.startswith(NP) and (m, p) in MOVED
    }
    assert declared == MOVED


def test_root_and_beta_declarations_are_gone() -> None:
    for paths in _catalogs().values():
        assert not set(RETIRED_PATHS) & set(paths)


def test_each_moved_operation_equals_its_pre_move_operation() -> None:
    entries = [e for e in _fixture() if (e["method"], e["new_path"]) in MOVED]
    assert {(e["method"], e["new_path"]) for e in entries} == MOVED
    for entry in entries:
        key = (entry["method"], entry["new_path"])
        head = copy.deepcopy(_head_op(*key))
        base = copy.deepcopy(entry["base_operation"])
        # the one added parameter is project_id; nothing else may differ
        params = head.get("parameters", [])
        assert params and params[0] == PROJECT_ID, key
        head["parameters"] = params[1:]
        if not head["parameters"]:
            del head["parameters"]
        # the shared 403 is not part of the recorded declaration
        if "403" not in base["responses"]:
            refusal = head["responses"].pop("403", None)
            assert refusal is None or refusal["description"] == (
                "The caller may not use this operation."
            ), key
        assert head == base, key
