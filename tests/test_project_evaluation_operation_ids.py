# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Project evaluator and score operations declare unique operationIds and their path parameters."""

from __future__ import annotations

import json
import re
from collections import Counter

import pytest

from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
P = "/api/v1/projects/{project_id}"
METHODS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")

OPERATIONS = [
    ("post", P + "/evaluators", "project_evaluation.create_evaluator"),
    ("get", P + "/evaluators/{evaluator_id}", "project_evaluation.get_evaluator"),
    ("patch", P + "/evaluators/{evaluator_id}", "project_evaluation.update_evaluator"),
    ("post", P + "/evaluators/{evaluator_id}/execute", "project_evaluation.execute_evaluator"),
    ("post", P + "/evaluators/{evaluator_id}/backfill", "project_evaluation.backfill_evaluator"),
    ("post", P + "/scores", "project_evaluation.create_score"),
]


def _operation(method: str, path: str) -> dict:
    catalog = S / "observability" / "observability_endpoints.json"
    return json.loads(catalog.read_text(encoding="utf-8"))["paths"][path][method]


def _declared_ids() -> Counter:
    ids: Counter = Counter()
    for file in S.rglob("*.json"):
        paths = json.loads(file.read_text(encoding="utf-8")).get("paths")
        for item in (paths or {}).values():
            ids.update(
                op["operationId"]
                for method, op in item.items()
                if method in METHODS and "operationId" in op
            )
    return ids


@pytest.mark.parametrize(("method", "path", "operation_id"), OPERATIONS)
def test_operation_declares_its_id(method: str, path: str, operation_id: str) -> None:
    assert _operation(method, path)["operationId"] == operation_id


@pytest.mark.parametrize(("method", "path"), [(method, path) for method, path, _ in OPERATIONS])
def test_operation_declares_every_path_parameter(method: str, path: str) -> None:
    declared = [p for p in _operation(method, path)["parameters"] if p["in"] == "path"]
    assert [p["name"] for p in declared] == re.findall(r"{([^}]+)}", path)
    assert all(p["required"] is True for p in declared)


def test_operation_ids_are_unique_in_every_catalog() -> None:
    ids = _declared_ids()
    assert all(ids[operation_id] == 1 for _, _, operation_id in OPERATIONS)
    assert [name for name, count in ids.items() if count > 1] == []
