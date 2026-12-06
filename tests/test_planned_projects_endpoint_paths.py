# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Pin `exportProjectFineTuningManifest`'s path to the shipped project-scoped route.

Closes TraigentSchema#272. `planned_projects_endpoints.json` declared this operation at
`/api/v1beta/projects/{project_id}/core-exports/fine-tuning.manifest`, a path the API never
served: the manifest read is a project analytics operation, and no `core-exports`-prefixed route
exists for it (that prefix belongs to the sibling `exportProjectFineTuningJsonl` operation only,
which the schema already declares correctly). The operation is declared at
`/api/v1/projects/{project_id}/analytics/exports/fine-tuning.manifest`. A client following the old
declared path would 404.
"""
from __future__ import annotations

import json

from traigent_schema.utils import get_schemas_dir

CORRECT_PATH = "/api/v1/projects/{project_id}/analytics/exports/fine-tuning.manifest"
DRIFTED_PATH = "/api/v1beta/projects/{project_id}/core-exports/fine-tuning.manifest"


def _load_planned_projects_spec() -> dict:
    schemas_dir = get_schemas_dir()
    with open(schemas_dir / "planned_projects_endpoints.json", encoding="utf-8") as handle:
        return json.load(handle)


def _resolve_path_item(item: dict) -> dict:
    """Follow a path-item `$ref` into the canonical analytics catalog.

    The eleven project analytics operations are declared once in
    `analytics/analytics_endpoints.json`; this catalog keeps its path keys and
    points each at that declaration.
    """
    ref = item.get("$ref")
    if ref is None:
        return item
    file_part, pointer = ref.split("#", 1)
    with open(get_schemas_dir() / file_part, encoding="utf-8") as handle:
        node = json.load(handle)
    for token in pointer.lstrip("/").split("/"):
        node = node[token.replace("~1", "/").replace("~0", "~")]
    return node


def test_export_fine_tuning_manifest_path_matches_live_backend_route() -> None:
    spec = _load_planned_projects_spec()
    paths = spec["paths"]

    assert CORRECT_PATH in paths, (
        "exportProjectFineTuningManifest must be declared at the real, shipped "
        f"analytics-blueprint path; got paths={sorted(paths)}"
    )
    operation = _resolve_path_item(paths[CORRECT_PATH])["get"]
    assert operation["operationId"] == "project_analytics.export_project_fine_tuning_manifest"


def test_export_fine_tuning_manifest_no_longer_uses_drifted_core_exports_path() -> None:
    spec = _load_planned_projects_spec()
    assert DRIFTED_PATH not in spec["paths"], (
        "the drifted core-exports path must not reappear; the served route for "
        "this operation lives under /analytics/exports, not /core-exports"
    )


def test_sibling_fine_tuning_jsonl_export_still_uses_core_exports_path() -> None:
    """exportProjectFineTuningJsonl genuinely lives under core-exports — only the manifest
    operation had drifted, so this sibling path must be left untouched."""
    spec = _load_planned_projects_spec()
    jsonl_path = "/api/v1beta/projects/{project_id}/core-exports/fine-tuning.jsonl"
    assert jsonl_path in spec["paths"]
    assert spec["paths"][jsonl_path]["get"]["operationId"] == "exportProjectFineTuningJsonl"
