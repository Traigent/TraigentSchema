"""The project policy read and update are declared in a listed file."""

from __future__ import annotations

import pytest

from tests._schema_refs import build_registry, load_json, ref_errors
from traigent_schema.utils import get_schemas_dir

PATH = "/api/v1/projects/{project_id}/policies"
SCHEMAS = get_schemas_dir()
CATALOG = load_json(SCHEMAS / "projects" / "project_policies_endpoints.json")
REGISTRY = build_registry()
UPDATE = "https://schemas.traigent.ai/projects/project_export_policy_update_request_schema.json"


def test_the_two_operations_are_listed_and_no_longer_planned() -> None:
    modules = load_json(SCHEMAS / "mep_endpoints.json")["x-endpoint-modules"]
    assert "./projects/project_policies_endpoints.json" in [m["paths_file"] for m in modules]
    assert PATH not in load_json(SCHEMAS / "planned_projects_endpoints.json")["paths"]
    assert set(CATALOG["paths"][PATH]) == {"get", "patch"}
    for operation in CATALOG["paths"][PATH].values():
        assert "x-asserted-against-backend" not in operation
        assert {"401", "403", "404", "422", "429"} <= set(operation["responses"])


def test_a_good_update_passes() -> None:
    assert ref_errors(REGISTRY, UPDATE, {"allow_materialized_exports": True}) == []


@pytest.mark.parametrize("body", [{}, {"unknown_field": 1}], ids=["empty", "unknown-field"])
def test_a_bad_update_fails(body: dict) -> None:
    assert ref_errors(REGISTRY, UPDATE, body)
