"""Project, experiment list, requirement list, metrics and configuration run write operations."""

from __future__ import annotations

import copy
from urllib.parse import urljoin

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import SCHEMA_ID_BASE, build_registry, get_schemas_dir, load_json

RUN = "/api/v1/projects/{project_id}/configuration-runs/{configuration_run_ref}"
PROJECT = "/api/v1beta/projects/{project_id}"

PROJECTS = "projects/projects_endpoints.json"
EXECUTION = "execution/execution_endpoints.json"
ANALYTICS = "analytics/analytics_endpoints.json"
REQUIREMENTS = "production_requirements/production_requirement_list_endpoints.json"

OPERATIONS = [
    (PROJECTS, "post", "/api/v1beta/projects", "projects.create_project"),
    (PROJECTS, "patch", PROJECT, "projects.update_project"),
    (EXECUTION, "get", PROJECT + "/experiments", "project_experiments.get_experiments"),
    (
        REQUIREMENTS,
        "get",
        PROJECT + "/production-requirements",
        "project_production_requirements.list_project_requirements",
    ),
    (
        ANALYTICS,
        "get",
        PROJECT + "/core-metrics/overview",
        "project_core_metrics_v1beta.get_core_metrics_overview",
    ),
    (
        ANALYTICS,
        "get",
        PROJECT + "/core-metrics/experiments/{experiment_id}/trend",
        "project_core_metrics_v1beta.get_experiment_trend",
    ),
    (EXECUTION, "put", RUN + "/status", "configuration_run.update_configuration_run_status"),
    (
        EXECUTION,
        "put",
        RUN + "/measurement",
        "configuration_run.update_configuration_run_measurement",
    ),
    (
        EXECUTION,
        "put",
        RUN + "/summary-stats",
        "configuration_run.update_configuration_run_summary_stats",
    ),
]

PROJECT_ROW = {
    "id": "project_demo",
    "tenant_id": "tenant_demo",
    "tenant_name": "Demo",
    "name": "Demo project",
    "slug": "demo-project",
    "description": None,
    "is_default": False,
    "status": "active",
    "created_by": "user_demo",
    "updated_by": "user_demo",
    "created_at": "2026-01-01T00:00:00",
    "updated_at": "2026-01-01T00:00:00",
}
PAGINATION = {
    "page": 1,
    "per_page": 20,
    "total": 1,
    "total_pages": 1,
    "has_next": False,
    "has_prev": False,
}
EXPERIMENT_ROW = {
    "id": "exp_demo",
    "experiment_id": "exp_demo",
    "name": "Demo experiment",
    "description": None,
    "configurations": {},
    "status": "PENDING",
    "dataset_id": None,
    "benchmark_id": None,
    "evaluation_set_id": None,
    "eval_dataset_id": None,
    "dataset_name": None,
    "agent_id": None,
    "model_parameters_id": None,
    "experiment_parameters": {},
    "created_at": "2026-01-01T00:00:00",
    "updated_at": "2026-01-01T00:00:00",
    "last_run_at": None,
    "measures": [],
    "configuration_runs_count": 0,
    "total_examples": 0,
    "hidden": False,
    "hidden_at": None,
    "optimization_runs_count": 0,
}
RUN_RECORD = {
    "id": "configuration_run_demo",
    "experiment_run_id": "run_demo",
    "experiment_parameters": {},
    "measures": {"accuracy": 0.5},
    "summary_stats": {},
    "metadata": {},
    "workflow_metadata": None,
    "status": "RUNNING",
    "error_message": None,
    "started_at": "2026-01-01T00:00:00",
    "completed_at": None,
    "created_at": "2026-01-01T00:00:00",
    "updated_at": "2026-01-01T00:00:00",
}


def _envelope(message, data):
    return {"success": True, "message": message, "data": data}


@pytest.fixture(scope="module")
def registry():
    return build_registry()


def _operation(catalog, method, path):
    return load_json(get_schemas_dir() / catalog)["paths"][path][method]


def _errors(registry, catalog, schema, instance):
    """Validate against a schema written inside a catalog; refs are relative to the catalog."""
    document = load_json(get_schemas_dir() / catalog)
    base = SCHEMA_ID_BASE + catalog

    def absolute(node):
        if isinstance(node, dict):
            if "$ref" in node:
                ref = node["$ref"]
                if ref.startswith("#/components/schemas/"):
                    return absolute(copy.deepcopy(document["components"]["schemas"][ref[21:]]))
                return {"$ref": urljoin(base, ref)}
            return {key: absolute(value) for key, value in node.items()}
        if isinstance(node, list):
            return [absolute(value) for value in node]
        return node

    validator = Draft7Validator(absolute(schema), registry=registry)
    return [error.message for error in validator.iter_errors(instance)]


def _answer(registry, catalog, method, path, status, instance):
    response = _operation(catalog, method, path)["responses"][status]
    schema = response["content"]["application/json"]["schema"]
    return _errors(registry, catalog, schema, instance)


def _request(registry, catalog, method, path, instance):
    schema = _operation(catalog, method, path)["requestBody"]["content"]["application/json"][
        "schema"
    ]
    return _errors(registry, catalog, schema, instance)


@pytest.mark.parametrize(("catalog", "method", "path", "operation_id"), OPERATIONS)
def test_entry_is_declared(registry, catalog, method, path, operation_id):
    operation = _operation(catalog, method, path)
    assert operation["operationId"] == operation_id
    assert "x-asserted-against-backend" not in operation
    declared = {p["name"] for p in operation.get("parameters", []) if p["in"] == "path"}
    assert declared == {part[1:-1] for part in path.split("/") if part.startswith("{")}
    assert "401" in operation["responses"]
    bodies = [r for r in operation["responses"].values()]
    bodies += [operation["requestBody"]] if "requestBody" in operation else []
    for body in bodies:
        for media in body.get("content", {}).values():
            # An unresolvable ref raises here.
            _errors(registry, catalog, media["schema"], {})


@pytest.mark.parametrize(
    ("catalog", "method", "path", "status", "good", "bad"),
    [
        (
            EXECUTION,
            "get",
            PROJECT + "/experiments",
            "200",
            _envelope(
                "Experiments retrieved successfully",
                {"items": [EXPERIMENT_ROW], "pagination": PAGINATION, "hidden_count": 0},
            ),
            [
                _envelope("Experiments retrieved successfully", {"items": [EXPERIMENT_ROW], "hidden_count": 0}),
                _envelope(
                    "Experiments retrieved successfully",
                    {"items": [{**EXPERIMENT_ROW, "extra": 1}], "pagination": PAGINATION, "hidden_count": 0},
                ),
            ],
        ),
        (
            REQUIREMENTS,
            "get",
            PROJECT + "/production-requirements",
            "200",
            {"items": []},
            [{}, {"items": [{"head_id": "head_demo"}]}],
        ),
        (
            ANALYTICS,
            "get",
            PROJECT + "/core-metrics/overview",
            "200",
            _envelope(
                "Core metrics retrieved successfully",
                {
                    "tenant_id": "tenant_demo",
                    "project_id": "project_demo",
                    "entities": {"experiments": 1},
                    "statuses": {"experiments": {"PENDING": 1}},
                    "recent_run_volume": [{"date": "2026-01-01", "count": 1}],
                    "measure_summary": {},
                },
            ),
            [
                _envelope("Core metrics retrieved successfully", {}),
                {"success": True, "data": None},
            ],
        ),
        (
            ANALYTICS,
            "get",
            PROJECT + "/core-metrics/experiments/{experiment_id}/trend",
            "200",
            _envelope(
                "Experiment trend retrieved successfully",
                {
                    "experiment_id": "exp_demo",
                    "experiment_name": "Demo experiment",
                    "project_id": "project_demo",
                    "runs_total": 0,
                    "configuration_runs_total": 0,
                    "daily_runs": [],
                    "daily_configuration_runs": [],
                    "measure_summary": {},
                },
            ),
            [
                _envelope("Experiment trend retrieved successfully", {"runs_total": 0}),
                _envelope("Experiment trend retrieved successfully", None),
            ],
        ),
        (
            EXECUTION,
            "put",
            RUN + "/status",
            "200",
            RUN_RECORD,
            [{**RUN_RECORD, "status": "DONE"}, _envelope("Updated", RUN_RECORD)],
        ),
    ],
)
def test_success_answers(registry, catalog, method, path, status, good, bad):
    assert _answer(registry, catalog, method, path, status, good) == []
    for instance in bad:
        assert _answer(registry, catalog, method, path, status, instance)


@pytest.mark.parametrize(
    ("catalog", "method", "path", "good", "bad"),
    [
        (
            PROJECTS,
            "post",
            "/api/v1beta/projects",
            [{"name": "Demo"}, {"name": " Demo ", "slug": "Demo-1", "description": None}],
            [{"slug": "demo"}, {"name": "Demo", "status": "active"}],
        ),
        (
            PROJECTS,
            "patch",
            PROJECT,
            [{}, {"status": "archived", "name": None}],
            [{"status": "deleted"}, {"other": 1}],
        ),
        (
            EXECUTION,
            "put",
            RUN + "/status",
            [{"status": "FAILED", "error": "timed out"}],
            [{}, {"status": "DONE"}],
        ),
        (
            EXECUTION,
            "put",
            RUN + "/measurement",
            [
                {"measures": {"accuracy": 0.5}},
                {"measures": {"metrics": {"accuracy": 0.5}, "execution_time": 2}},
                {"measures": [{"accuracy": 1}]},
            ],
            [{"measures": {}}, {"measures": []}],
        ),
        (
            EXECUTION,
            "put",
            RUN + "/summary-stats",
            [{"summary_stats": {"metrics": {"accuracy": 0.5}, "total_examples": 2}}],
            [{"summary_stats": {}}, {"summary_stats": {"execution_time": -1}}],
        ),
    ],
)
def test_request_bodies(registry, catalog, method, path, good, bad):
    for instance in good:
        assert _request(registry, catalog, method, path, instance) == []
    for instance in bad:
        assert _request(registry, catalog, method, path, instance)


def test_listed_requirement_matches_the_written_one():
    written = load_json(
        get_schemas_dir() / "production_requirements/production_requirement_write_endpoints.json"
    )["components"]["schemas"]["ProductionRequirement"]
    listed = load_json(get_schemas_dir() / REQUIREMENTS)["components"]["schemas"][
        "ProductionRequirement"
    ]
    assert listed == written


CORRECTED = [
    (PROJECTS, "get", "/api/v1beta/projects", "listProjects"),
    (PROJECTS, "get", PROJECT, "getProject"),
    (PROJECTS, "get", PROJECT + "/memberships", "listProjectMemberships"),
    (PROJECTS, "post", PROJECT + "/memberships", "createProjectMembership"),
    (PROJECTS, "patch", PROJECT + "/memberships/{membership_id}", "updateProjectMembership"),
    (
        "production_requirements/production_requirement_write_endpoints.json",
        "post",
        PROJECT + "/production-requirements",
        "project_production_requirements.create_project_requirement",
    ),
    (
        "production_requirements/tvl_reactive_import_endpoints.json",
        "post",
        PROJECT + "/production-requirements/tvl-import",
        "importTvlReactiveContract",
    ),
]


@pytest.mark.parametrize("document,method,path,operation_id", CORRECTED)
def test_project_operation_is_declared_at_its_address(document, method, path, operation_id):
    assert load_json(get_schemas_dir() / document)["paths"][path][method]["operationId"] == (
        operation_id
    )


def test_no_second_address_is_declared_for_these_operations():
    second = [path.replace("/api/v1beta/", "/api/v1/") for _, _, path, _ in CORRECTED]
    second += [
        "/api/v1/projects/{project_id}/core-metrics/overview",
        "/api/v1/projects/{project_id}/experiments/{experiment_ref}/trend",
    ]
    declared = {
        (method, path)
        for catalog in get_schemas_dir().rglob("*_endpoints.json")
        for path, item in load_json(catalog).get("paths", {}).items()
        for method in item
    }
    assert not {(method, path) for method, path in declared if path in second}
