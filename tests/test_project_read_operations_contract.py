"""Five read operations are declared under /api/v1/projects/{project_id}.

Pins the exact (method, path), operationId and declared statuses of each operation, that
operation ids are unique across the Schema, that the root trace reads are gone and that the
two root report reads are still declared.
"""

from __future__ import annotations

import json

import pytest

from tests._schema_refs import load_json
from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir()
EXEC = load_json(SCHEMAS / "execution" / "execution_endpoints.json")["paths"]
RESULTS = load_json(SCHEMAS / "results" / "results_endpoints.json")["paths"]
P = "/api/v1/projects/{project_id}"
RUNS = P + "/experiment-runs/runs/{run_id}"

COMMON = {"200", "401", "403", "404", "429"}
OPERATIONS = [
    (EXEC, RUNS + "/configurations", "project_experiment_runs.get_configuration_runs", COMMON | {"400"}),
    (RESULTS, RUNS + "/report-payload", "project_experiment_runs_report.get_optimization_report_payload", COMMON | {"400", "500", "501"}),
    (RESULTS, P + "/features/report-module-status", "project_experiment_runs_report.get_report_module_status", COMMON),
    (EXEC, P + "/traces/{trace_id}", "trace.get_trace", COMMON | {"400"}),
    (EXEC, P + "/traces/graphs/{graph_id}", "trace.get_graph", COMMON | {"413"}),
]


@pytest.mark.parametrize("paths,path,op_id,statuses", OPERATIONS)
def test_operation_declared_with_id_and_statuses(paths, path, op_id, statuses) -> None:
    assert set(paths[path]) == {"get"}
    op = paths[path]["get"]
    assert op["operationId"] == op_id
    assert set(op["responses"]) == statuses
    names = {p["name"] for p in op["parameters"] if p["in"] == "path"}
    assert "project_id" in names


def test_trace_spans_are_declared_in_the_200_body() -> None:
    ref = EXEC[P + "/traces/{trace_id}"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    schema = load_json((SCHEMAS / "execution" / ref).resolve())
    assert "spans" in schema["properties"]["data"]["properties"]


def test_operation_ids_are_unique_across_the_schema() -> None:
    seen: dict[str, str] = {}
    for file in SCHEMAS.rglob("*_endpoints.json"):
        for path, item in json.loads(file.read_text())["paths"].items():
            for method, op in item.items():
                oid = op.get("operationId") if isinstance(op, dict) else None
                if oid:
                    assert oid not in seen, (oid, path, seen[oid])
                    seen[oid] = path


def test_root_trace_reads_are_gone_and_root_report_reads_remain() -> None:
    assert "/api/v1/traces/{trace_id}" not in EXEC
    assert "/api/v1/traces/graphs/{graph_id}" not in EXEC
    assert "get" in RESULTS["/api/v1/experiment-runs/runs/{run_id}/report-payload"]
    assert "get" in RESULTS["/api/v1/features/report-module-status"]


def _query_params(paths, path):
    return {p["name"]: p["schema"] for p in paths[path]["get"]["parameters"] if p["in"] == "query"}


def test_configurations_declares_the_served_query_parameters() -> None:
    declared = _query_params(EXEC, RUNS + "/configurations")
    for name in ("page", "per_page", "limit", "offset", "sort_by", "sort_order", "sync", "status", "detailed"):
        assert name in declared, name
    assert declared["page"]["maximum"] == 1_000_000


def test_trace_declares_the_page_ceiling() -> None:
    assert _query_params(EXEC, P + "/traces/{trace_id}")["page"]["maximum"] == 1_000_000


def test_configuration_rows_may_be_degraded_markers_with_warnings() -> None:
    schema = load_json(SCHEMAS / "execution" / "configuration_runs_list_response_schema.json")
    items = schema["properties"]["data"]["properties"]["items"]["items"]["oneOf"]
    assert len(items) == 2
    assert items[0]["properties"]["measures"]["type"] == ["object", "array", "null"]
    assert items[0]["properties"]["score_summary"]["type"] == ["object", "null"]
    assert set(items[1]["required"]) == {"id", "error"}
    assert set(schema["properties"]["warnings"]["items"]["required"]) == {"code", "field", "message", "action"}


def test_report_payload_names_the_provenance_it_serves() -> None:
    schema = load_json(SCHEMAS / "results" / "report_payload_response_schema.json")
    properties = schema["properties"]
    assert "generated_at" in properties
    assert "run_id" in properties["experiment_context"]["properties"]
    assert set(properties["provenance"]["properties"]) == {"data_hash"}


def test_report_payload_declares_its_refusal_bodies() -> None:
    responses = RESULTS[RUNS + "/report-payload"]["get"]["responses"]
    for status in ("500", "501"):
        assert "schema" in responses[status]["content"]["application/json"]


def test_graph_loops_and_metadata_are_nullable_or_array() -> None:
    schema = load_json(SCHEMAS / "execution" / "workflow_graph_response_schema.json")
    data = schema["properties"]["data"]["properties"]
    assert data["loops"]["type"] == ["array", "null"]
    assert data["metadata"]["type"] == ["object", "array", "null"]
