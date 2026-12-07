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
    (RESULTS, RUNS + "/report-payload", "project_experiment_runs_report.get_optimization_report_payload", COMMON | {"400", "501"}),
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
