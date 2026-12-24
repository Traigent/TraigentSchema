"""The operations that carry ``x-asserted-against-backend: false``.

A new mark, or a mark taken off, is a change to this list and is seen in review.
"""

from __future__ import annotations

from tests._schema_refs import get_schemas_dir, load_json

MARK = "x-asserted-against-backend"
METHODS = ("get", "post", "put", "patch", "delete")

MARKED = [
    ("analytics/analytics_endpoints.json", "post", "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/evaluator-quality/compute"),
    ("analytics/analytics_endpoints.json", "get", "/api/v1/analytics/runs/{run_id}/director-evidence"),
    ("certification/certificate_build_sessions_endpoints.json", "post", "/api/v1/projects/{project_id}/certificate-build-sessions/{bsn}/abandon"),
    ("certification/certificate_build_sessions_endpoints.json", "get", "/api/v1/projects/{project_id}/certificate-build-sessions/readiness"),
    ("datasets/datasets_endpoints.json", "post", "/api/v1/projects/{project_id}/datasets/{dataset_id}/archive"),
    ("datasets/datasets_endpoints.json", "post", "/api/v1/projects/{project_id}/datasets/{dataset_id}/unarchive"),
    ("economics/economics_endpoints.json", "post", "/api/v1/economics/recommendation"),
    ("execution/best_config_agent_head_config_endpoints.json", "post", "/api/v1/best-configs/agent-heads/{agent_ref}/deploy-publications"),
    ("execution/best_config_deploy_endpoints.json", "get", "/api/v1/best-configs/agent-heads/{agent_ref}/publish-results/{key}"),
    ("execution/execution_endpoints.json", "post", "/api/v1/projects/{project_id}/experiments/search"),
    ("execution/execution_endpoints.json", "get", "/api/v1/projects/{project_id}/experiments/{experiment_ref}"),
    ("execution/run_snapshot_link_endpoints.json", "post", "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/snapshot-links"),
    ("execution/run_snapshot_link_endpoints.json", "get", "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/snapshot-links"),
    ("measures/measures_endpoints.json", "get", "/api/v1/projects/{project_id}/metrics"),
    ("measures/measures_endpoints.json", "post", "/api/v1/projects/{project_id}/metrics"),
    ("measures/measures_endpoints.json", "get", "/api/v1/metrics"),
    ("measures/measures_endpoints.json", "post", "/api/v1/metrics"),
    ("measures/measures_endpoints.json", "get", "/api/v1/metrics/{metric_ref}"),
    ("measures/measures_endpoints.json", "patch", "/api/v1/metrics/{metric_ref}"),
    ("measures/measures_endpoints.json", "delete", "/api/v1/metrics/{metric_ref}"),
    ("observability/observability_endpoints.json", "post", "/api/v1/observability/events/ingest"),
    ("observability/observability_endpoints.json", "get", "/api/v1/observability/ingests/{ingest_id}"),
    ("optimization/label_write_endpoints.json", "post", "/api/v1/optimization/labels"),
    ("optimization/release_endpoints.json", "post", "/api/v1/projects/{project_id}/agents/{agent_ref}/release-candidates"),
    ("optimization/release_endpoints.json", "get", "/api/v1/projects/{project_id}/agents/{agent_ref}/release-candidates"),
    ("optimization/release_endpoints.json", "get", "/api/v1/projects/{project_id}/agents/{agent_ref}/release-candidates/{candidate_ref}"),
    ("optimization/token_refs_endpoints.json", "post", "/api/v1/optimization/token-refs"),
    ("planned_projects_endpoints.json", "get", "/api/v1beta/projects/{project_id}/membership-candidates"),
    ("specification/specification_endpoints.json", "put", "/api/v1/projects/{project_id}/agents/{agent_ref}/specification/runs/{configuration_run_ref}/verdicts"),
    ("specification/specification_endpoints.json", "get", "/api/v1/projects/{project_id}/agents/{agent_ref}/specification/runs/{configuration_run_ref}/verdicts"),
]


def test_marked_operations_are_the_listed_ones():
    base = get_schemas_dir()
    found = []
    for catalog in sorted(base.rglob("*_endpoints.json")):
        document = load_json(catalog)
        for path, item in document.get("paths", {}).items():
            for method, operation in item.items():
                if method not in METHODS:
                    continue
                if operation.get(MARK, item.get(MARK, document.get(MARK))) is False:
                    found.append((catalog.relative_to(base).as_posix(), method, path))
    assert sorted(found) == sorted(MARKED)
