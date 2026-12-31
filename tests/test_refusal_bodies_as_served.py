"""Refusals that come in more than one body accept each of them, and nothing else."""

from __future__ import annotations

import json
import posixpath
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

SCHEMAS = Path(__file__).resolve().parents[1] / "traigent_schema" / "schemas"
PROJECT = "/api/v1/projects/{project_id}"
RUN = PROJECT + "/experiment-runs/{experiment_run_ref}"
JOBS = "/api/v2/internal/smartops"
USUAL = {"success": False, "message": "Refused", "error": "Refused", "error_code": "REFUSED"}
FEATURE_OFF = {
    "success": False,
    "message": "Refused",
    "error": "capability_disabled",
    "error_code": "capability_disabled",
    "capability": "example",
}
AGENTS = "agents/agents_endpoints.json"
DATASETS = "datasets/datasets_endpoints.json"
IDENTITY = "datasets/content_identity_endpoints.json"
ANALYTICS = "analytics/analytics_endpoints.json"
GUIDANCE = "guidance/guidance_endpoints.json"
SMARTOPS = "smartops_v2/smartops_v2_endpoints.json"
HEAD = "optimization/best_config_head_endpoints.json"
REQUIREMENTS = "production_requirements/production_requirement_list_endpoints.json"
# (file, method, address, status, the refusal while a feature is off is described too)
CASES = [
    (AGENTS, "get", PROJECT + "/agents", "403", False),
    (AGENTS, "post", PROJECT + "/agents", "403", True),
    (AGENTS, "post", PROJECT + "/agents/search", "403", False),
    (AGENTS, "get", PROJECT + "/agents/{agent_ref}", "403", False),
    (AGENTS, "put", PROJECT + "/agents/{agent_ref}", "403", True),
    (AGENTS, "delete", PROJECT + "/agents/{agent_ref}", "403", False),
    (AGENTS, "post", "/api/v1/agents/resolve-context", "403", False),
    (AGENTS, "post", PROJECT + "/model-parameters", "403", True),
    (HEAD, "get", PROJECT + "/agents/{agent_ref}/best-config-head", "403", False),
    (ANALYTICS, "get", RUN + "/decision-payload", "403", False),
    (ANALYTICS, "get", RUN + "/report", "403", False),
    (
        REQUIREMENTS,
        "get",
        "/api/v1beta/projects/{project_id}/production-requirements",
        "403",
        False,
    ),
    ("auth/auth_endpoints.json", "post", "/api/v1/auth/verify-email", "403", False),
    (GUIDANCE, "post", "/api/v1/guidance/cold-start-plan", "403", False),
    (GUIDANCE, "post", PROJECT + "/sessions/{session_id}/guidance-plan", "403", False),
    (GUIDANCE, "post", PROJECT + "/sessions/{session_id}/guidance-results", "403", False),
    (
        SMARTOPS,
        "post",
        "/api/v1/lifecycles/{lifecycle_id}/decisions/{decision_id}/receipts",
        "403",
        False,
    ),
    (SMARTOPS, "post", "/api/v2/experiment-runs/{run_id}/next-decision", "403", False),
    (SMARTOPS, "post", "/api/v2/guidance/decisions/{decision_id}/resolve", "403", False),
    (SMARTOPS, "post", "/api/v2/lifecycles/{lifecycle_id}/reopen", "403", False),
    (SMARTOPS, "post", JOBS + "/lifecycles/{lifecycle_id}/results", "403", False),
    (SMARTOPS, "post", JOBS + "/lifecycles/{lifecycle_id}/revisions", "403", False),
    (SMARTOPS, "post", JOBS + "/revisions/{revision_ref}/consume", "403", False),
    (SMARTOPS, "post", JOBS + "/shadow-evaluate", "403", False),
    (DATASETS, "post", PROJECT + "/datasets/{dataset_id}/versions", "403", True),
    (IDENTITY, "put", PROJECT + "/datasets/{dataset_id}/public-benchmark", "403", True),
    (DATASETS, "post", "/api/v1/example-sets", "404", False),
    (DATASETS, "get", "/api/v1/example-sets/{set_id}", "404", False),
    (DATASETS, "post", "/api/v1/example-sets/{set_id}/upload", "404", False),
]


PROBLEM = "application/problem+json"
PLAIN = "./dataset_authoring_refusal_schema.json#/definitions/Plain"
# the body each of these described before, which stays accepted: (media type, reference)
FORMER = {
    **{
        (method, path): (PROBLEM, "#/components/schemas/AgentsProblem")
        for file, method, path, _, _ in CASES
        if file == AGENTS and not path.endswith("/model-parameters")
    },
    ("get", RUN + "/decision-payload"): (
        PROBLEM,
        "./decision_payload_problem_schema.json#/definitions/ForbiddenProblem",
    ),
    ("get", RUN + "/report"): (
        PROBLEM,
        "./report_problem_schema.json#/definitions/ForbiddenProblem",
    ),
    ("get", PROJECT + "/agents/{agent_ref}/best-config-head"): (
        "application/json",
        "./agent_head_error_schema.json",
    ),
    ("get", "/api/v1beta/projects/{project_id}/production-requirements"): (
        "application/json",
        "#/components/schemas/ProductionRequirementError403",
    ),
    ("post", "/api/v1/auth/verify-email"): (
        "application/json",
        "./verify_email_mfa_response_schema.json",
    ),
    **{
        (method, path): ("application/json", PLAIN)
        for _, method, path, status, _ in CASES
        if status == "404"
    },
}


def _load(file: str) -> dict:
    return json.loads((SCHEMAS / file).read_text(encoding="utf-8"))


def _inline(node, file: str):
    """Replace every reference by the schema it names, so each branch can be checked alone."""
    if isinstance(node, list):
        return [_inline(item, file) for item in node]
    if not isinstance(node, dict):
        return node
    if "$ref" not in node:
        return {key: _inline(value, file) for key, value in node.items()}
    target, _, pointer = node["$ref"].partition("#")
    file = posixpath.normpath(posixpath.join(posixpath.dirname(file), target)) if target else file
    found = _load(file)
    for part in pointer.strip("/").split("/") if pointer else ():
        found = found[part]
    return _inline(found, file)


@pytest.mark.parametrize(("file", "method", "path", "status", "feature"), CASES)
def test_each_served_body_is_accepted(file, method, path, status, feature):
    response = _inline(_load(file)["paths"][path][method]["responses"][status], file)
    body = Draft7Validator(response["content"]["application/json"]["schema"])
    assert body.is_valid(USUAL)
    assert body.is_valid(FEATURE_OFF) is feature
    assert not body.is_valid({**USUAL, "unknown_field": "x"})


@pytest.mark.parametrize(("file", "method", "path", "status", "feature"), CASES)
def test_the_former_body_is_still_described(file, method, path, status, feature):
    catalog = _load(file)
    response = catalog["paths"][path][method]["responses"][status]
    if "$ref" in response:
        response = catalog["components"]["responses"][response["$ref"].rsplit("/", 1)[1]]
    media, former = FORMER.get((method, path), ("application/json", None))
    schema = response["content"][media]["schema"]
    if former:
        assert {"$ref": former} in schema.get("anyOf", [schema])
    assert set(response["content"]) == {"application/json", media}
