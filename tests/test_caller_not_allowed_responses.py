"""Every described operation declares a 403, except the ones listed here with a reason."""

from __future__ import annotations

import json
import posixpath

import pytest
from jsonschema import Draft7Validator

from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir()
DESCRIPTION = "The caller may not use this operation."
METHODS = {"get", "put", "post", "delete", "patch", "head", "options"}
PROBLEM_CATALOG = "prompts/prompts_endpoints.json"
PROBLEM_REF = "#/components/schemas/PromptsProblem"

PUBLIC = "public"
OTHER = "not called with a login or an API key"
SIGN_IN = "sign-in step"
OUTSIDE = "outside this test"
V1 = "/api/v1/projects/{project_id}"
BETA = "/api/v1beta/projects/{project_id}"

# These also refuse while the feature is off, with the name of the feature in the body.
FEATURE_REFUSAL = "datasets/dataset_authoring_refusal_schema.json"
WITH_FEATURE_REFUSAL = {
    ("POST", V1 + "/datasets"),
    ("PATCH", V1 + "/datasets/{dataset_id}"),
    ("POST", V1 + "/datasets/{dataset_id}/examples"),
    ("PATCH", V1 + "/datasets/{dataset_id}/examples/{example_id}"),
    ("POST", V1 + "/datasets/{dataset_id}/files"),
    ("POST", V1 + "/dataset-generations"),
    ("POST", V1 + "/measures"),
    ("PUT", V1 + "/measures/{measure_id}"),
}

WITHOUT_403 = {
    ("GET", "/api/v1/agent-types"): PUBLIC,
    ("GET", "/api/v1/auth/.well-known/jwks.json"): PUBLIC,
    ("POST", "/api/v1/auth/device/authorize"): PUBLIC,
    ("POST", "/api/v1/auth/forgot-password"): PUBLIC,
    ("POST", "/api/v1/auth/logout"): PUBLIC,
    ("POST", "/api/v1/auth/refresh"): PUBLIC,
    ("POST", "/api/v1/auth/register"): PUBLIC,
    ("POST", "/api/v1/auth/resend-verification"): PUBLIC,
    ("POST", "/api/v1/auth/reset-password"): PUBLIC,
    ("POST", "/api/v1/auth/verify-email/preview"): PUBLIC,
    ("POST", "/api/v1/billing/marketplace/register"): PUBLIC,
    ("GET", "/api/v1/billing/plans"): PUBLIC,
    ("POST", "/api/v1/keys/validate"): PUBLIC,
    ("POST", "/api/v1/billing/marketplace/events"): OTHER,
    ("POST", "/api/v1/billing/webhook"): OTHER,
    ("GET", "/api/v1/auth/sso/oidc/login"): SIGN_IN,
    ("GET", "/api/v1/admin/security-events"): OUTSIDE,
    ("GET", "/api/v1/audit/incidents"): OUTSIDE,
    ("GET", "/api/v1/metrics/{metric_ref}"): OUTSIDE,
    ("POST", "/api/v1/observability/events/ingest"): OUTSIDE,
    ("GET", "/api/v1/projects"): OUTSIDE,
    ("GET", V1): OUTSIDE,
    (
        "GET",
        V1 + "/agents/{agent_ref}/specification/runs/{configuration_run_ref}/verdicts",
    ): OUTSIDE,
    ("GET", V1 + "/core-metrics/overview"): OUTSIDE,
    ("GET", V1 + "/memberships"): OUTSIDE,
    ("POST", V1 + "/datasets/{dataset_id}/archive"): OUTSIDE,
    ("POST", V1 + "/datasets/{dataset_id}/unarchive"): OUTSIDE,
    ("GET", V1 + "/evaluators/{evaluator_id}/versions"): OUTSIDE,
    ("GET", V1 + "/evaluators/{evaluator_id}/versions/{version_id}"): OUTSIDE,
    ("GET", V1 + "/experiment-runs"): OUTSIDE,
    ("POST", V1 + "/experiment-runs"): OUTSIDE,
    ("PATCH", V1 + "/experiment-runs/{experiment_run_ref}"): OUTSIDE,
    ("GET", V1 + "/experiment-runs/{experiment_run_ref}/results"): OUTSIDE,
    ("GET", V1 + "/experiment-runs/{experiment_run_ref}/traces"): OUTSIDE,
    ("GET", V1 + "/generation-sessions/{session_id}/status"): OUTSIDE,
    ("GET", V1 + "/workflow-traces/{trace_id}"): OUTSIDE,
    ("PATCH", BETA + "/annotation-queues/{queue_id}/items/{item_id}"): OUTSIDE,
    ("POST", BETA + "/annotation-queues/{queue_id}/items/{item_id}/complete"): OUTSIDE,
    ("POST", BETA + "/crews/memberships/search"): OUTSIDE,
    ("POST", BETA + "/evaluation-datasets/{evaluation_dataset_id}/examples"): OUTSIDE,
    ("GET", BETA + "/experiment-runs/{experiment_run_ref}/report-payload"): OUTSIDE,
    ("POST", BETA + "/observability/analysis/compare"): OUTSIDE,
    ("GET", BETA + "/planner/drafts/{draft_id}/status"): OUTSIDE,
    ("POST", BETA + "/planner/drafts/generate"): OUTSIDE,
}


def _operations():
    for file in sorted(SCHEMAS.rglob("*.json")):
        document = json.loads(file.read_text(encoding="utf-8"))
        paths = document.get("paths") if isinstance(document, dict) else None
        for path, item in (paths or {}).items():
            if "$ref" in item:
                continue  # declared in the file it points at, which this walk also reads
            for method, operation in item.items():
                if method in METHODS:
                    yield file.relative_to(SCHEMAS).as_posix(), method.upper(), path, operation


OPERATIONS = list(_operations())


def test_every_operation_declares_403_unless_listed():
    missing = sorted(
        f"{method} {path} ({file})"
        for file, method, path, operation in OPERATIONS
        if "403" not in operation["responses"] and (method, path) not in WITHOUT_403
    )
    assert not missing, "operations without a 403:\n" + "\n".join(missing)


def test_the_list_has_no_stale_entry():
    declared = {(method, path): "403" in op["responses"] for _, method, path, op in OPERATIONS}
    gone = sorted(set(WITHOUT_403) - set(declared))
    now_declared = sorted(key for key in WITHOUT_403 if declared.get(key))
    assert not gone, f"listed operations that no longer exist: {gone}"
    assert not now_declared, f"listed operations that declare a 403: {now_declared}"


def _ref(file: str, target: str) -> str:
    ref = posixpath.relpath(target, posixpath.dirname(file) or ".")
    return ref if ref.startswith(".") else f"./{ref}"


def _expected(file: str, key: tuple[str, str]) -> dict:
    media, schema = "application/json", {"$ref": _ref(file, "error_envelope_schema.json")}
    if file == PROBLEM_CATALOG:
        media, schema = "application/problem+json", {"$ref": PROBLEM_REF}
    elif key in WITH_FEATURE_REFUSAL:
        feature = _ref(file, FEATURE_REFUSAL) + "#/definitions/CapabilityDisabled"
        schema = {"anyOf": [schema, {"$ref": feature}]}
    return {"description": DESCRIPTION, "content": {media: {"schema": schema}}}


def test_the_shared_403_is_the_same_everywhere():
    shared = {
        (method, path): (file, operation["responses"]["403"])
        for file, method, path, operation in OPERATIONS
        if operation["responses"].get("403", {}).get("description") == DESCRIPTION
    }
    assert set(shared) >= WITH_FEATURE_REFUSAL
    for key, (file, response) in shared.items():
        assert response == _expected(file, key), key


def _envelope() -> Draft7Validator:
    schema = json.loads((SCHEMAS / "error_envelope_schema.json").read_text(encoding="utf-8"))
    return Draft7Validator(schema)


def _feature() -> Draft7Validator:
    schema = json.loads((SCHEMAS / FEATURE_REFUSAL).read_text(encoding="utf-8"))
    return Draft7Validator(schema["definitions"]["CapabilityDisabled"])


def _problem() -> Draft7Validator:
    catalog = json.loads((SCHEMAS / PROBLEM_CATALOG).read_text(encoding="utf-8"))
    return Draft7Validator(catalog["components"]["schemas"]["PromptsProblem"])


ERROR = {"success": False, "message": "Refused", "error": "REFUSED", "error_code": "REFUSED"}
FEATURE_OFF = {
    "success": False,
    "message": "Refused",
    "error": "capability_disabled",
    "error_code": "capability_disabled",
    "capability": "example",
}
PROBLEM = {
    "type": "urn:traigent:problem:forbidden",
    "title": "Forbidden",
    "status": 403,
    "code": "forbidden",
    "detail": "Refused",
    "problem_id": "0" * 32,
}


@pytest.mark.parametrize(
    "validator,body",
    [
        (_envelope, ERROR),
        (_envelope, {**ERROR, "details": {"missing_permissions": ["write"]}}),
        (_feature, FEATURE_OFF),
        (_problem, PROBLEM),
    ],
)
def test_the_shared_body_accepts_the_answer_and_refuses_an_unknown_field(validator, body):
    assert validator().is_valid(body)
    assert not validator().is_valid({**body, "unexpected": True})
