"""Served operations that gained a contract: each is declared and resolves its bodies."""

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import SCHEMA_ID_BASE, build_registry, load_json, ref_errors
from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

OPERATIONS = [
    ("billing/subscription_lifecycle_endpoints.json", "get", "/api/v1/billing/usage-summary"),
    ("billing/subscription_lifecycle_endpoints.json", "post", "/api/v1/billing/preflight"),
    ("auth/auth_endpoints.json", "post", "/api/v1/auth/confirm-identity"),
    ("auth/auth_endpoints.json", "post", "/api/v1/auth/device/lookup"),
    ("auth/auth_endpoints.json", "post", "/api/v1/auth/invites/accept"),
    (
        "agent_readiness/compliance_attestation_endpoints.json",
        "get",
        "/api/v1/projects/{project_id}/compliance-attestations/capabilities",
    ),
]


@pytest.mark.parametrize("catalog, method, path", OPERATIONS)
def test_operation_declares_success_and_refusals(catalog, method, path):
    operation = load_json(get_schemas_dir() / catalog)["paths"][path][method]
    assert {"200", "401", "403", "429", "500"} <= set(operation["responses"])


def test_benchmark_preflight_preview_is_accepted():
    body = {
        "success": True,
        "message": "Success",
        "data": {
            "allowed": True,
            "action": "benchmark_create",
            "blockers": [],
            "reservation_preview": {"benchmarks": 1.0},
        },
    }
    assert SchemaValidator().validate_json(body, "quota_preflight_response_schema") == []


def test_preflight_request_offers_only_accepted_actions():
    validator = SchemaValidator()
    name = "quota_preflight_request_schema"
    assert validator.validate_json({"action": "benchmark_create", "requested": None}, name) == []
    assert validator.validate_json({"action": "agent_create"}, name)


def test_preflight_request_refuses_units_above_the_largest_double():
    validator = SchemaValidator()
    name = "quota_preflight_request_schema"
    requested = {"optimization_trials": 1.7976931348623157e308}
    body = {"action": "optimization_run", "requested": requested}
    assert validator.validate_json(body, name) == []
    requested["optimization_trials"] = 10**400
    assert validator.validate_json(body, name)


@pytest.mark.parametrize(
    "catalog, method, path",
    [entry for entry in OPERATIONS if "compliance" not in entry[0]],
)
def test_missing_credentials_body_is_declared(catalog, method, path):
    operation = load_json(get_schemas_dir() / catalog)["paths"][path][method]
    declared = operation["responses"]["401"]["content"]["application/json"]["schema"]
    envelope, bare = declared["anyOf"]
    body = {"error": "Authentication required", "message": "Sign in first"}
    ref = "https://schemas.traigent.ai/error_envelope_schema.json"
    assert envelope == {"$ref": "../error_envelope_schema.json"}
    assert ref_errors(build_registry(), ref, body)
    assert Draft7Validator(bare).is_valid(body)


@pytest.mark.parametrize(
    "catalog, method, path",
    [e for e in OPERATIONS if "confirm-identity" not in e[2] and "compliance" not in e[0]],
)
def test_account_check_unavailable_body_is_declared(catalog, method, path):
    operation = load_json(get_schemas_dir() / catalog)["paths"][path][method]
    declared = operation["responses"]["503"]["content"]["application/json"]["schema"]
    refs = [branch["$ref"] for branch in declared.get("anyOf", [declared])]
    assert "../error_envelope_schema.json" in refs
    body = {
        "success": False,
        "error": "ACCESS_DECISION_UNAVAILABLE",
        "error_code": "ACCESS_DECISION_UNAVAILABLE",
        "message": "Access status is temporarily unavailable",
    }
    ref = "https://schemas.traigent.ai/error_envelope_schema.json"
    assert ref_errors(build_registry(), ref, body) == []


def _body_errors(catalog, method, path, status, body):
    operation = load_json(get_schemas_dir() / catalog)["paths"][path][method]
    schema = operation["responses"][status]["content"]["application/json"]["schema"]
    base = f"{SCHEMA_ID_BASE}{catalog}"
    registry = build_registry()
    return list(Draft7Validator({"$id": base, **schema}, registry=registry).iter_errors(body))


def _refusal(code, **extra):
    return {"success": False, "error": "x", "message": "x", "error_code": code, **extra}


AUTH = "auth/auth_endpoints.json"
CONFIRM = (AUTH, "post", "/api/v1/auth/confirm-identity")
CAPABILITIES = (OPERATIONS[-1][0], "get", OPERATIONS[-1][2])
NO_CODE = {"success": False, "error": "x", "message": "x"}
ENROL = {"error": "x", "message": "x", "mfa_setup_required": True}


@pytest.mark.parametrize(
    "operation, status, body",
    [
        (CONFIRM, "403", NO_CODE),
        (CONFIRM, "403", _refusal("MFA_STEP_UP_REQUIRED")),
        (CONFIRM, "429", NO_CODE),
        (CONFIRM, "429", _refusal("MFA_RATE_LIMITED")),
        (CAPABILITIES, "500", NO_CODE),
        (CAPABILITIES, "503", NO_CODE),
    ],
)
def test_refusal_without_what_the_service_sends_is_rejected(operation, status, body):
    assert _body_errors(*operation, status, body)


@pytest.mark.parametrize(
    "operation, status, body",
    [
        (CONFIRM, "403", _refusal("MFA_STEP_UP_REQUIRED", details={"method": "password"})),
        (CONFIRM, "403", _refusal("MFA_STEP_UP_UNAVAILABLE")),
        (CONFIRM, "403", ENROL),
        (CONFIRM, "429", _refusal("MFA_RATE_LIMITED", details={"retry_after": 300})),
        (CAPABILITIES, "500", _refusal("internal_error")),
        (CAPABILITIES, "503", _refusal("internal_error")),
        *[(operation, "403", ENROL) for operation in OPERATIONS[:2] + OPERATIONS[3:5]],
    ],
)
def test_served_refusal_is_accepted(operation, status, body):
    assert _body_errors(*operation, status, body) == []


def test_usage_and_quota_answers_missing_their_rows_are_rejected():
    validator = SchemaValidator()
    usage = {"plan_tier": "free", "enforcement_mode": "enforce", "resources": []}
    body = {"success": True, "message": "Success", "data": usage}
    assert validator.validate_json(body, "usage_summary_response_schema")
    blocker = {"kind": "quota", "message": "Limit reached."}
    data = {"allowed": False, "action": "optimization_run", "blockers": [blocker]}
    body = {"success": True, "message": "Success", "data": data}
    assert validator.validate_json(body, "quota_preflight_response_schema")
