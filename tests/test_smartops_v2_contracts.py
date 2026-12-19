from __future__ import annotations

from traigent_schema import SchemaValidator

_REMOVED_SMARTOPS_ROUTES = (
    "POST:/api/v2/experiment-runs/{run_id}/next-decision",
    "POST:/api/v2/lifecycles/{lifecycle_id}/reopen",
    "POST:/api/v2/internal/smartops/shadow-evaluate",
    "POST:/api/v2/internal/smartops/lifecycles/{lifecycle_id}/results",
    "POST:/api/v2/internal/smartops/lifecycles/{lifecycle_id}/revisions",
    "POST:/api/v2/internal/smartops/revisions/{revision_ref}/consume",
)


def test_receipt_route_is_declared_and_the_removed_smartops_routes_are_not() -> None:
    validator = SchemaValidator(contract="backend")
    assert (
        validator._endpoint_schemas[
            "POST:/api/v1/lifecycles/{lifecycle_id}/decisions/{decision_id}/receipts"
        ]
        == "receipt_request_schema"
    )
    for route in _REMOVED_SMARTOPS_ROUTES:
        assert route not in validator._endpoint_schemas


def test_submitted_receipt_requires_result_ref() -> None:
    validator = SchemaValidator(contract="backend")
    base = {
        "attempt_id": "attempt_0123456789abcdef",
        "status": "submitted",
    }
    assert validator.validate_request(
        "/api/v1/lifecycles/lifecycle_0123456789abcdef/decisions/decision_0123456789abcdef/receipts",
        "POST",
        base,
    )
    assert not validator.validate_request(
        "/api/v1/lifecycles/lifecycle_0123456789abcdef/decisions/decision_0123456789abcdef/receipts",
        "POST",
        {**base, "result_ref": "result_0123456789abcdef"},
    )
    for status in ("started", "failed", "skipped"):
        assert validator.validate_request(
            "/api/v1/lifecycles/lifecycle_0123456789abcdef/decisions/decision_0123456789abcdef/receipts",
            "POST",
            {
                "attempt_id": "attempt_0123456789abcdef",
                "status": status,
                "result_ref": "result_0123456789abcdef",
            },
        )


def test_receipt_response_status_verification_combinations_are_closed() -> None:
    validator = SchemaValidator(contract="backend")
    payload = {
        "schema_version": "2.0.0",
        "receipt_id": "receipt_0123456789abcdef",
        "lifecycle_id": "lifecycle_0123456789abcdef",
        "decision_id": "decision_0123456789abcdef",
        "attempt_id": "attempt_0123456789abcdef",
        "status": "started",
        "verification_status": "pending",
        "idempotent_replay": False,
        "updated_at": "2026-07-10T09:00:00Z",
    }
    assert not validator.validate_json(payload, "receipt_response_schema")
    payload["verification_status"] = "verified"
    assert validator.validate_json(payload, "receipt_response_schema")
    payload.update(status="failed", verification_status="rejected")
    assert not validator.validate_json(payload, "receipt_response_schema")
    payload["verification_status"] = "verified"
    assert validator.validate_json(payload, "receipt_response_schema")
