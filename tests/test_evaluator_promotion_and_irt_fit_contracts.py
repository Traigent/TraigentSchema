# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Evaluator promotion is not declared; the shared error body shapes hold.

Fixtures are built key-for-key from the wire shapes: the shared error bodies.
"""

from __future__ import annotations

import json

from jsonschema import Draft7Validator, FormatChecker

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
CATALOG = json.loads((S / "analytics" / "analytics_endpoints.json").read_text(encoding="utf-8"))

EVALUATE = "/api/v1/projects/{project_id}/analytics/runs/{run_id}/evaluator-promotion/evaluate"
LIST = "/api/v1/projects/{project_id}/analytics/runs/{run_id}/evaluator-promotion"


def _validator(stem: str) -> Draft7Validator:
    v = SchemaValidator(contract="backend")
    return Draft7Validator(v._schemas[stem], registry=v._registry, format_checker=FormatChecker())


def test_evaluator_promotion_operations_are_not_declared():
    assert EVALUATE not in CATALOG["paths"]
    assert LIST not in CATALOG["paths"]
    validator = SchemaValidator(contract="backend")
    assert f"POST:{EVALUATE}" not in validator._known_endpoints
    assert f"GET:{LIST}" not in validator._known_endpoints
    assert "evaluator_promotion_evaluate_request_schema" not in validator.available_schemas


def test_dedicated_limiter_429_body():
    v = _validator("evaluator_promotion_rate_limit_schema")
    body = {
        "success": False,
        "message": "Too many requests for this operation. Please retry later.",
        "error": "Too many requests",
        "error_code": "RATE_LIMIT_EXCEEDED",
        "details": {"scope": "expensive_provider", "retry_after": 12, "limit": 10, "remaining": 0},
    }
    assert not list(v.iter_errors(body))
    assert list(v.iter_errors({**body, "details": {**body["details"], "limit": "10 per minute"}}))
    shared = _validator("rate_limit_info_schema")
    assert list(shared.iter_errors(body))


def test_middleware_bodies():
    big = _validator("payload_too_large_schema")
    assert not list(
        big.iter_errors(
            {
                "error": "Request Too Large",
                "message": "Request size exceeds maximum allowed size of 1048576 bytes",
                "max_size": 1048576,
            }
        )
    )
    ct = _validator("unsupported_content_type_schema")
    assert not list(
        ct.iter_errors(
            {
                "error": "Bad Request",
                "message": "Invalid request format or content type",
                "allowed_content_types": ["application/json"],
            }
        )
    )
    assert list(ct.iter_errors({"error": "Bad Request"}))


def test_dedicated_429_retry_after_is_not_capped_at_a_day():
    v = _validator("evaluator_promotion_rate_limit_schema")
    body = {
        "success": False,
        "message": "Too many requests for this operation. Please retry later.",
        "error": "Too many requests",
        "error_code": "RATE_LIMIT_EXCEEDED",
        "details": {"scope": "expensive_provider", "retry_after": 87840, "limit": 500, "remaining": 0},
    }
    assert not list(v.iter_errors(body))


def test_db_bodies_are_declared():
    msg = _validator("middleware_message_error_schema")
    assert not list(
        msg.iter_errors(
            {
                "error": "Database transaction error",
                "message": "The previous operation failed. Please retry.",
                "recovery": "automatic",
            }
        )
    )
    assert list(
        msg.iter_errors(
            {
                "error": "Security middleware error",
                "message": "Failed to apply CORS response headers",
                "request_id": "r1",
            }
        )
    )
    assert list(msg.iter_errors({"error": "x", "message": "y", "_dev_error_class": "z"}))
    dup = _validator("db_duplicate_entry_error_schema")
    assert not list(dup.iter_errors({"error": "Duplicate entry", "message": "This record already exists."}))
    assert list(dup.iter_errors({"error": "Duplicate entry", "message": "free text"}))
