# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""The newly declared reads accept the body that is served: the envelope, and its null values."""

from __future__ import annotations

import copy
import json

import pytest

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

P = "/api/v1/projects/{project_id}"
B = "/api/v1beta/projects/{project_id}"
TRACE = B + "/observability/traces/{trace_id}"
VERSIONS = P + "/evaluators/{evaluator_id}/versions"
NOW = "2026-12-01T10:00:00Z"

VERSION = {
    "id": "0b7e4c1e-6f0a-4d6e-9a53-0d2f8b0c9a11",
    "evaluator_id": "ev1",
    "version": 1,
    "judge_config_digest": "sha256:" + "a" * 64,
    "created_at": NOW,
}
ITEM = {
    "observation_id": "o1",
    "parent_observation_id": None,
    "semantic_kind": "tool_call",
    "status": "completed",
    "sequence_index": 0,
    "depth": 0,
    "duration_ms": None,
    "normalized_tool_id": None,
    "normalized_model_id": None,
    "input_tokens": 0,
    "output_tokens": 0,
    "cost_usd": None,
    "cost_status": "unpriced",
    "is_critical_path": False,
    "repeat_group_id": None,
}
PROJECTION = {
    "project_id": "p1",
    "trace_id": "t1",
    "projection_mode": "content_free",
    "content_included": False,
    "items": [ITEM],
    "next_cursor": None,
    "has_more": False,
    "generated_at": NOW,
}
ANALYSIS = {
    "project_id": "p1",
    "trace_id": "t1",
    "analysis_status": "pending",
    "failure_code": None,
    "fingerprint": None,
    "variant_id": None,
    "critical_path": {"observation_ids": [], "duration_ms": 0, "observation_count": 0},
    "repeat_groups": [],
    "tool_summaries": [
        {
            "normalized_tool_id": "tool_a",
            "attempt_count": 1,
            "success_count": 1,
            "failure_count": 0,
            "retry_count": 0,
            "fallback_count": 0,
            "total_latency_ms": 5,
            "total_cost_usd": None,
            "priced_cost_usd": 0.0,
            "unpriced_attempt_count": 1,
        }
    ],
    "issue_ids": [],
    "derivation": None,
}
LINEAGE = {
    "project_id": "p1",
    "trace_id": "t1",
    "execution_context": {"schema_version": "1.0"},
    "links": [],
    "generated_at": NOW,
}
SCORE_SUMMARY = {
    "count": 0,
    "latest_score_at": None,
    "value_type_breakdown": {"numeric": 0, "categorical": 0, "boolean": 0},
    "scores": [],
    "recent_evaluator_runs": [],
}
WINDOW = {"project_id": "p1", "start_time": NOW, "end_time": NOW, "generated_at": NOW}

INSIGHTS = {
    "project_id": "p1",
    "start_time": NOW,
    "end_time": NOW,
    "content_included": False,
    "conformance": {
        "baseline_type": "observed_dominant_variant",
        "baseline_variant_id": None,
        "analyzed_trace_count": 0,
        "sampled_trace_count": 0,
        "total_trace_count": 0,
        "analysis_coverage": 0.0,
        "sample_coverage": 0.0,
        "conforming_trace_count": 0,
        "conformance_rate": None,
        "alternate_trace_count": 0,
        "alternate_rate": None,
        "alternate_variant_count": 0,
        "deviations": [],
        "sample_truncated": False,
        "interpretation": "Descriptive structural baseline; not an intended-workflow assertion.",
    },
    "recommendations": [
        {
            "id": "recommendation_1",
            "category": "recurring_issue",
            "priority": "medium",
            "confidence": 0.8,
            "subject": "issue_1",
            "evidence": {
                "issue_id": "issue_1",
                "detector_family": "loop",
                "occurrence_count": 3,
                "affected_trace_count": 2,
            },
            "suggested_action": "Inspect representative occurrences and validate an intervention.",
            "measurement": {
                "comparison": "before_after_cohorts",
                "metrics": ["error_rate", "retry_rate", "fallback_rate"],
                "intervention_context_key": "intervention_id",
            },
        }
    ],
    "limitations": [
        "Recommendations are deterministic hypotheses, not causal claims.",
        "Observed conformance does not encode an intended workflow.",
        "Run a before/after cohort comparison using intervention_id before promotion.",
    ],
    "generated_at": NOW,
}

# (path, the data the envelope carries)
ENVELOPED = [
    (VERSIONS, [VERSION]),
    (VERSIONS, []),
    (VERSIONS + "/{version_id}", VERSION),
    (TRACE + "/analysis", ANALYSIS),
    (TRACE + "/lineage", LINEAGE),
    (TRACE + "/projection", PROJECTION),
    (TRACE + "/score-summary", SCORE_SUMMARY),
    (B + "/observability/analysis/tools", {**WINDOW, "items": []}),
    (B + "/observability/analysis/insights", INSIGHTS),
]


def _errors(path: str, body) -> list:
    catalog = get_schemas_dir() / "observability" / "observability_endpoints.json"
    responses = json.loads(catalog.read_text(encoding="utf-8"))["paths"][path]["get"]["responses"]
    schema = responses["200"]["content"]["application/json"]["schema"]
    identified = {"$id": "https://schemas.traigent.ai/observability/_served.json", **schema}
    return SchemaValidator(contract="backend")._run_validator(body, identified)


@pytest.mark.parametrize(("path", "data"), ENVELOPED)
def test_the_served_envelope_validates_and_the_bare_data_does_not(path, data) -> None:
    assert _errors(path, {"success": True, "message": "ok", "data": data}) == []
    assert _errors(path, data)


def test_analysis_insights_rejects_bare_and_empty_data() -> None:
    path = B + "/observability/analysis/insights"
    assert _errors(path, {"project_id": "p1"})
    assert _errors(path, {"success": True, "message": "ok", "data": {}})


def _health(critical) -> dict:
    return {
        "success": True,
        "data": {
            "status": "warning",
            "recent_events": 1,
            "critical_events_24h": critical,
            "scope_violations_24h": 0,
            "scope_discrepancies_24h": 0,
            "warnings": [],
            "timestamp": NOW,
        },
    }


def test_audit_health_accepts_an_unknown_critical_count() -> None:
    validator = SchemaValidator()
    for critical in (None, 0):
        assert validator.validate_json(_health(critical), "health_response_schema") == []
    assert validator.validate_json(_health("unknown"), "health_response_schema")


def test_retention_policy_accepts_a_null_description() -> None:
    policy = {
        "policy_id": "1",
        "name": "All audit events retention",
        "description": None,
        "retention_days": 365,
        "grace_period_days": 30,
        "applies_to": ["audit_logs"],
        "status": "active",
        "enforced": True,
    }
    body = {"success": True, "data": [policy], "policies": [policy]}
    validator = SchemaValidator()
    assert validator.validate_json(body, "retention_policies_response_schema") == []
    without = copy.deepcopy(body)
    del without["data"][0]["description"]
    assert validator.validate_json(without, "retention_policies_response_schema")
