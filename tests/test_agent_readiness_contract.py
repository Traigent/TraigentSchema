"""Contract tests for the closed, content-free Agent readiness projection."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir() / "agent_readiness"
MATRIX = Path(__file__).parent / "data" / "agent_readiness" / "check_state_matrix.json"
CHECK_IDS = {
    "AGENT_RECORD_AVAILABLE",
    "COMPLETED_EVALUATION_RUN",
    "ACCURACY_MEASURE_RECORDED",
    "UNIT_BEARING_EFFICIENCY_MEASURE_RECORDED",
    "EVALUATOR_VERSION_SNAPSHOT_RECORDED",
    "EVALUATOR_EXECUTION_LINK_ASSESSED",
    "EVALUATOR_STABILITY_ASSESSED",
    "RUN_DATASET_IDENTITY_RECORDED",
    "EVALUATED_EXAMPLE_COUNT_RECORDED",
    "DATASET_QUALITY_ASSESSMENT_RECORDED",
    "EXPERIMENT_PATH_RECORDED",
    "SELECTED_CONFIGURATION_RECORDED",
    "SELECTION_LEDGER_MATCH_ASSESSED",
}
NEXT_ACTIONS = {
    "ESTABLISH_BASELINE_EVALUATION",
    "COMPLETE_EVALUATION_RUN",
    "EVALUATE_DATASET_EXAMPLES",
    "RECORD_ACCURACY_MEASURE",
    "REVIEW_RECORDED_EVIDENCE",
}


def _check(
    check_id: str,
    state: str,
    basis: str,
    evidence_ref: dict[str, str] | None,
    observed_at: str | None = "2026-09-20T00:00:00Z",
) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "state": state,
        "observation_basis": basis,
        "observed_at": observed_at,
        "evidence_ref": evidence_ref,
    }


def _summary(
    supported: int, gap: int, unknown: int, top_gap: str | None = None
) -> dict[str, Any]:
    return {
        "coverage_state": (
            "GAPS_RECORDED"
            if gap
            else ("CHECKS_RECORDED" if unknown == 0 else "EVIDENCE_INCOMPLETE")
        ),
        "supported_checks": supported,
        "gap_checks": gap,
        "unknown_checks": unknown,
        "top_gap_code": top_gap,
    }


def _no_subject_pillar() -> dict[str, Any]:
    return {
        "status": "NO_SUBJECT",
        "status_reason": None,
        "validation_id": None,
        "signed_at": None,
        "expires_at": None,
    }


def _no_subject_validity() -> dict[str, Any]:
    return {
        "level": "V0",
        "pillars": {
            "evaluator": _no_subject_pillar(),
            "evaluation_dataset": _no_subject_pillar(),
        },
        "decayed_reason": None,
        "evidence_ids": [],
        "observation_basis": "not_assessed",
        "evaluated_at": "2026-09-20T00:00:00Z",
    }


def _validated_pillar() -> dict[str, Any]:
    return {
        "status": "VALIDATED",
        "status_reason": None,
        "validation_id": "esv_1",
        "signed_at": "2026-09-19T00:00:00Z",
        "expires_at": None,
    }


def _v1_validity() -> dict[str, Any]:
    return {
        "level": "V1",
        "pillars": {
            "evaluator": _validated_pillar(),
            "evaluation_dataset": {**_validated_pillar(), "validation_id": "esv_2"},
        },
        "decayed_reason": None,
        "evidence_ids": ["esv_1", "esv_2"],
        "observation_basis": "server_recorded_client_declaration",
        "evaluated_at": "2026-09-20T00:00:00Z",
    }


def _portfolio_payload() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "as_of": "2026-09-20T00:00:00Z",
        "items": [
            {
                "agent": {
                    "id": "agent-1",
                    "name": "Support agent",
                    "status": "running",
                },
                "anchor_run_id": None,
                "anchor_experiment_id": None,
                "anchor_completed_at": None,
                "next_action_experiment_id": None,
                "next_action_run_id": None,
                "pillars": {
                    "agent": _summary(1, 0, 3),
                    "evaluator": _summary(0, 0, 3),
                    "evaluation_dataset": _summary(0, 0, 3),
                },
                "process": {
                    "stage": "NO_RUNS",
                    "coverage_state": "EVIDENCE_INCOMPLETE",
                    "supported_checks": 0,
                    "gap_checks": 0,
                    "unknown_checks": 3,
                    "top_gap_code": None,
                },
                "last_activity_at": None,
                "next_action_code": "ESTABLISH_BASELINE_EVALUATION",
                "attention_state": "ACTIONABLE",
                "evaluation_system_validity": _no_subject_validity(),
                "agent_posture": {"state": "NONE_DECLARED"},
            }
        ],
        "portfolio_counts": {
            "total_agents": 1,
            "by_stage": {
                "NO_RUNS": 1,
                "RUNS_RECORDED": 0,
                "EVALUATION_COMPLETED": 0,
            },
            "by_attention": {"ACTIONABLE": 1, "NO_PORTAL_ACTION": 0},
        },
        "ordering": "STAGE_THEN_LEAST_RECENT_ACTIVITY",
        "pagination": {"limit": 20, "next_cursor": None, "has_more": False},
    }


def _detail_payload() -> dict[str, Any]:
    def unknown(check_id: str) -> dict[str, Any]:
        return _check(check_id, "UNKNOWN", "not_assessed", None, None)

    return {
        "schema_version": "1.0.0",
        "as_of": "2026-09-20T00:00:00Z",
        "agent": {"id": "agent-1", "name": "Support agent", "status": None},
        "anchor_run_id": "run-anchor",
        "anchor_experiment_id": "experiment-anchor",
        "anchor_completed_at": "2026-09-19T23:00:00Z",
        "next_action_experiment_id": "experiment-anchor",
        "next_action_run_id": "run-anchor",
        "agent_updated_after_anchor": True,
        "pillars": {
            "agent": {
                "coverage_state": "EVIDENCE_INCOMPLETE",
                "checks": [
                    _check(
                        "AGENT_RECORD_AVAILABLE",
                        "SUPPORTED",
                        "backend_observed",
                        {"kind": "agent", "id": "agent-1"},
                    ),
                    _check(
                        "COMPLETED_EVALUATION_RUN",
                        "SUPPORTED",
                        "backend_observed",
                        {"kind": "experiment_run", "id": "run-anchor"},
                    ),
                    _check(
                        "ACCURACY_MEASURE_RECORDED",
                        "SUPPORTED",
                        "client_reported",
                        {"kind": "configuration_run", "id": "config-1"},
                    ),
                    _check(
                        "UNIT_BEARING_EFFICIENCY_MEASURE_RECORDED",
                        "UNKNOWN",
                        "not_assessed",
                        None,
                        None,
                    ),
                ],
            },
            "evaluator": {
                "coverage_state": "EVIDENCE_INCOMPLETE",
                "checks": [
                    _check(
                        "EVALUATOR_VERSION_SNAPSHOT_RECORDED",
                        "SUPPORTED",
                        "server_recorded_client_declaration",
                        {"kind": "evaluator_version", "id": "eval-v1"},
                    ),
                    unknown("EVALUATOR_EXECUTION_LINK_ASSESSED"),
                    unknown("EVALUATOR_STABILITY_ASSESSED"),
                ],
            },
            "evaluation_dataset": {
                "coverage_state": "GAPS_RECORDED",
                "checks": [
                    _check(
                        "RUN_DATASET_IDENTITY_RECORDED",
                        "SUPPORTED",
                        "server_recorded_client_declaration",
                        {"kind": "evaluation_dataset", "id": "dataset-v1"},
                    ),
                    _check(
                        "EVALUATED_EXAMPLE_COUNT_RECORDED",
                        "GAP",
                        "client_reported",
                        {"kind": "configuration_run", "id": "config-1"},
                    ),
                    unknown("DATASET_QUALITY_ASSESSMENT_RECORDED"),
                ],
            },
        },
        "process_assurance": {
            "coverage_state": "EVIDENCE_INCOMPLETE",
            "stage": "EVALUATION_COMPLETED",
            "checks": [
                _check(
                    "EXPERIMENT_PATH_RECORDED",
                    "SUPPORTED",
                    "backend_observed",
                    {"kind": "experiment", "id": "experiment-1"},
                ),
                unknown("SELECTED_CONFIGURATION_RECORDED"),
                unknown("SELECTION_LEDGER_MATCH_ASSESSED"),
            ],
            "certificate_match": "NOT_ASSESSED",
        },
        "evaluation_system_validity": _v1_validity(),
        "agent_posture": {"state": "NONE_DECLARED"},
        "team_requirement": {"state": "NONE_DECLARED"},
        "team_accuracy_requirement": {"state": "NONE_DECLARED"},
        "current_context": {
            "evaluation_dataset_association": {
                "experiment_id": "experiment-1",
                "evaluation_dataset_ref": {
                    "kind": "evaluation_dataset",
                    "id": "dataset-current",
                },
                "observed_at": "2026-09-20T00:00:00Z",
            }
        },
        "journey": {
            "items": [
                {
                    "experiment_id": "experiment-1",
                    "experiment_name": "Baseline",
                    "run_id": "run-history",
                    "is_anchor": False,
                    "status": "COMPLETED",
                    "started_at": "2026-09-18T23:00:00Z",
                    "completed_at": "2026-09-18T23:05:00Z",
                    "evaluation_dataset_ref": {
                        "kind": "evaluation_dataset",
                        "id": "dataset-v1",
                    },
                    "evaluator_version_ref": {
                        "kind": "evaluator_version",
                        "id": "eval-v1",
                    },
                    "identity_snapshot_state": "RECORDED",
                    "metric_configuration_run_id": "config-1",
                    "metric_configuration_source": "selected",
                    "reported_example_evaluations": 0,
                    "reported_metrics": [
                        {
                            "kind": "COST",
                            "value": 0.0,
                            "unit": "USD",
                            "source_key": "cost_usd",
                            "observation_basis": "client_reported",
                        }
                    ],
                    "record_observation_basis": "backend_observed",
                    "dataset_reference_change": "FIRST_RECORDED_REFERENCE",
                    "evaluator_reference_change": "FIRST_RECORDED_REFERENCE",
                }
            ],
            "pagination": {"limit": 1, "next_cursor": None, "has_more": False},
        },
        "anchor_summary": {
            "experiment_id": "experiment-anchor",
            "experiment_name": "Anchor",
            "run_id": "run-anchor",
            "is_anchor": True,
            "status": "COMPLETED",
            "started_at": "2026-09-19T22:55:00Z",
            "completed_at": "2026-09-19T23:00:00Z",
            "evaluation_dataset_ref": {
                "kind": "evaluation_dataset",
                "id": "dataset-v1",
            },
            "evaluator_version_ref": {"kind": "evaluator_version", "id": "eval-v1"},
            "identity_snapshot_state": "RECORDED",
            "metric_configuration_run_id": "config-1",
            "metric_configuration_source": "sole_trial",
            "reported_example_evaluations": 1,
            "reported_metrics": [],
            "record_observation_basis": "backend_observed",
            "dataset_reference_change": "REFERENCE_CONTINUITY_UNKNOWN",
            "evaluator_reference_change": "REFERENCE_CONTINUITY_UNKNOWN",
        },
        "next_action_code": "EVALUATE_DATASET_EXAMPLES",
    }


def test_schema_files_are_valid_draft7_and_discoverable() -> None:
    validator = SchemaValidator()
    for name in (
        "agent_readiness_common_schema",
        "agent_readiness_portfolio_response_schema",
        "agent_readiness_detail_response_schema",
        "agent_readiness_error_schema",
        "agent_lifecycle_history_response_schema",
    ):
        assert name in validator.available_schemas
        schema = json.loads((SCHEMAS / f"{name}.json").read_text(encoding="utf-8"))
        Draft7Validator.check_schema(schema)


def test_zero_run_portfolio_fixture_is_valid() -> None:
    assert (
        SchemaValidator().validate_json(
            _portfolio_payload(), "agent_readiness_portfolio_response_schema"
        )
        == []
    )


def test_completed_detail_fixture_is_valid_and_allows_page_without_anchor() -> None:
    errors = SchemaValidator().validate_json(
        _detail_payload(), "agent_readiness_detail_response_schema"
    )
    assert errors == []
    assert _detail_payload()["anchor_run_id"] == "run-anchor"
    assert all(not row["is_anchor"] for row in _detail_payload()["journey"]["items"])


def test_anchor_summary_is_required_and_completed_when_anchor_exists() -> None:
    validator = SchemaValidator()
    invalid = _detail_payload()
    invalid["anchor_summary"] = None
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    invalid = _detail_payload()
    invalid["anchor_summary"]["status"] = "RUNNING"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")


def test_next_action_targets_are_closed_for_each_action_state() -> None:
    validator = SchemaValidator()
    for code in sorted(NEXT_ACTIONS):
        detail = _detail_payload()
        detail["next_action_code"] = code
        if code == "ESTABLISH_BASELINE_EVALUATION":
            detail["next_action_experiment_id"] = None
            detail["next_action_run_id"] = None
        elif code == "COMPLETE_EVALUATION_RUN":
            detail["next_action_experiment_id"] = "experiment-in-progress"
            detail["next_action_run_id"] = "run-in-progress"
        else:
            detail["next_action_experiment_id"] = "experiment-anchor"
            detail["next_action_run_id"] = "run-anchor"
        assert (
            validator.validate_json(detail, "agent_readiness_detail_response_schema")
            == []
        )

    invalid = _detail_payload()
    invalid["next_action_code"] = "ESTABLISH_BASELINE_EVALUATION"
    invalid["next_action_experiment_id"] = "must-not-be-present"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    for code in sorted(NEXT_ACTIONS):
        portfolio = _portfolio_payload()
        item = portfolio["items"][0]
        item["next_action_code"] = code
        if code == "ESTABLISH_BASELINE_EVALUATION":
            item["next_action_experiment_id"] = None
            item["next_action_run_id"] = None
        elif code == "COMPLETE_EVALUATION_RUN":
            item["process"]["stage"] = "RUNS_RECORDED"
            item["next_action_experiment_id"] = "experiment-in-progress"
            item["next_action_run_id"] = "run-in-progress"
        else:
            item["anchor_run_id"] = "run-anchor"
            item["anchor_experiment_id"] = "experiment-anchor"
            item["anchor_completed_at"] = "2026-09-19T23:00:00Z"
            item["process"]["stage"] = "EVALUATION_COMPLETED"
            item["next_action_experiment_id"] = "experiment-anchor"
            item["next_action_run_id"] = "run-anchor"
        assert (
            validator.validate_json(
                portfolio, "agent_readiness_portfolio_response_schema"
            )
            == []
        )

    invalid = _detail_payload()
    invalid["next_action_code"] = "COMPLETE_EVALUATION_RUN"
    invalid["next_action_experiment_id"] = None
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    terminal_only = _detail_payload()
    terminal_only["next_action_code"] = "COMPLETE_EVALUATION_RUN"
    terminal_only["next_action_experiment_id"] = None
    terminal_only["next_action_run_id"] = None
    assert (
        validator.validate_json(terminal_only, "agent_readiness_detail_response_schema")
        == []
    )


def test_detail_check_order_is_closed() -> None:
    payload = _detail_payload()
    (
        payload["pillars"]["agent"]["checks"][0],
        payload["pillars"]["agent"]["checks"][1],
    ) = (
        payload["pillars"]["agent"]["checks"][1],
        payload["pillars"]["agent"]["checks"][0],
    )
    assert SchemaValidator().validate_json(
        payload, "agent_readiness_detail_response_schema"
    )


def test_unknown_fields_and_composite_claims_are_rejected() -> None:
    validator = SchemaValidator()
    portfolio = _portfolio_payload()
    portfolio["readiness_score"] = 1.0
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    detail = _detail_payload()
    detail["journey"]["items"][0]["metadata"] = {"canary": "private"}
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")


def test_metric_allowlist_rejects_generic_or_wrong_unit_values() -> None:
    validator = SchemaValidator()
    detail = _detail_payload()
    metric = detail["journey"]["items"][0]["reported_metrics"][0]
    metric["source_key"] = "cost"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    metric = detail["journey"]["items"][0]["reported_metrics"][0]
    metric["unit"] = "UNIT_NOT_RECORDED"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")


def test_accuracy_metric_source_key_is_closed_and_value_is_nonnegative_numeric() -> (
    None
):
    validator = SchemaValidator()

    for source_key in ("accuracy", "accuracy.mean"):
        detail = _detail_payload()
        detail["journey"]["items"][0]["reported_metrics"] = [
            {
                "kind": "ACCURACY",
                "value": 0.0,
                "unit": "UNIT_NOT_RECORDED",
                "source_key": source_key,
                "observation_basis": "client_reported",
            }
        ]
        assert (
            validator.validate_json(detail, "agent_readiness_detail_response_schema")
            == []
        )

    for source_key in ("accuracy.aggregate", "accuracy_mean", "metrics.accuracy.mean"):
        detail = _detail_payload()
        detail["journey"]["items"][0]["reported_metrics"][0].update(
            kind="ACCURACY",
            unit="UNIT_NOT_RECORDED",
            source_key=source_key,
        )
        assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    for value in (-0.001, True, "0.5", None):
        detail = _detail_payload()
        detail["journey"]["items"][0]["reported_metrics"][0].update(
            kind="ACCURACY",
            unit="UNIT_NOT_RECORDED",
            source_key="accuracy.mean",
            value=value,
        )
        assert validator.validate_json(detail, "agent_readiness_detail_response_schema")


def test_reported_metrics_reject_duplicate_kinds() -> None:
    detail = _detail_payload()
    metric = detail["journey"]["items"][0]["reported_metrics"][0]
    detail["journey"]["items"][0]["reported_metrics"] = [
        metric,
        {**metric, "value": 1.0, "source_key": "total_cost_usd"},
    ]
    assert SchemaValidator().validate_json(
        detail, "agent_readiness_detail_response_schema"
    )


def test_evidence_state_basis_ref_and_time_combinations_are_closed() -> None:
    validator = SchemaValidator()
    invalid = (
        ("SUPPORTED", "not_assessed", None, None),
        ("UNKNOWN", "backend_observed", {"kind": "agent", "id": "agent-1"}, None),
        ("UNKNOWN", "not_assessed", None, "2026-09-20T00:00:00Z"),
        ("GAP", "not_assessed", None, None),
    )
    for state, basis, evidence_ref, observed_at in invalid:
        detail = _detail_payload()
        detail["pillars"]["agent"]["checks"][0].update(
            state=state,
            observation_basis=basis,
            evidence_ref=evidence_ref,
            observed_at=observed_at,
        )
        assert validator.validate_json(detail, "agent_readiness_detail_response_schema")


def test_named_references_and_record_basis_are_kind_and_source_closed() -> None:
    validator = SchemaValidator()
    detail = _detail_payload()
    detail["journey"]["items"][0]["evaluation_dataset_ref"]["kind"] = "agent"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["journey"]["items"][0]["evaluator_version_ref"]["kind"] = "agent"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["current_context"]["evaluation_dataset_association"][
        "evaluation_dataset_ref"
    ]["kind"] = "agent"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["journey"]["items"][0]["record_observation_basis"] = "client_reported"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")


def test_anchor_null_and_pagination_limits_are_enforced() -> None:
    validator = SchemaValidator()
    detail = _detail_payload()
    detail["anchor_run_id"] = None
    detail["process_assurance"]["stage"] = "RUNS_RECORDED"
    detail["next_action_code"] = "COMPLETE_EVALUATION_RUN"
    detail["next_action_experiment_id"] = "experiment-in-progress"
    detail["next_action_run_id"] = "run-in-progress"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["journey"]["pagination"]["limit"] = 101
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["journey"]["items"] = detail["journey"]["items"] * 101
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    portfolio = _portfolio_payload()
    portfolio["pagination"]["limit"] = 101
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    portfolio = _portfolio_payload()
    portfolio["items"] = portfolio["items"] * 101
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )


def test_anchor_stage_implications_and_page_anchor_rule_are_closed() -> None:
    validator = SchemaValidator()

    portfolio = _portfolio_payload()
    portfolio["items"][0]["process"]["stage"] = "EVALUATION_COMPLETED"
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    portfolio = _portfolio_payload()
    portfolio["items"][0]["anchor_run_id"] = "run-anchor"
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    detail = _detail_payload()
    detail["process_assurance"]["stage"] = "RUNS_RECORDED"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["anchor_run_id"] = None
    detail["anchor_experiment_id"] = None
    detail["anchor_completed_at"] = None
    detail["anchor_summary"] = None
    detail["process_assurance"]["stage"] = "EVALUATION_COMPLETED"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["anchor_run_id"] = None
    detail["anchor_experiment_id"] = None
    detail["anchor_completed_at"] = None
    detail["anchor_summary"] = None
    detail["process_assurance"]["stage"] = "RUNS_RECORDED"
    detail["journey"]["items"][0]["is_anchor"] = True
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    completed_undated = _detail_payload()
    completed_undated["anchor_completed_at"] = None
    completed_undated["agent_updated_after_anchor"] = False
    assert (
        validator.validate_json(
            completed_undated, "agent_readiness_detail_response_schema"
        )
        == []
    )


def test_journey_metric_and_identity_implications_are_closed() -> None:
    validator = SchemaValidator()

    detail = _detail_payload()
    item = detail["journey"]["items"][0]
    item["metric_configuration_run_id"] = None
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    item = detail["journey"]["items"][0]
    item["metric_configuration_run_id"] = None
    item["reported_metrics"] = []
    item["reported_example_evaluations"] = 0
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    item = detail["journey"]["items"][0]
    item["metric_configuration_run_id"] = None
    item["reported_metrics"] = []
    item["reported_example_evaluations"] = None
    assert (
        validator.validate_json(detail, "agent_readiness_detail_response_schema") == []
    )

    detail = _detail_payload()
    item = detail["journey"]["items"][0]
    item["identity_snapshot_state"] = "NOT_RECORDED"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    item = detail["journey"]["items"][0]
    item["identity_snapshot_state"] = "NOT_RECORDED"
    item["evaluation_dataset_ref"] = None
    item["evaluator_version_ref"] = None
    assert (
        validator.validate_json(detail, "agent_readiness_detail_response_schema") == []
    )


def test_metric_configuration_source_is_optional_closed_and_nullable() -> None:
    validator = SchemaValidator()
    name = "agent_readiness_detail_response_schema"

    for value in ("selected", "sole_trial", None):
        detail = _detail_payload()
        detail["journey"]["items"][0]["metric_configuration_source"] = value
        detail["anchor_summary"]["metric_configuration_source"] = value
        assert validator.validate_json(detail, name) == []

    detail = _detail_payload()
    for item in (*detail["journey"]["items"], detail["anchor_summary"]):
        item.pop("metric_configuration_source", None)
    assert validator.validate_json(detail, name) == []

    for bad in ("latest", "", "SELECTED", 1):
        detail = _detail_payload()
        detail["journey"]["items"][0]["metric_configuration_source"] = bad
        assert validator.validate_json(detail, name)
        detail = _detail_payload()
        detail["anchor_summary"]["metric_configuration_source"] = bad
        assert validator.validate_json(detail, name)


def test_readiness_error_envelope_rejects_private_sentinels_and_details() -> None:
    validator = SchemaValidator()
    valid = {
        "success": False,
        "message": "Not found",
        "error": "not_found",
        "error_code": "not_found",
    }
    assert validator.validate_json(valid, "agent_readiness_error_schema") == []

    for code, message in (
        ("PROJECT_ACCESS_DENIED", "Authorization denied"),
        ("PROJECT_NOT_FOUND", "Project not found"),
        ("TENANT_ACCESS_DENIED", "Authorization denied"),
        ("TENANT_NOT_FOUND", "Not found"),
    ):
        error = "authorization_denied" if "ACCESS_DENIED" in code else "not_found"
        payload = {
            "success": False,
            "message": message,
            "error": error,
            "error_code": code,
        }
        assert validator.validate_json(payload, "agent_readiness_error_schema") == []
        assert validator.validate_json(
            {**payload, "details": {"canary": "private_prompt_output_canary"}},
            "agent_readiness_error_schema",
        )

    for field in ("message", "error", "error_code"):
        invalid = {**valid, field: "private_prompt_output_canary"}
        assert validator.validate_json(invalid, "agent_readiness_error_schema")

    invalid = {**valid, "details": {"canary": "private_prompt_output_canary"}}
    assert validator.validate_json(invalid, "agent_readiness_error_schema")


def test_opaque_ids_and_experiment_names_allow_512_but_reject_513() -> None:
    validator = SchemaValidator()
    long_id = "a" * 512

    portfolio = _portfolio_payload()
    portfolio["items"][0]["agent"]["id"] = long_id
    assert (
        validator.validate_json(portfolio, "agent_readiness_portfolio_response_schema")
        == []
    )

    portfolio["items"][0]["agent"]["id"] = long_id + "a"
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    detail = _detail_payload()
    detail["agent"]["id"] = long_id
    detail["journey"]["items"][0]["experiment_name"] = long_id
    assert (
        validator.validate_json(detail, "agent_readiness_detail_response_schema") == []
    )

    detail["agent"]["id"] = long_id + "a"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["journey"]["items"][0]["experiment_name"] = long_id + "a"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")


def test_coverage_state_is_derived_from_checks_and_counts() -> None:
    validator = SchemaValidator()

    detail = _detail_payload()
    detail["pillars"]["agent"]["coverage_state"] = "CHECKS_RECORDED"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail = _detail_payload()
    detail["process_assurance"]["coverage_state"] = "CHECKS_RECORDED"
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    for pillar in ("evaluator", "evaluation_dataset"):
        detail = _detail_payload()
        detail["pillars"][pillar]["coverage_state"] = "CHECKS_RECORDED"
        assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    portfolio = _portfolio_payload()
    portfolio["items"][0]["pillars"]["agent"]["coverage_state"] = "CHECKS_RECORDED"
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    portfolio = _portfolio_payload()
    portfolio["items"][0]["pillars"]["agent"]["top_gap_code"] = "AGENT_RECORD_AVAILABLE"
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )

    portfolio = _portfolio_payload()
    portfolio["items"][0]["process"]["coverage_state"] = "CHECKS_RECORDED"
    assert validator.validate_json(
        portfolio, "agent_readiness_portfolio_response_schema"
    )


def test_undated_anchor_requires_false_updated_flag() -> None:
    validator = SchemaValidator()
    detail = _detail_payload()
    detail["anchor_completed_at"] = None
    assert validator.validate_json(detail, "agent_readiness_detail_response_schema")

    detail["agent_updated_after_anchor"] = False
    assert (
        validator.validate_json(detail, "agent_readiness_detail_response_schema") == []
    )


def test_anchor_and_stage_gate_run_dependent_check_states() -> None:
    validator = SchemaValidator()
    detail = _detail_payload()
    detail["anchor_run_id"] = None
    detail["anchor_experiment_id"] = None
    detail["anchor_summary"] = None
    detail["anchor_completed_at"] = None
    detail["agent_updated_after_anchor"] = False
    detail["process_assurance"]["stage"] = "RUNS_RECORDED"
    detail["next_action_code"] = "COMPLETE_EVALUATION_RUN"
    detail["next_action_experiment_id"] = "experiment-in-progress"
    detail["next_action_run_id"] = "run-in-progress"

    agent_checks = detail["pillars"]["agent"]["checks"]
    agent_checks[1] = _check(
        "COMPLETED_EVALUATION_RUN",
        "GAP",
        "backend_observed",
        {"kind": "agent", "id": "agent-1"},
    )
    agent_checks[2] = _check(
        "ACCURACY_MEASURE_RECORDED", "UNKNOWN", "not_assessed", None, None
    )
    agent_checks[3] = _check(
        "UNIT_BEARING_EFFICIENCY_MEASURE_RECORDED",
        "UNKNOWN",
        "not_assessed",
        None,
        None,
    )
    detail["pillars"]["agent"]["coverage_state"] = "GAPS_RECORDED"
    evaluator_checks = detail["pillars"]["evaluator"]["checks"]
    evaluator_checks[0] = _check(
        "EVALUATOR_VERSION_SNAPSHOT_RECORDED", "UNKNOWN", "not_assessed", None, None
    )
    detail["pillars"]["evaluator"]["coverage_state"] = "EVIDENCE_INCOMPLETE"
    dataset_checks = detail["pillars"]["evaluation_dataset"]["checks"]
    for index, check in enumerate(dataset_checks):
        dataset_checks[index] = _check(
            check["check_id"], "UNKNOWN", "not_assessed", None, None
        )
    detail["pillars"]["evaluation_dataset"]["coverage_state"] = "EVIDENCE_INCOMPLETE"
    assert (
        validator.validate_json(detail, "agent_readiness_detail_response_schema") == []
    )

    invalid = deepcopy(detail)
    invalid["pillars"]["agent"]["checks"][2] = _check(
        "ACCURACY_MEASURE_RECORDED",
        "SUPPORTED",
        "client_reported",
        {"kind": "configuration_run", "id": "config-1"},
    )
    invalid["pillars"]["agent"]["coverage_state"] = "EVIDENCE_INCOMPLETE"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    invalid = deepcopy(detail)
    invalid["anchor_run_id"] = "run-anchor"
    invalid["process_assurance"]["stage"] = "EVALUATION_COMPLETED"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    invalid = deepcopy(detail)
    invalid["process_assurance"]["stage"] = "NO_RUNS"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    invalid = deepcopy(detail)
    invalid["process_assurance"]["checks"][0] = _check(
        "EXPERIMENT_PATH_RECORDED", "UNKNOWN", "not_assessed", None, None
    )
    invalid["process_assurance"]["coverage_state"] = "EVIDENCE_INCOMPLETE"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    valid_no_runs = deepcopy(detail)
    valid_no_runs["process_assurance"]["stage"] = "NO_RUNS"
    valid_no_runs["process_assurance"]["checks"][0] = _check(
        "EXPERIMENT_PATH_RECORDED", "UNKNOWN", "not_assessed", None, None
    )
    valid_no_runs["pillars"]["agent"]["checks"][1] = _check(
        "COMPLETED_EVALUATION_RUN", "UNKNOWN", "not_assessed", None, None
    )
    valid_no_runs["pillars"]["agent"]["coverage_state"] = "EVIDENCE_INCOMPLETE"
    assert (
        validator.validate_json(valid_no_runs, "agent_readiness_detail_response_schema")
        == []
    )

    invalid = deepcopy(valid_no_runs)
    invalid["pillars"]["agent"]["checks"][1] = _check(
        "COMPLETED_EVALUATION_RUN",
        "GAP",
        "backend_observed",
        {"kind": "agent", "id": "agent-1"},
    )
    invalid["pillars"]["agent"]["coverage_state"] = "GAPS_RECORDED"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")

    invalid = deepcopy(detail)
    invalid["pillars"]["agent"]["checks"][1] = _check(
        "COMPLETED_EVALUATION_RUN", "UNKNOWN", "not_assessed", None, None
    )
    invalid["pillars"]["agent"]["coverage_state"] = "EVIDENCE_INCOMPLETE"
    assert validator.validate_json(invalid, "agent_readiness_detail_response_schema")


def test_normative_matrix_covers_every_check_and_next_action() -> None:
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"))
    assert {row["check_id"] for row in matrix["checks"]} == CHECK_IDS
    assert {row["code"] for row in matrix["next_actions"]} == NEXT_ACTIONS
    assert matrix["anchor_rule"]["journey_page_may_omit_anchor"] is True
    assert matrix["coverage_rule"]["detail_and_process"]["gap_precedence"].startswith(
        "GAPS_RECORDED"
    )
    assert matrix["checks"][4]["resolution_rule"].startswith(
        "Only evaluator_version_resolution=resolved"
    )
    accuracy_check = next(
        row
        for row in matrix["checks"]
        if row["check_id"] == "ACCURACY_MEASURE_RECORDED"
    )
    assert accuracy_check["conditions"][0]["condition"] == (
        "anchor_configuration_run_has_scalar_accuracy_or_"
        "eligible_accuracy_mean_with_positive_count"
    )
    accuracy_action = next(
        row
        for row in matrix["next_actions"]
        if row["code"] == "RECORD_ACCURACY_MEASURE"
    )
    assert (
        "eligible accuracy.mean aggregate with positive count"
        in accuracy_action["driven_by"]
    )
    assert all("existing_ui_flow_or_sdk_call" in row for row in matrix["next_actions"])
    completion_action = next(
        row
        for row in matrix["next_actions"]
        if row["code"] == "COMPLETE_EVALUATION_RUN"
    )
    assert (
        "hybrid.ts:2870 submitOptimizationTrialResult"
        in completion_action["existing_ui_flow_or_sdk_call"]
    )
    assert (
        ":2891 finalizeOptimizationSession"
        in completion_action["existing_ui_flow_or_sdk_call"]
    )
    assert (
        "hybrid-backend-smoke.mjs:73 then :86"
        in completion_action["existing_ui_flow_or_sdk_call"]
    )
    assert (
        next(
            row
            for row in matrix["next_actions"]
            if row["code"] == "REVIEW_RECORDED_EVIDENCE"
        )["kind"]
        == "GUIDANCE_ONLY"
    )


def test_endpoint_inventory_registers_project_scoped_read_and_target_routes() -> None:
    inventory = json.loads(
        (SCHEMAS / "agent_readiness_endpoints.json").read_text(encoding="utf-8")
    )
    paths = inventory["paths"]
    assert set(paths) == {
        "/api/v1/projects/{project_id}/agent-readiness/search",
        "/api/v1/projects/{project_id}/agents/{agent_ref}/readiness",
        "/api/v1/projects/{project_id}/agents/{agent_ref}/lifecycle-history",
        "/api/v1/projects/{project_id}/agents/{agent_ref}/target-revisions",
        "/api/v1/projects/{project_id}/agents/{agent_ref}/next-step",
    }
    assert paths["/api/v1/projects/{project_id}/agent-readiness/search"]["post"][
        "responses"
    ]["200"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "agent_readiness_portfolio_response_schema.json"
    )
    list_bad_request = paths[
        "/api/v1/projects/{project_id}/agent-readiness/search"
    ]["post"]["responses"]["400"]
    assert all(
        parameter in list_bad_request["description"].lower()
        for parameter in ("pagination", "search", "stage", "attention")
    )
    readiness_ok = paths["/api/v1/projects/{project_id}/agents/{agent_ref}/readiness"][
        "get"
    ]["responses"]["200"]["content"]["application/json"]["schema"]
    assert [ref["$ref"].rsplit("/", 1)[-1] for ref in readiness_ok["oneOf"]] == [
        "agent_readiness_detail_response_schema.json",
        "agent_assessment_response_schema.json",
    ]
    assert (
        paths["/api/v1/projects/{project_id}/agent-readiness/search"]["post"][
            "x-asserted-against-backend"
        ]
        is False
    )
    assert (
        paths["/api/v1/projects/{project_id}/agents/{agent_ref}/readiness"]["get"][
            "x-asserted-against-backend"
        ]
        is False
    )
    target_path = "/api/v1/projects/{project_id}/agents/{agent_ref}/target-revisions"
    assert "post" in paths[target_path]
    assert paths[target_path]["post"]["responses"]["201"]["content"]["application/json"][
        "schema"
    ]["$ref"].endswith("agent_readiness_target_schema.json#/definitions/DeclaredTarget")

    history_path = "/api/v1/projects/{project_id}/agents/{agent_ref}/lifecycle-history"
    history_get = paths[history_path]["get"]
    assert history_get["x-asserted-against-backend"] is False
    assert history_get["responses"]["200"]["content"]["application/json"]["schema"][
        "$ref"
    ].endswith("agent_lifecycle_history_response_schema.json")
    history_params = {p["name"]: p for p in history_get["parameters"]}
    assert history_params["limit"]["schema"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 100,
        "default": 20,
    }
    assert history_params["cursor"]["schema"] == {"type": "string", "maxLength": 4096}
    assert "page" not in history_params and "per_page" not in history_params
    for status in ("400", "401", "403", "404"):
        assert history_get["responses"][status]["content"]["application/json"]["schema"][
            "$ref"
        ] == "./agent_readiness_error_schema.json"

    for path in paths.values():
        for operation in path.values():
            if not isinstance(operation, dict) or "responses" not in operation:
                continue
            for status, response in operation["responses"].items():
                if response.get("content"):
                    schema = response["content"]["application/json"]["schema"]
                    if "$ref" in schema:
                        assert (
                            (
                                status == "429"
                                and schema["$ref"] == "../rate_limit_info_schema.json"
                            )
                            or schema["$ref"] == "./agent_readiness_error_schema.json"
                            or schema["$ref"].endswith(
                                "agent_assessment_response_schema.json#/definitions/AssessmentInternalError"
                            )
                            or schema["$ref"].endswith(
                                "agent_readiness_portfolio_response_schema.json"
                            )
                            or schema["$ref"].endswith(
                                "agent_readiness_detail_response_schema.json"
                            )
                            or schema["$ref"].endswith(
                                "agent_readiness_target_schema.json#/definitions/DeclaredTarget"
                            )
                            or schema["$ref"].endswith(
                                "agent_lifecycle_history_response_schema.json"
                            )
                            or schema["$ref"].endswith(
                                "agent_next_step_response_schema.json"
                            )
                        )
                    elif "oneOf" in schema:
                        assert all(
                            ref["$ref"].endswith(
                                (
                                    "agent_readiness_detail_response_schema.json",
                                    "agent_assessment_response_schema.json",
                                )
                            )
                            for ref in schema["oneOf"]
                        )
                    else:
                        assert schema.get("additionalProperties") is False

    root = json.loads(
        (get_schemas_dir() / "mep_endpoints.json").read_text(encoding="utf-8")
    )
    modules = [
        m
        for m in root["x-endpoint-modules"]
        if m.get("paths_file") == "./agent_readiness/agent_readiness_endpoints.json"
    ]
    assert len(modules) == 1


def test_response_objects_are_closed_and_forbidden_content_names_are_absent() -> None:
    forbidden = {
        "prompt",
        "output",
        "results",
        "measures",
        "metadata",
        "evaluator_config",
        "generator_config",
        "payload",
        "digest",
        "score",
        "recommendation",
    }

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object":
                assert node.get("additionalProperties") is False, node
            if "properties" in node:
                assert not forbidden.intersection(node["properties"]), node[
                    "properties"
                ]
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    for name in (
        "agent_readiness_common_schema",
        "agent_readiness_portfolio_response_schema",
        "agent_readiness_detail_response_schema",
        "agent_lifecycle_history_response_schema",
    ):
        walk(json.loads((SCHEMAS / f"{name}.json").read_text(encoding="utf-8")))


def _scorecard(basis: str = "ACTIVE_CONFIG") -> dict[str, Any]:
    return {
        "basis": basis,
        "config": {
            "best_config_id": "bc-1",
            "best_config_version": 3,
            "generation": 2,
            "environment": "production",
            "promoted_at": "2026-09-19T23:30:00Z",
            "promoted_by_run_id": "run-anchor",
        }
        if basis == "ACTIVE_CONFIG"
        else None,
        "run_id": "run-anchor",
        "run_completed_at": "2026-09-19T23:00:00Z",
        "metrics": deepcopy(_detail_payload()["journey"]["items"][0]["reported_metrics"]),
        "areas": {
            "evaluation_set": {
                "example_count": 12,
                "dataset_ref": {"kind": "evaluation_dataset", "id": "dataset-v1"},
            },
            "evaluator": {
                "version_ref": {"kind": "evaluator_version", "id": "eval-v1"}
            },
            "evaluation_progress": {"stage": "EVALUATION_COMPLETED", "trials_run": 4},
        },
    }


def test_scorecard_is_optional_nullable_and_valid() -> None:
    validator = SchemaValidator()
    name = "agent_readiness_detail_response_schema"
    assert validator.validate_json(_detail_payload(), name) == []
    for value in (None, _scorecard(), _scorecard("CURRENT_RUN")):
        detail = _detail_payload()
        detail["scorecard"] = value
        assert validator.validate_json(detail, name) == []
    detail = _detail_payload()
    detail["scorecard"] = _scorecard("CURRENT_RUN")
    detail["scorecard"]["areas"]["evaluation_progress"] = {
        "stage": None,
        "trials_run": None,
    }
    assert validator.validate_json(detail, name) == []


def test_scorecard_is_closed_everywhere() -> None:
    validator = SchemaValidator()
    name = "agent_readiness_detail_response_schema"
    mutations = [
        lambda s: s.update(extra=1),
        lambda s: s["config"].update(extra=1),
        lambda s: s["areas"].update(extra=1),
        lambda s: s["areas"]["evaluation_set"].update(extra=1),
        lambda s: s["areas"]["evaluator"].update(extra=1),
        lambda s: s["areas"]["evaluation_progress"].update(extra=1),
        lambda s: s.update(basis="OTHER"),
        lambda s: s.pop("metrics"),
        lambda s: s["areas"]["evaluation_progress"].update(stage="BOGUS"),
    ]
    for mutate in mutations:
        detail = _detail_payload()
        detail["scorecard"] = _scorecard()
        mutate(detail["scorecard"])
        assert validator.validate_json(detail, name)


def test_scorecard_basis_invariants() -> None:
    validator = SchemaValidator()
    name = "agent_readiness_detail_response_schema"

    def bad(basis: str, mutate: Any) -> None:
        detail = _detail_payload()
        detail["scorecard"] = _scorecard(basis)
        mutate(detail["scorecard"])
        assert validator.validate_json(detail, name)

    bad("ACTIVE_CONFIG", lambda s: s.update(config=None))
    bad("ACTIVE_CONFIG", lambda s: s["config"].update(generation=0))
    bad("CURRENT_RUN", lambda s: s.update(run_id=None))
    bad("CURRENT_RUN", lambda s: s.update(config=_scorecard()["config"]))
    # a null run_id carries no run-derived stats
    bad("ACTIVE_CONFIG", lambda s: s.update(run_id=None))
    bad("ACTIVE_CONFIG", lambda s: s.update(run_id=None, metrics=[], run_completed_at=None))
    bad(
        "ACTIVE_CONFIG",
        lambda s: (
            s.update(run_id=None, metrics=[], run_completed_at=None),
            s["areas"]["evaluation_set"].update(example_count=None),
        ),
    )
    for path, key, value in (
        (("areas", "evaluation_progress"), "stage", "EVALUATION_COMPLETED"),
        (("areas", "evaluation_set"), "dataset_ref", {"kind": "evaluation_dataset", "id": "d"}),
        (("areas", "evaluator"), "version_ref", {"kind": "evaluator_version", "id": "e"}),
    ):

        def leak(s: dict[str, Any], path: Any = path, key: str = key, value: Any = value) -> None:
            s.update(run_id=None, run_completed_at=None, metrics=[])
            s["areas"] = {
                "evaluation_set": {"example_count": None, "dataset_ref": None},
                "evaluator": {"version_ref": None},
                "evaluation_progress": {"stage": None, "trials_run": None},
            }
            s[path[0]][path[1]][key] = value

        bad("ACTIVE_CONFIG", leak)
    # an active config whose run did not resolve is valid with every run-derived stat null
    detail = _detail_payload()
    detail["scorecard"] = _scorecard()
    unresolved = detail["scorecard"]
    unresolved.update(run_id=None, run_completed_at=None, metrics=[])
    unresolved["areas"] = {
        "evaluation_set": {"example_count": None, "dataset_ref": None},
        "evaluator": {"version_ref": None},
        "evaluation_progress": {"stage": None, "trials_run": None},
    }
    assert validator.validate_json(detail, name) == []
