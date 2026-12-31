# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""The run read, run list and run results accept what is served, and no field they do not name."""

from __future__ import annotations

import copy
import json

import pytest

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

PATH = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}"
NOW = "2026-12-01T10:00:00Z"

PLAIN = {
    "run_id": "run-1",
    "experiment_id": "experiment-1",
    "experiment_data": {
        "agent_id": "agent-1",
        "dataset_id": "dataset-1",
        "eval_dataset_id": "dataset-1",
        "evaluation_set_id": "dataset-1",
        "benchmark_id": "dataset-1",
        "measures": ["accuracy"],
        "configurations": {"infrastructure": {}, "parameters": {}},
        "metadata": {},
        "warm_start_from": None,
    },
    "status": "COMPLETED",
    "error_message": None,
    "results": {"a_key_the_client_chose": {"nested": [1, "two"]}},
    "created_at": NOW,
    "hidden": False,
    "hidden_at": None,
    "content_state": "present",
    "content_erased_at": None,
    "started_at": NOW,
    "completed_at": None,
    "metadata": {},
    "name": None,
    "description": None,
    "dataset": {
        "dataset_id": "dataset-1",
        "revision_at_start": 1,
        "changed_since": False,
        "version_id": None,
    },
    "choice_check": {
        "reason": "margin_not_computed",
        "level": "attention",
        "status": "not_checked",
        "source": "reported_by_sdk",
    },
}

DETAILS = {
    "name": "An experiment",
    "description": None,
    "model_parameters": {
        "model_id": "model-1",
        "temperature": 0.2,
        "max_tokens": 100,
        "top_p": 1.0,
        "frequency_penalty": 0.0,
        "presence_penalty": 0.0,
        "top_k": None,
        "repetition_penalty": None,
    },
    "model": {"name": "m", "vendor": "v", "model_type": "chat", "capabilities": []},
    "agent": {
        "id": "agent-1",
        "agent_id": "agent-1",
        "name": "An agent",
        "description": None,
        "agent_type": "type-1",
        "agent_type_id": "type-1",
    },
    "benchmark": {
        "benchmark_id": "dataset-1",
        "benchmark_name": "A dataset",
        "description": None,
        "label": "label",
        "type": "input-output",
    },
}

SESSION = {
    "configurations": {"infrastructure": {}, "parameters": {"model": ["m"]}},
    "optimization_config": {
        "max_trials": 4,
        "optimization_goal": "maximize",
        "algorithm": "grid",
        "run_budget": {"max_parallel_workers": 2},
    },
}


def _operation() -> dict:
    catalog = get_schemas_dir() / "execution" / "execution_endpoints.json"
    return json.loads(catalog.read_text(encoding="utf-8"))["paths"][PATH]["get"]


def _errors(body: dict) -> list:
    return SchemaValidator(contract="backend").validate_json(
        body, "experiment_run_record_response_schema"
    )


def _detailed() -> dict:
    body = copy.deepcopy(PLAIN)
    body["experiment_data"].update(copy.deepcopy(DETAILS))
    return body


def test_detailed_is_a_declared_boolean_that_defaults_to_false() -> None:
    query = {p["name"]: p for p in _operation()["parameters"] if p["in"] == "query"}
    assert list(query) == ["detailed"]
    assert query["detailed"]["schema"] == {"type": "boolean", "default": False}
    assert not query["detailed"]["required"]


@pytest.mark.parametrize(
    "body",
    [
        PLAIN,
        _detailed(),
        {**PLAIN, "results": None, "choice_check": None, "experiment_data": SESSION},
    ],
    ids=["plain", "detailed", "session-run"],
)
def test_the_served_record_validates(body: dict) -> None:
    assert _errors(body) == []


@pytest.mark.parametrize(
    "where",
    [
        (),
        ("choice_check",),
        ("experiment_data", "optimization_config"),
        ("experiment_data", "optimization_config", "run_budget"),
        ("experiment_data", "model_parameters"),
        ("experiment_data", "model"),
        ("experiment_data", "agent"),
        ("experiment_data", "benchmark"),
    ],
)
def test_an_unknown_field_is_rejected(where: tuple[str, ...]) -> None:
    body = _detailed()
    body["experiment_data"].update(copy.deepcopy(SESSION))
    target = body
    for key in where:
        target = target[key]
    target["not_a_field"] = 1
    assert _errors(body)


def test_the_run_is_identified_by_run_id() -> None:
    body = copy.deepcopy(PLAIN)
    body["id"] = body.pop("run_id")
    assert _errors(body)


def test_experiment_data_accepts_keys_the_client_stores() -> None:
    body = _detailed()
    body["experiment_data"]["a_key_the_client_chose"] = {"nested": True}
    assert _errors(body) == []


LIST_ROW = {
    **{name: value for name, value in PLAIN.items() if name != "dataset"},
    "configuration_runs_count": 2,
    "total_examples": 0,
}

RESULT_ROW = {
    "id": "configuration-run-1",
    "experiment_run_id": "run-1",
    "content_state": "present",
    "experiment_parameters": {"a_name_the_client_chose": 0.1},
    "measures": {"accuracy": 0.5},
    "summary_stats": {"metrics": {"accuracy": 0.5}},
    "metadata": {},
    "workflow_metadata": None,
    "status": "COMPLETED",
    "error_message": None,
    "start_time": NOW,
    "end_time": None,
    "created_at": NOW,
    "updated_at": NOW,
}


def _list_errors(row: dict) -> list:
    return SchemaValidator(contract="backend").validate_json(
        {"runs": [row], "hidden_count": 0}, "experiment_run_list_response_schema"
    )


STORED = {"content_state": "present", "content_erased_at": None}


def _result_errors(row: dict) -> list:
    body = {"run_id": "run-1", "experiment_id": "experiment-1", "configurations": [row], **STORED}
    return SchemaValidator(contract="backend").validate_json(body, "run_results_response_schema")


def test_a_list_row_validates_and_rejects_an_unknown_field() -> None:
    assert _list_errors(LIST_ROW) == []
    assert _list_errors({**LIST_ROW, "not_a_field": 1})


@pytest.mark.parametrize(
    "measures",
    [
        None,
        {"accuracy": 0.5},
        [{"example_id": "ex_0123abcd_1", "metrics": {"accuracy": 1}}],
        {"omitted": True, "type": "list", "count": 3},
        {"omitted": True, "type": "object", "keys": 2},
        {"accuracy": {"mean": 0.5, "values": [0, 1]}},
    ],
    ids=["null", "object", "list", "list-summary", "object-summary", "nested"],
)
def test_a_result_row_accepts_the_served_measures(measures: object) -> None:
    assert _result_errors({**RESULT_ROW, "measures": measures}) == []


@pytest.mark.parametrize("field", ["not_a_field", "tenant_id", "project_id"])
def test_a_result_row_rejects_a_field_it_does_not_name(field: str) -> None:
    assert _result_errors({**RESULT_ROW, field: "x"})


def test_the_results_read_declares_detailed_and_no_second_spelling() -> None:
    catalog = get_schemas_dir() / "execution" / "execution_endpoints.json"
    operation = json.loads(catalog.read_text(encoding="utf-8"))["paths"][PATH + "/results"]["get"]
    query = {p["name"]: p for p in operation["parameters"] if p["in"] == "query"}
    assert list(query) == ["page", "per_page", "detailed"]
    assert query["detailed"]["schema"] == {"type": "boolean", "default": False}


def test_the_results_body_accepts_its_fields_and_no_other() -> None:
    body = {
        "run_id": "run-1",
        "experiment_id": "experiment-1",
        "configurations": [RESULT_ROW],
        **STORED,
        "status": "COMPLETED",
        "is_complete": True,
        "error": None,
        "experiment_run_ref": "experiment_run_" + "0" * 32,
    }
    validator = SchemaValidator(contract="backend")
    assert validator.validate_json(body, "run_results_response_schema") == []
    body["not_a_field"] = 1
    assert validator.validate_json(body, "run_results_response_schema")


def test_a_shortened_result_row_carries_its_markers() -> None:
    row = {
        **RESULT_ROW,
        "measures": {"omitted": True, "type": "object", "keys": 2},
        "_details_truncated": True,
        "_details_omitted_fields": ["measures"],
    }
    assert _result_errors(row) == []


@pytest.mark.parametrize("path", [PATH, PATH + "/results"], ids=["run", "results"])
def test_a_rejected_query_value_is_declared_as_400(path: str) -> None:
    catalog = get_schemas_dir() / "execution" / "execution_endpoints.json"
    responses = json.loads(catalog.read_text(encoding="utf-8"))["paths"][path]["get"]["responses"]
    assert "422" not in responses
    schema = responses["400"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": "../error_envelope_schema.json"}


def test_the_run_record_takes_the_run_reference_or_null_and_does_not_require_it() -> None:
    validator = SchemaValidator(contract="backend")
    name = "experiment_run_record_response_schema"
    assert validator.validate_json(PLAIN, name) == []
    for value in ("experiment_run_" + "0" * 32, None):
        assert validator.validate_json({**PLAIN, "experiment_run_ref": value}, name) == []
    for value in ("run-1", 7):
        assert validator.validate_json({**PLAIN, "experiment_run_ref": value}, name)
