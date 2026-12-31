"""Schema-first contract for per-metric direction/role on the run-results response.

TraigentSchema#255: the optimization objective schema already carries a
``direction`` enum (maximize/minimize/band), but the results-side contract
(``execution/run_results_response_schema.json``) carried no per-metric
direction or role, forcing FE consumers to re-derive it by matching metric
names (TraigentFrontend#1713, #1721). This adds an optional, nullable
``metric_metadata`` map alongside the existing ``metrics`` map, reusing the
objective ``direction`` enum and coordinated with the resolved contract shape
in TraigentBackend#1830.
"""

from __future__ import annotations

import json
from typing import Any

from jsonschema import Draft7Validator, FormatChecker

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

SCHEMA_PATH = "execution/run_results_response_schema.json"


def _load_schema() -> dict[str, Any]:
    with (get_schemas_dir() / SCHEMA_PATH).open(encoding="utf-8") as handle:
        return json.load(handle)


def _validator() -> Draft7Validator:
    return Draft7Validator(
        _load_schema(),
        registry=SchemaValidator()._registry,
        format_checker=FormatChecker(),
    )


def _payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "run_id": "run_1",
        "experiment_id": "experiment_1",
        "configurations": [],
        "content_state": "present",
        "content_erased_at": None,
        "metrics": {"accuracy": 0.91, "total_cost": 0.0042, "latency_ms": 820.0},
    }
    payload.update(overrides)
    return payload


def _errors(payload: dict[str, Any]) -> list[Any]:
    return list(_validator().iter_errors(payload))


def test_metric_metadata_property_is_optional_and_nullable() -> None:
    without_field = _payload()
    with_null = _payload(metric_metadata=None)

    assert "metric_metadata" not in without_field
    assert _errors(without_field) == []
    assert _errors(with_null) == []


def test_metric_metadata_reuses_objective_direction_enum() -> None:
    schema = _load_schema()
    direction_ref = schema["definitions"]["MetricMetadataEntry"]["properties"]["direction"]
    refs = [branch["$ref"] for branch in direction_ref["oneOf"] if "$ref" in branch]

    assert refs == [
        "../optimization/objective_definition_schema.json#/definitions/ObjectiveDirection"
    ]

    valid = _payload(
        metric_metadata={
            "accuracy": {"direction": "maximize", "role": "quality"},
            "total_cost": {"direction": "minimize", "role": "cost"},
            "latency_ms": {"direction": "minimize", "role": "latency"},
        }
    )
    assert _errors(valid) == []

    banded = _payload(
        metric_metadata={"accuracy": {"direction": "band", "role": None}}
    )
    assert _errors(banded) == []

    bad_direction = _payload(
        metric_metadata={"accuracy": {"direction": "descending", "role": "quality"}}
    )
    assert _errors(bad_direction)


def test_metric_metadata_role_enum_is_quality_cost_latency_tokens() -> None:
    schema = _load_schema()
    role_enum = schema["definitions"]["MetricRole"]["enum"]

    assert role_enum == ["quality", "cost", "latency", "tokens"]

    valid = _payload(
        metric_metadata={"response_tokens": {"direction": None, "role": "tokens"}}
    )
    assert _errors(valid) == []

    bad_role = _payload(
        metric_metadata={"response_tokens": {"direction": None, "role": "throughput"}}
    )
    assert _errors(bad_role)


def test_metric_metadata_ad_hoc_measure_is_honestly_unknown_not_defaulted() -> None:
    """No backing objective and no resolvable role -> {direction: null, role: null},
    never a silent default to 'maximize' (the ask's "what happens with no
    objective" question, answered as nullable rather than omitted/defaulted)."""
    unknown = _payload(
        metric_metadata={"some_adhoc_measure": {"direction": None, "role": None}}
    )
    assert _errors(unknown) == []


def test_metric_metadata_entry_requires_both_keys_even_when_null() -> None:
    missing_role = _payload(
        metric_metadata={"accuracy": {"direction": "maximize"}}
    )
    missing_direction = _payload(
        metric_metadata={"accuracy": {"role": "quality"}}
    )
    extra_key = _payload(
        metric_metadata={
            "accuracy": {"direction": "maximize", "role": "quality", "unit": "pct"}
        }
    )

    assert _errors(missing_role)
    assert _errors(missing_direction)
    assert _errors(extra_key)


def test_metric_metadata_can_cover_every_key_the_metrics_map_accepts() -> None:
    """The map promises one entry per ``metrics`` key, so any ``metrics`` map that
    validates must still validate once fully covered -- past 50 keys and for
    metric names that are not identifiers."""
    many = {f"m{i}": 1.0 for i in range(51)}
    odd_names = {"f1-score": 0.8, "latency.p95": 120.0, "cost ($)": 0.01}

    for metrics in (many, odd_names):
        assert _errors(_payload(metrics=metrics)) == []
        covered = _payload(
            metrics=metrics,
            metric_metadata={name: {"direction": None, "role": None} for name in metrics},
        )
        assert _errors(covered) == []


def test_metric_metadata_entries_stay_closed_for_non_identifier_names() -> None:
    """Opening the key set must not open the entry shape."""
    payload = _payload(
        metrics={"f1-score": 0.8},
        metric_metadata={"f1-score": {"direction": "maximize"}},
    )

    assert _errors(payload)


def test_run_results_read_references_run_results_response_schema() -> None:
    """The results read of a run wraps the run results response schema."""
    with (get_schemas_dir() / "execution/execution_endpoints.json").open(encoding="utf-8") as handle:
        spec = json.load(handle)
    path = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/results"
    schema = spec["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert "./run_results_response_schema.json" in [x.get("$ref", "") for x in schema["allOf"]]
