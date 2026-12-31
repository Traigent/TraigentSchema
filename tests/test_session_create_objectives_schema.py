"""Pin objective propagation through session creation requests."""

from __future__ import annotations

import json
from copy import deepcopy

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir


def _typed_objectives() -> list[dict[str, object]]:
    return [
        {
            "name": "accuracy",
            "orientation": "maximize",
            "weight": 0.7,
            "normalization": "min_max",
        },
        {
            "name": "latency",
            "orientation": "minimize",
            "weight": 0.3,
            "normalization": "min_max",
        },
    ]


def _session_create_payload(objectives: object) -> dict[str, object]:
    return {
        "function_name": "support_router",
        "configuration_space": {"temperature": [0.1, 0.9]},
        "objectives": objectives,
    }


def _legacy_object_objectives() -> list[dict[str, object]]:
    return [
        {
            "metric": "accuracy",
            "direction": "maximize",
            "weight": 0.7,
        },
        {
            "metric": "latency",
            "direction": "minimize",
            "weight": 0.3,
        },
    ]


def test_session_create_accepts_z_score_and_robust_normalization() -> None:
    """NormalizationStrategy was re-widened once the optimization library's
    z_score/robust math landed; the contract must accept both again."""
    validator = SchemaValidator(contract="sdk_tuning")

    for strategy in ("z_score", "robust"):
        objectives = deepcopy(_typed_objectives())
        objectives[0]["normalization"] = strategy

        errors = validator.validate_request(
            "/api/v1/sessions",
            "POST",
            _session_create_payload(objectives),
        )

        assert errors == [], f"Expected '{strategy}' to validate cleanly, got: {errors}"


def test_session_create_accepts_typed_objective_definitions() -> None:
    validator = SchemaValidator(contract="sdk_tuning")

    errors = validator.validate_request(
        "/api/v1/sessions",
        "POST",
        _session_create_payload(_typed_objectives()),
    )

    assert errors == [], f"Expected clean validation, got: {errors}"


def test_session_create_preserves_legacy_string_objectives() -> None:
    validator = SchemaValidator(contract="sdk_tuning")

    errors = validator.validate_request(
        "/api/v1/sessions",
        "POST",
        _session_create_payload(["accuracy"]),
    )

    assert errors == [], f"Expected clean validation, got: {errors}"


def test_session_create_preserves_legacy_object_objectives() -> None:
    validator = SchemaValidator(contract="sdk_tuning")

    errors = validator.validate_request(
        "/api/v1/sessions",
        "POST",
        _session_create_payload(_legacy_object_objectives()),
    )

    assert errors == [], f"Expected clean validation, got: {errors}"


def test_session_create_rejects_untyped_objective_objects() -> None:
    validator = SchemaValidator(contract="sdk_tuning")
    objectives = deepcopy(_typed_objectives())
    objectives[0].pop("orientation")

    errors = validator.validate_request(
        "/api/v1/sessions",
        "POST",
        _session_create_payload(objectives),
    )

    assert errors, "Expected validation errors when a typed objective omits orientation"


def test_creation_endpoints_wire_objective_contracts() -> None:
    with open(
        get_schemas_dir() / "optimization" / "optimization_endpoints.json",
        encoding="utf-8",
    ) as handle:
        endpoints = json.load(handle)

    session_objectives = endpoints["paths"]["/api/v1/sessions"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]["properties"]["objectives"]
    assert (
        session_objectives["oneOf"][0]["$ref"]
        == "./session_create_request_definitions_schema.json#/definitions/TypedObjectiveArray"
    )


def test_band_alpha_is_an_open_interval_on_session_create() -> None:
    """#580: the service refuses a band alpha of exactly 0 or 1."""
    validator = SchemaValidator()
    band = {"target": [0.2, 0.4], "test": "TOST"}
    base = {"name": "accuracy", "orientation": "band", "weight": 1.0}

    def errors(objective: dict[str, object]) -> list[str]:
        payload = _session_create_payload([{**base, **objective}])
        return validator.validate_request("/api/v1/sessions", "POST", payload)

    assert errors({"band": {**band, "alpha": 0.05}}) == []
    assert errors({"band": band, "band_alpha": 0.05}) == []
    for alpha in (0, 1, 5):
        assert errors({"band": {**band, "alpha": alpha}})
        assert errors({"band": band, "band_alpha": alpha})


def test_band_alpha_keeps_plain_bounds_for_openapi_3_0() -> None:
    """The endpoint catalog is OpenAPI 3.0, where a numeric exclusiveMinimum has no effect."""
    path = get_schemas_dir() / "optimization" / "objective_definition_schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    band = schema["definitions"]["BandTarget"]["properties"]["alpha"]
    for node in (band, schema["properties"]["band_alpha"]):
        assert (node["minimum"], node["maximum"]) == (0, 1)
        assert (node["exclusiveMinimum"], node["exclusiveMaximum"]) == (0, 1)
