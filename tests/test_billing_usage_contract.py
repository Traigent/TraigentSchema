"""The usage read operations declare a closed body, a numeric limit (>= -1), a closed metric, a closed tier and closed errors.

Every response/parameter check goes through the schema the endpoint file itself declares, so
removing or repointing a $ref in the endpoint file fails here."""

import json
from urllib.parse import urljoin

import pytest

from tests._schema_refs import SCHEMA_ID_BASE, build_registry, ref_errors

from traigent_schema.utils import get_schemas_dir
from traigent_schema.validator import _FORMAT_CHECKER

B = get_schemas_dir() / "billing"
USAGE = SCHEMA_ID_BASE + "billing/usage_response_schema.json"
CHECK = SCHEMA_ID_BASE + "billing/usage_check_response_schema.json"
METRICS = ["optimization_trials", "optimization_samples", "llm_tokens", "benchmarks"]
TIERS = ["hobby", "pro", "enterprise", "free", "individual", "team"]
ENDPOINTS_URL = SCHEMA_ID_BASE + "billing/subscription_lifecycle_endpoints.json"
PATHS = ("/api/v1/billing/usage", "/api/v1/billing/usage/check")
ERR_CODE = "UNSUPPORTED_USAGE_METRIC"
PERIOD_ERR_CODE = "BILLING_QUOTA_PERIOD_UNAVAILABLE"
# Bodies verified against the server's real response. The 5xx bodies are masked;
# the 422 carries a fixed details object.
UNSUPPORTED_BODY = {
    "success": False,
    "message": "Unsupported usage metric",
    "error": "Error",
    "error_code": ERR_CODE,
    "details": {"_global": ["Invalid request"]},
}
PERIOD_BODY = {
    "success": False,
    "message": "Internal server error",
    "error": "Internal server error",
    "error_code": PERIOD_ERR_CODE,
}
GENERIC_500_BODY = {"success": False, "message": "Internal server error", "error": "Internal server error"}
CATCH_ALL_500_BODY = {"success": False, "error": "Internal server error", "code": "INTERNAL_ERROR"}


def _absolute(node):
    """Rewrite every relative $ref in an endpoint-declared schema against the endpoint file."""
    if isinstance(node, dict):
        return {
            k: (urljoin(ENDPOINTS_URL, v) if k == "$ref" else _absolute(v)) for k, v in node.items()
        }
    if isinstance(node, list):
        return [_absolute(v) for v in node]
    return node


def _declared(path, *keys):
    """The schema the endpoint file declares at responses/<status> or parameters/<i>."""
    catalog = json.loads((B / "subscription_lifecycle_endpoints.json").read_text("utf-8"))
    node = catalog["paths"][path]["get"]
    for key in keys:
        node = node[key]
    if "content" in node:
        node = node["content"]["application/json"]
    return _absolute(node["schema"])


def _errors(schema, instance, *, formats=False):
    from jsonschema import Draft7Validator

    checker = _FORMAT_CHECKER if formats else None
    validator = Draft7Validator(schema, registry=build_registry(), format_checker=checker)
    return [e.message for e in validator.iter_errors(instance)]


def _usage(**over):
    row = {
        "metric": "optimization_trials",
        "used": 3,
        "limit": 50,
        "percentage": 6.0,
        "is_over_limit": False,
        "period_start": "2026-12-01T00:00:00+00:00",
        "period_end": "2027-01-01T00:00:00+00:00",
        "tier": "hobby",
    }
    row.update(over)
    return row


def _envelope(data, **over):
    return {"success": True, "message": "ok", "data": data, **over}


def test_usage_body_accepts_integer_unlimited_and_fractional_limit():
    # The server emits a float for a fractional override (backend: 25.5 on a free tenant).
    schema = _declared(PATHS[0], "responses", "200")
    assert _errors(schema, _envelope(_usage())) == []
    assert _errors(schema, _envelope(_usage(limit=-1, percentage=0))) == []
    assert (
        _errors(
            schema,
            _envelope(_usage(metric="benchmarks", limit=25.5, period_start=None, period_end=None)),
        )
        == []
    )


@pytest.mark.parametrize("limit", [-1, 0, 25.5])
def test_usage_body_accepts_unlimited_zero_and_fractional_limits(limit):
    assert _errors(_declared(PATHS[0], "responses", "200"), _envelope(_usage(limit=limit))) == []


@pytest.mark.parametrize("limit", ["unlimited", -0.5, -2, None])
def test_usage_body_refuses_bad_limits(limit):
    assert _errors(_declared(PATHS[0], "responses", "200"), _envelope(_usage(limit=limit)))


@pytest.mark.parametrize("metric", ["api_calls", "trials", "TRIALS", ""])
def test_usage_body_refuses_unknown_and_legacy_metrics(metric):
    assert _errors(_declared(PATHS[0], "responses", "200"), _envelope(_usage(metric=metric)))


@pytest.mark.parametrize("tier", TIERS)
def test_usage_body_accepts_every_backend_tier(tier):
    assert _errors(_declared(PATHS[0], "responses", "200"), _envelope(_usage(tier=tier))) == []


@pytest.mark.parametrize("tier", ["gold", "", "Free", None])
def test_usage_body_refuses_unknown_tier(tier):
    assert _errors(_declared(PATHS[0], "responses", "200"), _envelope(_usage(tier=tier)))


@pytest.mark.parametrize("metric", ["optimization_trials", "optimization_samples", "llm_tokens"])
def test_period_metrics_need_dated_periods(metric):
    schema = _declared(PATHS[0], "responses", "200")
    assert _errors(schema, _envelope(_usage(metric=metric))) == []
    assert _errors(schema, _envelope(_usage(metric=metric, period_start=None, period_end=None)))
    assert _errors(schema, _envelope(_usage(metric=metric, period_end=None)))


def test_capacity_metric_has_exactly_null_periods():
    schema = _declared(PATHS[0], "responses", "200")
    row = _usage(metric="benchmarks", period_start=None, period_end=None)
    assert _errors(schema, _envelope(row)) == []
    assert _errors(schema, _envelope(_usage(metric="benchmarks")))
    assert _errors(schema, _envelope(_usage(metric="benchmarks", period_end=None)))


@pytest.mark.parametrize("path", PATHS)
def test_success_envelopes_are_closed_and_success_true(path):
    schema = _declared(path, "responses", "200")
    data = _usage() if path == PATHS[0] else {"can_use": True, "message": None, "usage": _usage()}
    assert _errors(schema, _envelope(data)) == []
    assert _errors(schema, _envelope(data, success=False))
    assert _errors(schema, _envelope(data, extra=1))
    assert _errors(schema, {"message": "ok", "data": data})


def test_check_body_keeps_its_envelope_with_the_closed_usage():
    schema = _declared(PATHS[1], "responses", "200")
    bad = _envelope({"can_use": True, "message": None, "usage": _usage(limit="unlimited")})
    assert _errors(schema, bad)
    assert _errors(schema, _envelope({"can_use": True, "message": None, "usage": _usage(), "x": 1}))


@pytest.mark.parametrize("path", PATHS)
def test_metric_parameter_is_the_one_definition(path):
    param = _declared(path, "parameters", 0)
    catalog = json.loads((B / "subscription_lifecycle_endpoints.json").read_text("utf-8"))
    raw = catalog["paths"][path]["get"]["parameters"][0]
    assert raw["name"] == "metric" and raw["in"] == "query"
    assert raw["schema"] == {"$ref": "./usage_metric_name_schema.json"}
    name_schema = json.loads((B / "usage_metric_name_schema.json").read_text("utf-8"))
    assert name_schema["enum"] == METRICS and name_schema["default"] == "optimization_trials"
    for metric in METRICS:
        assert _errors(param, metric) == []
    for metric in ("trials", "api_calls", "", None):
        assert _errors(param, metric)
    usage = json.loads((B / "usage_metric_schema.json").read_text("utf-8"))
    assert usage["properties"]["metric"] == {"$ref": "./usage_metric_name_schema.json"}


@pytest.mark.parametrize("path", PATHS)
def test_422_is_the_closed_unsupported_metric_error(path):
    schema = _declared(path, "responses", "422")
    assert _errors(schema, UNSUPPORTED_BODY) == []
    assert _errors(schema, {**UNSUPPORTED_BODY, "error_code": "SOMETHING_ELSE"})
    assert _errors(schema, {**UNSUPPORTED_BODY, "message": "Unsupported usage metric: zz_secret"})
    assert _errors(schema, {**UNSUPPORTED_BODY, "details": {"_global": ["zz_secret"]}})
    assert _errors(
        schema, {**UNSUPPORTED_BODY, "details": {"_global": ["Invalid request"], "metric": ["x"]}}
    )
    assert _errors(schema, {**UNSUPPORTED_BODY, "extra": 1})
    missing = dict(UNSUPPORTED_BODY)
    del missing["details"]
    assert _errors(schema, missing)


@pytest.mark.parametrize("path", PATHS)
def test_500_is_the_generic_envelope_or_the_catch_all(path):
    schema = _declared(path, "responses", "500")
    assert _errors(schema, GENERIC_500_BODY) == []
    assert _errors(schema, CATCH_ALL_500_BODY) == []
    # A body that fits neither declared shared shape is refused.
    assert _errors(schema, {"success": False, "error": "Internal server error"})


def test_quota_period_body_is_checked_against_its_standalone_schema():
    period = SCHEMA_ID_BASE + "billing/" + "usage_period_unavailable_error_schema" + ".json"
    assert ref_errors(build_registry(), period, PERIOD_BODY) == []
    assert ref_errors(build_registry(), period, {**PERIOD_BODY, "error_code": "OTHER"})
    assert ref_errors(build_registry(), period, {**PERIOD_BODY, "details": {}})
    assert ref_errors(
        build_registry(), period, {**PERIOD_BODY, "message": "Unmasked: zz_secret"}
    )


@pytest.mark.parametrize("path", PATHS)
def test_period_start_must_carry_an_offset_when_format_is_checked(path):
    schema = _declared(path, "responses", "200")
    data = _usage() if path == PATHS[0] else {"can_use": True, "message": None, "usage": _usage()}
    row = data if path == PATHS[0] else data["usage"]
    assert _errors(schema, _envelope(data), formats=True) == []
    row["period_start"] = "2026-12-01T00:00:00"
    assert _errors(schema, _envelope(data), formats=True)


@pytest.mark.parametrize("stamp", ["2026-12-01T00:00:00+00:00", "2026-12-01T00:00:00Z"])
def test_utc_period_stamps_pass(stamp):
    schema = _declared(PATHS[0], "responses", "200")
    assert _errors(schema, _envelope(_usage(period_start=stamp)), formats=True) == []
    assert _errors(schema, _envelope(_usage(period_end=stamp)), formats=True) == []


@pytest.mark.parametrize(
    "stamp", ["2026-12-01T01:00:00+01:00", "2026-12-01T00:00:00", "2026-12-01T00:00:00-05:00"]
)
def test_non_utc_or_offsetless_period_stamps_fail(stamp):
    schema = _declared(PATHS[0], "responses", "200")
    assert _errors(schema, _envelope(_usage(period_start=stamp)), formats=True)
    assert _errors(schema, _envelope(_usage(period_end=stamp)), formats=True)


@pytest.mark.parametrize("path", PATHS)
def test_endpoint_file_still_declares_each_usage_response_ref(path):
    """Removing or repointing one of these refs in the endpoint file fails here, by name."""
    catalog = json.loads((B / "subscription_lifecycle_endpoints.json").read_text("utf-8"))
    responses = catalog["paths"][path]["get"]["responses"]
    body_ref = (
        "./usage_response_schema.json" if path == PATHS[0] else "./usage_check_response_schema.json"
    )
    assert responses["200"]["content"]["application/json"]["schema"] == {"$ref": body_ref}
    assert responses["422"]["content"]["application/json"]["schema"] == {
        "$ref": "./usage_unsupported_metric_error_schema.json"
    }
    assert responses["500"]["content"]["application/json"]["schema"] == {
        "anyOf": [
            {"$ref": "../error_envelope_schema.json"},
            {"$ref": "../global_error_schema.json"},
        ]
    }
