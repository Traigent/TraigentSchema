"""Contract tests for the platform-admin tenant quota-overrides operations."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

SCHEMAS = get_schemas_dir()
ENDPOINTS = SCHEMAS / "billing" / "admin_quota_overrides_endpoints.json"
PATH = "/api/v1/admin/tenants/{tenant_id}/quota-overrides"
REQUEST = "admin_quota_overrides_update_request_schema"
RESPONSE = "admin_quota_overrides_response_schema"

ALL_CODES = {
    "AUTHENTICATION_REQUIRED",
    "INVALID_TOKEN",
    "PLATFORM_ADMIN_REQUIRED",
    "INSUFFICIENT_ROLE",
    "SSO_REQUIRED",
    "TENANT_NOT_FOUND",
    "TENANT_PIN_MISMATCH",
    "QUOTA_OVERRIDES_STALE",
    "VALIDATION_ERROR",
    "AUDIT_WRITE_FAILED",
    "TENANT_CONTEXT_UNAVAILABLE",
}

# The closed status -> error_code map each operation may answer with (429 is the shared
# rate-limit body, checked separately).
EXPECTED_CODES = {
    "get": {
        "401": {"AUTHENTICATION_REQUIRED", "INVALID_TOKEN"},
        "403": {"PLATFORM_ADMIN_REQUIRED", "INSUFFICIENT_ROLE", "SSO_REQUIRED"},
        "404": {"TENANT_NOT_FOUND"},
        "409": {"TENANT_PIN_MISMATCH"},
        "503": {"TENANT_CONTEXT_UNAVAILABLE"},
    },
    "patch": {
        "401": {"AUTHENTICATION_REQUIRED", "INVALID_TOKEN"},
        "403": {"PLATFORM_ADMIN_REQUIRED", "INSUFFICIENT_ROLE", "SSO_REQUIRED"},
        "404": {"TENANT_NOT_FOUND"},
        "409": {"TENANT_PIN_MISMATCH", "QUOTA_OVERRIDES_STALE"},
        "422": {"VALIDATION_ERROR"},
        "500": {"AUDIT_WRITE_FAILED"},
        "503": {"TENANT_CONTEXT_UNAVAILABLE"},
    },
}


def _paths() -> dict:
    return json.loads(ENDPOINTS.read_text(encoding="utf-8"))["paths"]


def _op(method: str) -> dict:
    return _paths()[PATH][method]


def _ref_name(ref: str) -> str:
    """Resolve a declared ``$ref`` relative to the endpoints file into a validator name."""
    file_part, _, fragment = ref.partition("#")
    target = (ENDPOINTS.parent / file_part).resolve()
    assert target.is_file(), f"declared ref does not exist: {ref}"
    name = target.stem
    return f"{name}#{fragment}" if fragment else name


def _declared_json_schema(node: dict) -> list[str]:
    """Every validator name a response or request node declares through its ``$ref``s."""
    content = node["content"]["application/json"]["schema"]
    if "$ref" in content:
        return [_ref_name(content["$ref"])]
    return [_ref_name(option["$ref"]) for option in content["oneOf"]]


def _error_body(code: str) -> dict[str, Any]:
    body: dict[str, Any] = {
        "success": False,
        "error": "closed error",
        "message": "Fixed text.",
        "error_code": code,
    }
    if code == "INSUFFICIENT_ROLE":
        body["details"] = {"required_roles": ["admin", "user"]}
    if code == "VALIDATION_ERROR":
        body["details"] = {"_global": ["Request body is not valid"]}
    return body


def _response(version: str | None = "2026-12-08T10:00:00.123456") -> dict:
    return {
        "success": True,
        "message": "Quota overrides retrieved successfully",
        "data": {
            "tenant_id": "tenant-a",
            "grandfather_limits": {"optimization_trials": 200},
            "grandfather_expires_at": None,
            "effective_limits": {"optimization_trials": 200, "api_calls": 1000},
            "version": version,
        },
    }


def _replace(limits: dict, expires: str | None = None) -> dict:
    return {"expected_version": None, "grandfather_limits": limits, "grandfather_expires_at": expires}


def test_both_operations_are_declared_with_register_ids() -> None:
    path = _paths()[PATH]
    assert set(path) == {"get", "patch"}
    assert path["get"]["operationId"] == "admin.get_tenant_quota_overrides"
    assert path["patch"]["operationId"] == "admin.update_tenant_quota_overrides"
    for method in ("get", "patch"):
        assert path[method]["parameters"][0]["name"] == "tenant_id"
        assert set(path[method]["responses"]) == {"200", "429"} | set(EXPECTED_CODES[method])


def test_catalog_lists_the_endpoint_module() -> None:
    mep = json.loads((SCHEMAS / "mep_endpoints.json").read_text(encoding="utf-8"))
    files = {m["paths_file"] for m in mep["x-endpoint-modules"]}
    assert "./billing/admin_quota_overrides_endpoints.json" in files


@pytest.mark.parametrize("method", ["get", "patch"])
def test_every_non_2xx_answer_is_a_closed_per_code_schema(method: str) -> None:
    responses = _op(method)["responses"]
    for status, codes in EXPECTED_CODES[method].items():
        refs = _declared_json_schema(responses[status])
        for code in ALL_CODES:
            matches = [
                ref for ref in refs if SchemaValidator().validate_json(_error_body(code), ref) == []
            ]
            # The declared answers are a oneOf: exactly one branch matches a declared code, none does otherwise.
            expected = 1 if code in codes else 0
            assert len(matches) == expected, f"{method} {status} {code} matches {matches}"
    rate_limited = responses["429"]["content"]["application/json"]["schema"]["$ref"]
    assert _ref_name(rate_limited) == "rate_limit_info_schema"


def test_error_definitions_pin_one_constant_code_each() -> None:
    errors = json.loads(
        (SCHEMAS / "billing" / "admin_quota_overrides_error_schema.json").read_text(encoding="utf-8")
    )
    for name, definition in errors["definitions"].items():
        assert "error_code" in definition["required"], name
        assert "const" in definition["properties"]["error_code"], name


def test_patch_request_and_response_refs_are_declared_and_validate_samples() -> None:
    patch = _op("patch")
    (request_ref,) = _declared_json_schema(patch["requestBody"])
    assert request_ref == REQUEST
    (response_ref,) = _declared_json_schema(patch["responses"]["200"])
    assert response_ref == RESPONSE
    assert SchemaValidator().validate_json(_replace({"optimization_trials": 5}), request_ref) == []
    assert SchemaValidator().validate_json(_response(), response_ref) == []
    get_ref = _declared_json_schema(_op("get")["responses"]["200"])
    assert get_ref == [RESPONSE]


@pytest.mark.parametrize("version", ["2026-12-08T10:00:00.123456", None])
def test_response_accepts_contract_shape(version: str | None) -> None:
    assert SchemaValidator().validate_json(_response(version), RESPONSE) == []


def test_response_rejects_unknown_meter_and_extra_fields() -> None:
    bad = _response()
    bad["data"]["grandfather_limits"] = {"made_up": 1}
    assert SchemaValidator().validate_json(bad, RESPONSE) != []
    extra = _response()
    extra["data"]["enforcement_mode"] = "enforce"
    assert SchemaValidator().validate_json(extra, RESPONSE) != []


def test_response_uses_public_meter_name_only() -> None:
    legacy = _response()
    legacy["data"]["grandfather_limits"] = {"trials": 200}
    assert SchemaValidator().validate_json(legacy, RESPONSE) != []
    legacy_effective = _response()
    legacy_effective["data"]["effective_limits"] = {"trials": 200}
    assert SchemaValidator().validate_json(legacy_effective, RESPONSE) != []


def test_response_forbids_null_effective_limits() -> None:
    bad = _response()
    bad["data"]["effective_limits"] = {"optimization_trials": None}
    assert SchemaValidator().validate_json(bad, RESPONSE) != []


@pytest.mark.parametrize("value", [-1, 0, 10])
def test_integer_limits_at_or_above_minus_one_are_accepted(value: int) -> None:
    body = _replace({"optimization_trials": value})
    assert SchemaValidator().validate_json(body, REQUEST) == []


@pytest.mark.parametrize("value", [-2, 10.5, -0.5, True, "5", None])
def test_fractional_negative_boolean_or_null_limits_are_refused(value: Any) -> None:
    body = _replace({"optimization_trials": value})
    assert SchemaValidator().validate_json(body, REQUEST) != []


@pytest.mark.parametrize(
    "expires",
    [
        "2027-01-01T00:00:00Z",
        "2027-01-01T00:00:00.1Z",
        "2027-01-01T00:00:00.123456Z",
        "2027-01-01T00:00:00.123456+05:30",
        None,
    ],
)
def test_expiry_up_to_six_fractional_digits_is_accepted(expires: str | None) -> None:
    body = _replace({"optimization_trials": 5}, expires)
    assert SchemaValidator().validate_json(body, REQUEST) == []
    response = _response()
    response["data"]["grandfather_expires_at"] = expires
    assert SchemaValidator().validate_json(response, RESPONSE) == []


@pytest.mark.parametrize(
    "expires",
    [
        "2027-01-01T00:00:00.1234567Z",
        "2027-01-01",
        "2027-01-01T00:00:00",
        "2027-01-01T00:00:00.123456",
    ],
)
def test_expiry_with_seven_digits_or_without_offset_is_refused(expires: str) -> None:
    body = _replace({"optimization_trials": 5}, expires)
    assert SchemaValidator().validate_json(body, REQUEST) != []
    response = _response()
    response["data"]["grandfather_expires_at"] = expires
    assert SchemaValidator().validate_json(response, RESPONSE) != []


def test_request_accepts_both_shapes() -> None:
    assert SchemaValidator().validate_json(
        _replace({"optimization_trials": -1, "api_calls": 10}, "2027-01-01T00:00:00Z"), REQUEST
    ) == []
    assert SchemaValidator().validate_json(
        {"expected_version": "v1", "clear": True}, REQUEST
    ) == []


def test_request_refuses_legacy_meter_name_and_extra_fields() -> None:
    assert SchemaValidator().validate_json(_replace({"trials": 5}), REQUEST) != []
    extra = _replace({"optimization_trials": 5})
    extra["enforcement_mode"] = "enforce"
    assert SchemaValidator().validate_json(extra, REQUEST) != []


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"grandfather_limits": {}, "grandfather_expires_at": None},
        {"expected_version": "v1", "clear": False},
        {"expected_version": "v1", "clear": True, "grandfather_limits": {}},
        {"expected_version": "v1", "grandfather_limits": {"made_up": 1}, "grandfather_expires_at": None},
    ],
)
def test_request_rejects_everything_else(body: dict) -> None:
    assert SchemaValidator().validate_json(body, REQUEST) != []



ERROR = "admin_quota_overrides_error_schema"
ERROR_FILE = SCHEMAS / "billing" / f"{ERROR}.json"
REQUEST_FILE = SCHEMAS / "billing" / f"{REQUEST}.json"
RESPONSE_FILE = SCHEMAS / "billing" / f"{RESPONSE}.json"
BODY_LEVEL_DETAIL_KEYS = {"_global"}


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _request_top_level_fields() -> set[str]:
    fields: set[str] = set()
    for branch in _load(REQUEST_FILE)["oneOf"]:
        fields |= set(branch["properties"])
    return fields


def _limit_meters() -> set[str]:
    return set(_load(RESPONSE_FILE)["definitions"]["QuotaOverrideLimits"]["properties"])


def _declared_detail_paths() -> set[str]:
    """Declared field paths a VALIDATION_ERROR may name: request fields, limit meters, body-level keys."""
    return (
        _request_top_level_fields()
        | {f"grandfather_limits.{meter}" for meter in _limit_meters()}
        | BODY_LEVEL_DETAIL_KEYS
    )


def _validation_body(details: dict) -> dict[str, Any]:
    body = _error_body("VALIDATION_ERROR")
    body["details"] = details
    return body


def test_validation_error_detail_keys_are_closed_to_declared_paths() -> None:
    validation = _load(ERROR_FILE)["definitions"]["ValidationError"]
    names = validation["properties"]["details"]["propertyNames"]
    assert set(names["enum"]) == _declared_detail_paths()
    assert SchemaValidator().validate_json(
        _validation_body({"submitted_key": ["x"]}), ERROR
    ) != []
    assert SchemaValidator().validate_json(
        _validation_body({"submitted_key": ["x"]}), f"{ERROR}#/definitions/ValidationError"
    ) != []


@pytest.mark.parametrize("path", sorted(_declared_detail_paths()))
def test_validation_error_accepts_each_declared_detail_path(path: str) -> None:
    body = _validation_body({path: ["Field is not valid"]})
    assert SchemaValidator().validate_json(body, ERROR) == []
    assert SchemaValidator().validate_json(body, f"{ERROR}#/definitions/ValidationError") == []


_ASCII_DATE_TIME_REFUSED = [
    "2027-01-01T00:00:00+00:60",
    "2027-01-01T00:00:00+24:00",
    "2027-13-01T00:00:00Z",
    "2027-01-01T24:00:00Z",
    "\uff12\uff10\uff12\uff17-01-01T00:00:00Z",
    "2027-01-01T00:00:00.1234567Z",
    "2027-01-01T00:00:60Z",
]
_ASCII_DATE_TIME_ACCEPTED = [
    "2027-01-01T00:00:00Z",
    "2027-01-01T23:59:59.123456+05:30",
    "2027-12-31T00:00:00-00:00",
]


@pytest.mark.parametrize("expires", _ASCII_DATE_TIME_REFUSED)
def test_expiry_pattern_refuses_out_of_range_or_non_ascii_values(expires: str) -> None:
    assert SchemaValidator().validate_json(_replace({"optimization_trials": 5}, expires), REQUEST) != []
    response = _response()
    response["data"]["grandfather_expires_at"] = expires
    assert SchemaValidator().validate_json(response, RESPONSE) != []


@pytest.mark.parametrize("expires", _ASCII_DATE_TIME_ACCEPTED)
def test_expiry_pattern_accepts_in_range_ascii_values(expires: str) -> None:
    assert SchemaValidator().validate_json(_replace({"optimization_trials": 5}, expires), REQUEST) == []
    response = _response()
    response["data"]["grandfather_expires_at"] = expires
    assert SchemaValidator().validate_json(response, RESPONSE) == []


def _expiry_patterns() -> dict[str, str]:
    """The expiry pattern as each schema declares it, read from the schema text itself."""
    request_expiry = _load(REQUEST_FILE)["oneOf"][0]["properties"]["grandfather_expires_at"]
    response_expiry = _load(RESPONSE_FILE)["properties"]["data"]["properties"]["grandfather_expires_at"]
    return {REQUEST: request_expiry["pattern"], RESPONSE: response_expiry["pattern"]}


@pytest.mark.parametrize("schema", [REQUEST, RESPONSE])
@pytest.mark.parametrize("expires", _ASCII_DATE_TIME_REFUSED)
def test_expiry_regex_itself_refuses_out_of_range_or_non_ascii_values(schema: str, expires: str) -> None:
    pattern = _expiry_patterns()[schema]
    assert "\\d" not in pattern
    assert re.search(pattern, expires) is None


@pytest.mark.parametrize("schema", [REQUEST, RESPONSE])
@pytest.mark.parametrize("expires", _ASCII_DATE_TIME_ACCEPTED)
def test_expiry_regex_itself_accepts_in_range_ascii_values(schema: str, expires: str) -> None:
    assert re.search(_expiry_patterns()[schema], expires) is not None


def test_error_definitions_are_all_reachable_from_the_root_one_of() -> None:
    root = _load(ERROR_FILE)
    referenced = set()
    for branch in root["oneOf"]:
        assert branch["$ref"].startswith("#/definitions/"), branch
        referenced.add(branch["$ref"].rsplit("/", 1)[1])
    assert referenced == set(root["definitions"])


def _code_definitions() -> dict[str, str]:
    """Map each error_code constant to the definition that pins it."""
    return {
        definition["properties"]["error_code"]["const"]: name
        for name, definition in _load(ERROR_FILE)["definitions"].items()
    }


def test_each_code_sample_validates_against_whole_error_file_and_declared_ref() -> None:
    definitions = _code_definitions()
    assert set(definitions) == ALL_CODES
    for code in ALL_CODES:
        body = _error_body(code)
        assert SchemaValidator().validate_json(body, ERROR) == [], f"root refused {code}"
        ref = f"{ERROR}#/definitions/{definitions[code]}"
        assert SchemaValidator().validate_json(body, ref) == [], f"declared ref refused {code}"
        root_matches = [
            name
            for name in definitions.values()
            if SchemaValidator().validate_json(body, f"{ERROR}#/definitions/{name}") == []
        ]
        assert root_matches == [definitions[code]], f"oneOf ambiguity for {code}"
