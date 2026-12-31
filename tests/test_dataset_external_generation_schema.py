"""The dataset permission to send data to an outside AI provider is a declared field."""

import json
from pathlib import Path

import pytest

from traigent_schema import SchemaValidator

_DATASETS = Path(__file__).resolve().parents[1] / "traigent_schema" / "schemas" / "datasets"
_PATH = "/api/v1/projects/p-1/datasets/ds-1"


def _load(name: str) -> dict:
    return json.loads((_DATASETS / name).read_text(encoding="utf-8"))


def _update_errors(payload: dict) -> list:
    return SchemaValidator(contract="backend").validate_request(_PATH, "PATCH", payload)


@pytest.mark.parametrize(
    "name",
    [
        "dataset_schema.json",
        "dataset_create_request_schema.json",
        "dataset_update_request_schema.json",
    ],
)
def test_external_generation_allowed_is_boolean_or_null(name: str) -> None:
    field = _load(name)["properties"]["external_generation_allowed"]

    assert field["type"] == ["boolean", "null"]
    assert field["description"]


@pytest.mark.parametrize("value", [True, False, None])
def test_an_update_may_carry_only_the_permission(value) -> None:
    assert _update_errors({"external_generation_allowed": value}) == []


@pytest.mark.parametrize("payload", [{}, {"external_generation_allowed": "true"}])
def test_an_empty_or_mistyped_update_is_refused(payload: dict) -> None:
    assert _update_errors(payload)
