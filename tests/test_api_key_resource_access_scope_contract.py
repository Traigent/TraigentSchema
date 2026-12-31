# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""The API key record carries a closed per-type map of what the key can reach, or null."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator

from traigent_schema.utils import get_schemas_dir

MAP = dict.fromkeys(("agent", "benchmark", "experiment", "measure"), "granted")


def _schema() -> dict:
    path = get_schemas_dir() / "auth" / "api_key_detail_schema.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _errors(value: object) -> list:
    return list(Draft7Validator(_schema()["properties"]["resource_access_scope"]).iter_errors(value))


@pytest.mark.parametrize("value", [MAP, {**MAP, "agent": "project"}, None])
def test_the_served_map_or_null_is_accepted(value: object) -> None:
    assert _errors(value) == []


@pytest.mark.parametrize(
    "value",
    [{}, {**MAP, "dataset": "project"}, {**MAP, "agent": "all"}, {"agent": "granted"}],
    ids=["empty", "extra-type", "unknown-value", "incomplete"],
)
def test_any_other_map_is_rejected(value: object) -> None:
    assert _errors(value)


def test_the_record_always_carries_it() -> None:
    assert "resource_access_scope" in _schema()["required"]


def _request_errors(value: object) -> list:
    path = get_schemas_dir() / "auth" / "api_key_create_request_schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    body = {"key_name": "automation", "resource_access_scope": value}
    return list(Draft7Validator(schema).iter_errors(body))


@pytest.mark.parametrize("value", [{"agent": "granted"}, MAP, {}])
def test_a_create_request_may_ask_for_granted_access(value: object) -> None:
    assert _request_errors(value) == []


@pytest.mark.parametrize(
    "value",
    [{"agent": "project"}, {"dataset": "granted"}, ["agent"], None],
    ids=["project-value", "unknown-type", "list", "null"],
)
def test_a_create_request_refuses_any_other_scope(value: object) -> None:
    assert _request_errors(value)
