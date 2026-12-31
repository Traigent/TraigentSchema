# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Run parameter insights accept the advisory ranking of parameter values, and only its fields."""

from __future__ import annotations

import pytest

from traigent_schema import SchemaValidator

ENTRY = {"parameter": "model", "value": "a-model", "suspicion": "high", "rank": 1}
PAYLOAD = {
    "run_id": "run-1",
    "target_measure": "accuracy",
    "min_trials": 3,
    "drivers": [],
    "interactions": [],
    "warnings": [],
}


def _errors(payload: dict) -> list:
    return SchemaValidator(contract="backend").validate_json(
        payload, "run_parameter_insights_schema"
    )


@pytest.mark.parametrize("value", ["text", 0.5, True, None], ids=["text", "number", "bool", "null"])
def test_the_ranking_accepts_each_served_value_type(value: object) -> None:
    assert _errors({**PAYLOAD, "knob_suspiciousness": [{**ENTRY, "value": value}]}) == []


def test_the_ranking_is_optional() -> None:
    assert _errors(PAYLOAD) == []


@pytest.mark.parametrize(
    "entries",
    [
        [{**ENTRY, "not_a_field": 1}],
        [{**ENTRY, "suspicion": "certain"}],
        [{**ENTRY, "value": ["a list"]}],
        [ENTRY] * 6,
    ],
    ids=["invented-field", "unknown-label", "list-value", "more-than-five"],
)
def test_the_ranking_rejects_what_is_not_served(entries: list) -> None:
    assert _errors({**PAYLOAD, "knob_suspiciousness": entries})
