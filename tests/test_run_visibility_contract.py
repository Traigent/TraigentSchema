"""Contract of the hidden state of runs and experiments."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator

from traigent_schema.utils import get_schemas_dir

# The whole vocabulary of the hidden and erased states. No answer names a person.
_STATE_NAMES = {"hidden", "hidden_at", "hidden_count", "include_hidden", "content_erased_at"}

_PROJECT = "/api/v1/projects/{project_id}"
_RUNS = f"{_PROJECT}/experiment-runs"
_RUN = f"{_RUNS}/{{experiment_run_ref}}"
_EXPERIMENTS = "/api/v1beta/projects/{project_id}/experiments"
_EXPERIMENT = f"{_EXPERIMENTS}/{{experiment_id}}"
_HIDEABLE_LISTS = (
    _RUNS,
    _EXPERIMENTS,
    f"{_PROJECT}/experiment-groups/{{group_ref}}/configuration-runs",
    f"{_PROJECT}/experiment-groups/{{group_ref}}/experiments",
)


def _load(relative_path: str) -> dict[str, Any]:
    return json.loads((Path(get_schemas_dir()) / relative_path).read_text(encoding="utf-8"))


def _paths() -> dict[str, Any]:
    return _load("execution/execution_endpoints.json")["paths"]


def _property_names(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        yield from node.get("properties", {})
        for value in node.values():
            yield from _property_names(value)
    elif isinstance(node, list):
        for value in node:
            yield from _property_names(value)


def test_the_state_names_no_person() -> None:
    documents = sorted(Path(get_schemas_dir()).rglob("*.json"))
    assert documents
    named = {
        name
        for path in documents
        for name in _property_names(json.loads(path.read_text(encoding="utf-8")))
        if name.startswith(("hidden", "content_erased"))
    }
    assert named <= _STATE_NAMES


@pytest.mark.parametrize("path", _HIDEABLE_LISTS)
def test_lists_take_include_hidden_off_by_default(path: str) -> None:
    parameters = {p["name"]: p for p in _paths()[path]["get"]["parameters"]}
    include = parameters["include_hidden"]
    assert (include["in"], include["required"]) == ("query", False)
    visibility = _load("execution/run_visibility_schema.json")["definitions"]
    assert visibility["IncludeHidden"]["default"] is False


@pytest.mark.parametrize("path", (_RUN, _EXPERIMENT))
def test_updates_take_hidden_alone(path: str) -> None:
    body = _paths()[path]["patch"]["requestBody"]["content"]["application/json"]["schema"]
    assert body["oneOf"][1] == {"$ref": "./run_visibility_schema.json#/definitions/VisibilityRequest"}
    request = Draft7Validator(
        _load("execution/run_visibility_schema.json")["definitions"]["VisibilityRequest"]
    )
    assert request.is_valid({"hidden": True})
    assert request.is_valid({"hidden": False})
    for refused in ({}, {"hidden": "true"}, {"hidden": True, "status": "COMPLETED"}):
        assert not request.is_valid(refused), refused


def test_hiding_a_going_experiment_has_one_closed_code() -> None:
    conflict = _paths()[_EXPERIMENT]["patch"]["responses"]["409"]
    code = conflict["content"]["application/json"]["schema"]["allOf"][1]
    assert code["required"] == ["error_code"]
    assert code["properties"]["error_code"] == {
        "$ref": "./run_visibility_schema.json#/definitions/RunNotFinishedCode"
    }
    definitions = _load("execution/run_visibility_schema.json")["definitions"]
    assert definitions["RunNotFinishedCode"]["const"] == "RUN_NOT_FINISHED"
    assert "RUN_NOT_FINISHED" in _paths()[_RUN]["patch"]["responses"]["409"]["description"]


@pytest.mark.parametrize(
    ("relative_path", "pointer", "names"),
    (
        (
            "evaluation/experiment_run_list_response_schema.json",
            ("definitions", "ExperimentRunRow"),
            ("hidden", "hidden_at", "content_state", "content_erased_at"),
        ),
        (
            "execution/experiment_run_record_response_schema.json",
            (),
            ("hidden", "hidden_at", "content_state", "content_erased_at"),
        ),
        (
            "execution/experiment_list_response_schema.json",
            ("definitions", "ExperimentListItem"),
            ("hidden", "hidden_at"),
        ),
        (
            "evaluation/experiment_schema.json",
            ("definitions", "ExperimentListRunSummary"),
            ("hidden", "content_state"),
        ),
        (
            "execution/experiment_group_schema.json",
            ("definitions", "ExperimentGroupSourceExperiment"),
            ("hidden", "hidden_at"),
        ),
        (
            "execution/experiment_group_schema.json",
            ("definitions", "GroupedConfigurationRun"),
            ("hidden", "content_state", "content_erased_at"),
        ),
        (
            "execution/run_results_response_schema.json",
            (),
            ("content_state", "content_erased_at"),
        ),
    ),
)
def test_answers_declare_the_state(
    relative_path: str, pointer: tuple[str, ...], names: tuple[str, ...]
) -> None:
    node = _load(relative_path)
    for part in pointer:
        node = node[part]
    assert set(names) <= set(node["properties"])


def _definition(name: str) -> Draft7Validator:
    return Draft7Validator(_load("execution/run_visibility_schema.json")["definitions"][name])


@pytest.mark.parametrize(
    ("pair", "body", "valid"),
    (
        ("HiddenPair", {"hidden": False, "hidden_at": None}, True),
        ("HiddenPair", {"hidden": True, "hidden_at": "2026-01-01T00:00:00Z"}, True),
        ("HiddenPair", {"hidden": True, "hidden_at": None}, False),
        ("HiddenPair", {"hidden": False, "hidden_at": "2026-01-01T00:00:00Z"}, False),
        ("ContentPair", {"content_state": "present", "content_erased_at": None}, True),
        ("ContentPair", {"content_state": "erased", "content_erased_at": "2026-01-01T00:00:00Z"}, True),
        ("ContentPair", {"content_state": "erased", "content_erased_at": None}, False),
        ("ContentPair", {"content_state": "present", "content_erased_at": "2026-01-01T00:00:00Z"}, False),
    ),
)
def test_a_state_and_its_time_agree(pair: str, body: dict[str, Any], valid: bool) -> None:
    assert _definition(pair).is_valid(body) is valid


@pytest.mark.parametrize(
    ("relative_path", "pointer", "names"),
    (
        (
            "evaluation/experiment_run_list_response_schema.json",
            ("definitions", "ExperimentRunRow"),
            ("hidden", "hidden_at", "content_state", "content_erased_at"),
        ),
        ("evaluation/experiment_run_list_response_schema.json", (), ("hidden_count",)),
        (
            "execution/experiment_run_record_response_schema.json",
            (),
            ("hidden", "hidden_at", "content_state", "content_erased_at"),
        ),
        (
            "execution/experiment_list_response_schema.json",
            ("definitions", "ExperimentListItem"),
            ("hidden", "hidden_at"),
        ),
        (
            "execution/experiment_group_schema.json",
            ("definitions", "ExperimentGroupSourceExperiment"),
            ("hidden", "hidden_at"),
        ),
        (
            "execution/experiment_group_schema.json",
            ("definitions", "GroupedConfigurationRun"),
            ("hidden", "content_state", "content_erased_at"),
        ),
        (
            "execution/run_results_response_schema.json",
            (),
            ("content_state", "content_erased_at"),
        ),
        (
            "datasets/dataset_experiment_run_list_response_schema.json",
            ("definitions", "DatasetExperimentRun"),
            ("hidden",),
        ),
    ),
)
def test_answers_always_carry_the_state(
    relative_path: str, pointer: tuple[str, ...], names: tuple[str, ...]
) -> None:
    node = _load(relative_path)
    for part in pointer:
        node = node[part]
    assert set(names) <= set(node["required"])


def test_a_refused_run_update_states_its_code() -> None:
    conflict = _paths()[_RUN]["patch"]["responses"]["409"]
    code = conflict["content"]["application/json"]["schema"]["allOf"][1]
    assert code["required"] == ["error_code"]
    assert code["properties"]["error_code"]["enum"] == [
        "INVALID_STATUS_TRANSITION",
        "RUN_NOT_FINISHED",
    ]
