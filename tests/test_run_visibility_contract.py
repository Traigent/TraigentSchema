"""Contract of the hidden state of runs and experiments."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft7Validator

from traigent_schema.utils import get_schemas_dir

# Who hid or erased stays in the server's records; no answer names that person.
_ACTOR_FIELDS = {"hidden_by", "content_erased_by"}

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


def _keys_and_values(node: Any) -> Iterator[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _keys_and_values(value)
    elif isinstance(node, list):
        for value in node:
            yield from _keys_and_values(value)
    elif isinstance(node, str):
        yield node


def test_no_contract_names_who_hid_or_erased() -> None:
    documents = sorted(Path(get_schemas_dir()).rglob("*.json"))
    assert documents
    named = [
        path.name
        for path in documents
        if _ACTOR_FIELDS & set(_keys_and_values(json.loads(path.read_text(encoding="utf-8"))))
    ]
    assert named == []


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
