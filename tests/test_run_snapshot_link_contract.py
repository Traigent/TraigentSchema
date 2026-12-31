# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Run snapshot links: which snapshot IDs belong to a run."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
PATH = "/api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/snapshot-links"
ENDPOINTS = json.loads((S / "execution/run_snapshot_link_endpoints.json").read_text("utf-8"))
SCHEMA = json.loads((S / "execution/run_snapshot_link_schema.json").read_text("utf-8"))
PROBLEMS = json.loads((S / "execution/run_snapshot_link_problem_schema.json").read_text("utf-8"))
RUN_ID = "0b0c8f9e-2a3d-4c5e-8f10-112233445566"
RUN_REF = "experiment_run_" + "a1" * 16
DIGEST = "sha256:" + "a1" * 32
REASONS = [
    "AGENT_SOURCE_UNAVAILABLE",
    "AGENT_STATE_UNAVAILABLE",
    "PROMPTS_NOT_CAPTURED",
    "TOOLS_NOT_CAPTURED",
    "DATASET_NOT_CAPTURED",
    "EVALUATOR_NOT_CAPTURED",
    "CONFIG_SPACE_NOT_CAPTURED",
    "TRIALS_NOT_CAPTURED",
    "SETTINGS_NOT_CAPTURED",
    "NO_LOCKFILE",
    "NO_SEED",
    "GIT_UNAVAILABLE",
    "UNCOMMITTED_CODE_NOT_CAPTURED",
    "UNTRACKED_FILES_NOT_CAPTURED",
    "SECRET_DETECTED",
    "INPUT_CHANGED_DURING_RUN",
]
START = {"phase": "start", "snapshot_id": DIGEST, "status": "complete", "reasons": []}
END = {"phase": "end", "snapshot_id": DIGEST, "status": "partial", "reasons": ["NO_SEED"]}
RECORDED_AT = "2026-12-24T00:00:00Z"
READ = {
    "success": True,
    "message": "Run snapshot links",
    "data": {
        "experiment_run_ref": RUN_REF,
        "start": {**START, "parent_run_ref": None, "recorded_at": RECORDED_AT},
        "end": {**END, "recorded_at": RECORDED_AT},
    },
}


def _validator(definition: str) -> Draft7Validator:
    return Draft7Validator(
        {"$ref": f"#/definitions/{definition}", "definitions": SCHEMA["definitions"]}
    )


def _request_ok(body: object) -> bool:
    return _validator("RunSnapshotLinkV1").is_valid(body)


@pytest.mark.parametrize(
    "body",
    [
        START,
        END,
        {**START, "parent_run_ref": None},
        {**START, "parent_run_ref": RUN_REF},
        {**END, "reasons": REASONS},
    ],
)
def test_valid_requests(body):
    assert _request_ok(body)


@pytest.mark.parametrize(
    "body",
    [
        {**START, "storage_path": "x"},
        {**START, "snapshot_id": "a1" * 32},
        {**START, "snapshot_id": "sha256:" + "A1" * 32},
        {**START, "snapshot_id": "sha256:" + "a" * 63},
        {**START, "snapshot_id": DIGEST + "\n"},
        {**START, "reasons": ["NO_SEED"]},
        {**END, "reasons": []},
        {**END, "reasons": ["SOMETHING_ELSE"]},
        {**END, "reasons": ["NO_SEED", "NO_SEED"]},
        {**END, "parent_run_ref": RUN_REF},
        {**END, "parent_run_ref": None},
        {**START, "parent_run_ref": "my run"},
        {**START, "parent_run_ref": RUN_ID},
        {**START, "parent_run_ref": RUN_REF + "\n"},
        {**START, "parent_run_id": RUN_REF},
        {**START, "phase": "middle"},
        {**START, "status": "failed"},
        {k: v for k, v in START.items() if k != "reasons"},
        {k: v for k, v in START.items() if k != "phase"},
    ],
)
def test_invalid_requests(body):
    assert not _request_ok(body)


def test_reason_codes_are_exactly_the_closed_list():
    assert SCHEMA["definitions"]["SnapshotReason"]["enum"] == REASONS


@pytest.mark.parametrize(
    "data",
    [
        READ["data"],
        {"experiment_run_ref": RUN_REF, "start": None, "end": None},
    ],
)
def test_valid_read(data):
    assert _validator("RunSnapshotLinksResponseV1").is_valid({**READ, "data": data})


@pytest.mark.parametrize(
    "data",
    [
        {"experiment_run_ref": RUN_REF, "start": None},
        {"experiment_run_ref": RUN_REF, "start": None, "end": None, "count": 0},
        {"run_id": RUN_ID, "start": None, "end": None},
        {"experiment_run_ref": RUN_ID, "start": None, "end": None},
        {**READ["data"], "start": READ["data"]["end"]},
        {**READ["data"], "start": {**START, "parent_run_ref": None}},
        {**READ["data"], "end": {**READ["data"]["end"], "reasons": []}},
        {**READ["data"], "end": {**READ["data"]["end"], "parent_run_ref": None}},
    ],
)
def test_invalid_read(data):
    assert not _validator("RunSnapshotLinksResponseV1").is_valid({**READ, "data": data})


def test_one_address_with_a_write_and_a_read_and_unique_operation_ids():
    assert list(ENDPOINTS["paths"]) == [PATH]
    assert {m: op["operationId"] for m, op in ENDPOINTS["paths"][PATH].items()} == {
        "post": "experiment_run.record_run_snapshot_link",
        "get": "experiment_run.get_run_snapshot_links",
    }
    for op in ENDPOINTS["paths"][PATH].values():
        assert [p["in"] for p in op["parameters"]] == ["path", "path"]
        assert "not proof of what ran" in op["description"]
    known = SchemaValidator(contract="backend")._known_endpoints
    assert {f"POST:{PATH}", f"GET:{PATH}"} <= set(known)


def test_run_parameter_refuses_other_spellings():
    schema = ENDPOINTS["paths"][PATH]["get"]["parameters"][1]["schema"]
    param = Draft7Validator(schema)
    assert param.is_valid(RUN_ID)
    assert param.is_valid("experiment_run_" + "a1" * 16)
    assert not param.is_valid(RUN_ID + "\n")
    assert not param.is_valid("12345")


@pytest.mark.parametrize("name", sorted(PROBLEMS["definitions"]))
def test_problems_are_fixed_documents(name):
    props = PROBLEMS["definitions"][name]["properties"]
    body = {key: value["const"] for key, value in props.items()}
    assert body["problem_id"] == hashlib.sha256(body["type"].encode()).hexdigest()[:32]
    validator = Draft7Validator(
        {"$ref": f"#/definitions/{name}", "definitions": PROBLEMS["definitions"]}
    )
    assert validator.is_valid(body)
    assert not validator.is_valid({**body, "detail": "client value"})
    assert not validator.is_valid({**body, "field": "x"})


def test_the_documents_are_content_class_lint_roots():
    script = Path(__file__).resolve().parents[1] / "scripts" / "content_class_lint.py"
    spec = importlib.util.spec_from_file_location("content_class_lint_snapshot", script)
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    for rel in (
        "execution/run_snapshot_link_schema.json",
        "execution/run_snapshot_link_problem_schema.json",
    ):
        assert rel in module.EXTRA_ROOT_FILES


def _link(phase: str, **changes: object) -> dict:
    return {**READ["data"][phase], **changes}


def test_a_complete_recorded_link_with_reasons_is_refused():
    for phase, definition in (
        ("start", "RecordedStartSnapshotLink"),
        ("end", "RecordedEndSnapshotLink"),
    ):
        validator = _validator(definition)
        complete = _link(phase, status="complete", reasons=[])
        assert validator.is_valid(complete)
        assert not validator.is_valid({**complete, "reasons": ["NO_SEED"]})
        assert not validator.is_valid({**complete, "file_name": "x"})


@pytest.mark.parametrize(
    "value",
    ["yesterday at noon", "", RECORDED_AT + "\n", RECORDED_AT + " by Alice", "2026-13-01T00:00:00Z"],
)
def test_free_text_in_recorded_at_is_refused_without_a_format_checker(value):
    validator = _validator("RecordedEndSnapshotLink")
    assert not validator.is_valid(_link("end", recorded_at=value))


@pytest.mark.parametrize("value", [RECORDED_AT, "2026-12-24T00:00:00.123456+00:00"])
def test_served_timestamp_forms_are_accepted(value):
    assert _validator("RecordedEndSnapshotLink").is_valid(_link("end", recorded_at=value))


def test_each_operation_points_at_its_request_response_and_problem_schemas():
    base = "./run_snapshot_link_schema.json#/definitions/"
    problem = "./run_snapshot_link_problem_schema.json#/definitions/"
    names = {
        "400": "BadRequestProblem",
        "401": "UnauthenticatedProblem",
        "403": "ForbiddenProblem",
        "404": "NotFoundProblem",
        "409": "ConflictProblem",
        "429": "RateLimitedProblem",
        "500": "InternalErrorProblem",
        "503": "ServiceUnavailableProblem",
    }
    operations = ENDPOINTS["paths"][PATH]
    body = operations["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert body == {"$ref": base + "RunSnapshotLinkV1"}
    assert "requestBody" not in operations["get"]
    for method, operation in operations.items():
        responses = operation["responses"]
        assert set(responses) == {"200", *names} - ({"409"} if method == "get" else set())
        assert responses["200"]["content"]["application/json"]["schema"] == {
            "$ref": base + "RunSnapshotLinksResponseV1"
        }
        for status in set(responses) - {"200"}:
            assert responses[status]["content"] == {
                "application/problem+json": {"schema": {"$ref": problem + names[status]}}
            }


def test_descriptions_state_the_write_and_visibility_rules():
    operations = ENDPOINTS["paths"][PATH]
    write = operations["post"]["description"]
    for text in (
        "Append-only",
        "Sending the same body again succeeds and changes nothing",
        "compared as a set",
        "A different body for an already recorded phase is a conflict (409)",
    ):
        assert text in write
    for operation in operations.values():
        description = operation["description"]
        assert "decided before any run lookup" in description
        assert "Every run-level unknown or not-visible outcome is the same 404" in description
