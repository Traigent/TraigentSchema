"""The experiment-run create operation declares a closed request body.

The server mints the run id: no id key is admitted at the top level or inside
experiment_data, and the 201 response declares its id as a uuid. Assertions
validate instances against the declared schemas rather than reading literals.
"""

from __future__ import annotations

import copy
import uuid

import pytest
from jsonschema import Draft7Validator, FormatChecker

from tests._schema_refs import load_json
from traigent_schema.utils import get_schemas_dir

PATH = "/api/v1/projects/{project_id}/experiment-runs"


def _post() -> dict:
    doc = load_json(get_schemas_dir() / "execution" / "execution_endpoints.json")
    return doc["paths"][PATH]["post"]


def _validator(schema: dict) -> Draft7Validator:
    return Draft7Validator(schema, format_checker=FormatChecker())


def _request() -> Draft7Validator:
    return _validator(_post()["requestBody"]["content"]["application/json"]["schema"])


def _response() -> Draft7Validator:
    return _validator(_post()["responses"]["201"]["content"]["application/json"]["schema"])


def _valid_body() -> dict:
    return {
        "experiment_id": "exp-1",
        "experiment_data": {
            "agent_id": "agent-1",
            "benchmark_id": "bench-1",
            "measures": ["accuracy"],
            "configurations": {"infrastructure": {}, "parameters": {"temperature": 0.2}},
        }
    }


def test_minimal_valid_body_passes() -> None:
    assert list(_request().iter_errors(_valid_body())) == []


def test_body_with_optional_fields_passes() -> None:
    body = _valid_body()
    body.update(
        {"name": "run", "description": "d", "metadata": {"k": 1}, "warm_start_from": None}
    )
    body["experiment_data"].update({"metadata": {"k": 1}, "warm_start_from": "exp-1"})
    assert list(_request().iter_errors(body)) == []


@pytest.mark.parametrize(
    "extra",
    [
        {"snapshot_g1_required": True},
        {"snapshot_g1_required": False},
        {"snapshot_g1_required": True, "snapshot_g1_deadline_days": 1},
        {"snapshot_g1_required": True, "snapshot_g1_deadline_days": 30},
        {"metadata_contract_version": 1},
    ],
    ids=["g1-true", "g1-false", "g1-deadline-min", "g1-deadline-max", "contract-version"],
)
def test_each_declared_top_level_field_validates(extra: dict) -> None:
    body = _valid_body()
    body.update(extra)
    assert list(_request().iter_errors(body)) == []


@pytest.mark.parametrize(
    "extra",
    [
        {"snapshot_g1_required": "yes"},
        {"snapshot_g1_deadline_days": 0},
        {"snapshot_g1_deadline_days": 31},
        {"snapshot_g1_deadline_days": True},
        {"snapshot_g1_deadline_days": "7"},
        {"metadata_contract_version": 2},
        {"snapshot_g1_deadline_days": 7},
        {"snapshot_g1_required": False, "snapshot_g1_deadline_days": 7},
    ],
    ids=[
        "g1-not-bool",
        "deadline-low",
        "deadline-high",
        "deadline-bool",
        "deadline-str",
        "version-2",
        "deadline-without-required",
        "deadline-with-required-false",
    ],
)
def test_declared_top_level_fields_keep_their_constraints(extra: dict) -> None:
    body = _valid_body()
    body.update(extra)
    assert list(_request().iter_errors(body))


def test_configurations_must_carry_infrastructure() -> None:
    body = _valid_body()
    del body["experiment_data"]["configurations"]["infrastructure"]
    assert list(_request().iter_errors(body))
    body["experiment_data"]["configurations"] = {}
    assert list(_request().iter_errors(body))


@pytest.mark.parametrize("value", [None, {}, [], "x", 0])
def test_named_limit_infrastructure_value_is_not_typed_only_its_presence_is_required(
    value: object,
) -> None:
    # The server checks only that the key exists, so a null (or any) value passes the schema.
    body = _valid_body()
    body["experiment_data"]["configurations"]["infrastructure"] = value
    assert not list(_request().iter_errors(body))


def test_benchmark_id_and_measures_keep_their_minimum_when_sent_in_experiment_data() -> None:
    body = _valid_body()
    body["experiment_data"]["measures"] = []
    assert list(_request().iter_errors(body))
    body = _valid_body()
    body["experiment_data"]["benchmark_id"] = ""
    assert list(_request().iter_errors(body))


def test_measures_items_are_strings_or_objects() -> None:
    body = _valid_body()
    body["experiment_data"]["measures"] = [42]
    assert list(_request().iter_errors(body))
    body["experiment_data"]["measures"] = ["acc", {"name": "x"}]
    assert list(_request().iter_errors(body)) == []


def test_named_limit_a_whole_number_float_deadline_passes_the_schema() -> None:
    """In the JSON data model 7.0 is the integer 7, so the schema accepts it; a server that decodes
    it to a float may still refuse it. Pinned so the limit is visible."""
    body = _valid_body()
    body["snapshot_g1_required"] = True
    body["snapshot_g1_deadline_days"] = 7.0
    assert list(_request().iter_errors(body)) == []


@pytest.mark.parametrize("key", ["agent_id", "benchmark_id", "measures"])
def test_named_limit_lifted_keys_are_not_required_by_the_schema(key: str) -> None:
    """The server lifts a missing agent_id, benchmark_id or measures from metadata, an alternative
    this schema cannot state without a combinator; the description says so. Pinned so the limit is
    visible: a body that omits the key passes the schema and is decided by the server."""
    body = _valid_body()
    del body["experiment_data"][key]
    assert list(_request().iter_errors(body)) == []


def test_top_level_properties_are_exactly_the_declared_set() -> None:
    props = _post()["requestBody"]["content"]["application/json"]["schema"]["properties"]
    assert set(props) == {
        "experiment_id",
        "experiment_data",
        "metadata",
        "name",
        "description",
        "warm_start_from",
        "snapshot_g1_required",
        "snapshot_g1_deadline_days",
        "metadata_contract_version",
    }
    assert not {"id", "run_id"} & set(props)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.__setitem__("id", str(uuid.uuid4())),
        lambda b: b.__setitem__("run_id", str(uuid.uuid4())),
        lambda b: b["experiment_data"].__setitem__("id", str(uuid.uuid4())),
        lambda b: b["experiment_data"].__setitem__("run_id", str(uuid.uuid4())),
    ],
    ids=["top-id", "top-run_id", "experiment_data-id", "experiment_data-run_id"],
)
def test_each_id_placement_is_rejected(mutate) -> None:
    body = copy.deepcopy(_valid_body())
    mutate(body)
    assert list(_request().iter_errors(body)), "an id key must be refused"


def test_unknown_top_level_key_is_rejected() -> None:
    body = _valid_body()
    body["unexpected"] = 1
    assert list(_request().iter_errors(body))


def test_unknown_experiment_data_key_is_rejected() -> None:
    body = _valid_body()
    body["experiment_data"]["unexpected"] = 1
    assert list(_request().iter_errors(body))


def test_201_body_with_uuid_id_passes() -> None:
    body = {"id": str(uuid.uuid4()), "status": "pending", "created_at": None}
    assert list(_response().iter_errors(body)) == []


def test_201_body_with_non_uuid_id_fails() -> None:
    body = {"id": "run_1700000000_1_exp", "status": "pending"}
    assert list(_response().iter_errors(body)), "non-uuid id must fail format checking"
    # Control: without format checking the same instance passes, so the failure
    # above comes from the declared uuid format.
    schema = _post()["responses"]["201"]["content"]["application/json"]["schema"]
    assert list(Draft7Validator(schema).iter_errors(body)) == []
