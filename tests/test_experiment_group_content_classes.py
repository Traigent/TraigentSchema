"""Content-class tags and response bounds of the experiment-group contract.

Two properties are pinned:

1. A bound on a response property never undercuts the bound of the contract
   that produces the value, otherwise valid data would fail validation.
2. Every tagged request and response property keeps its intended content class.
"""

from __future__ import annotations

import json
from typing import Any

from traigent_schema.utils import get_schemas_dir

GROUP = "execution/experiment_group_schema.json"
RUN = "evaluation/experiment_run_schema.json"

# Definitions that carry request bodies; every other definition is a response
# (or shared) shape.
REQUEST_DEFINITIONS = {
    "ColumnPredicate",
    "GroupedConfigurationRunQueryRequest",
    "ExperimentGroupSearchRequest",
    "GroupConfigurationRunQuery",
}

# Documented producer bound for a stored experiment name: backend storage bound 512.
STORED_NAME_BOUND = 512


def _load(relative: str) -> dict[str, Any]:
    with (get_schemas_dir() / relative).open(encoding="utf-8") as handle:
        return json.load(handle)


def _walk(node: Any, pointer: str = "#"):
    if isinstance(node, dict):
        yield pointer, node
        for key, value in node.items():
            escaped = key.replace("~", "~0").replace("/", "~1")
            yield from _walk(value, f"{pointer}/{escaped}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk(value, f"{pointer}/{index}")


def _is_response(pointer: str) -> bool:
    parts = pointer.split("/")
    return not (len(parts) > 2 and parts[1] == "definitions" and parts[2] in REQUEST_DEFINITIONS)


def _producer_name_bound() -> int:
    return _load(RUN)["properties"]["name"]["maxLength"]


def _response_min_bounds() -> dict[str, int | None]:
    """Minimum maxLength per response pointer; None means no cap is allowed."""
    experiment_name_bound = max(STORED_NAME_BOUND, _producer_name_bound())
    return {
        # Projections of a stored experiment name.
        "#/definitions/ExperimentGroupSourceExperiment/properties/name": experiment_name_bound,
        "#/definitions/GroupedConfigurationRunProvenance/properties/experiment_name": experiment_name_bound,  # noqa: E501
        # Pre-existing response caps of the base contract, pinned as they are.
        "#/definitions/OpaqueExperimentGroupId": 128,
        "#/definitions/CanonicalDatasetId/oneOf/0": 255,
        "#/definitions/OpaqueCursor": 512,
        "#/definitions/ExperimentGroupOverview/properties/agent_id": 255,
        "#/definitions/ExperimentGroupOverview/properties/agent_name": 255,
        "#/definitions/ExperimentGroupOverview/properties/dataset_label": 255,
        "#/definitions/ColumnKey": 128,
        "#/definitions/GroupedConfigurationRunErrorState/properties/error_code": 128,
        "#/definitions/GroupedConfigurationRunProvenance/properties/agent_id": 255,
        "#/definitions/ExperimentGroupListResponse/properties/message": 240,
        "#/definitions/GroupedConfigurationRunListResponse/properties/message": 240,
        "#/definitions/GroupedConfigurationRunQueryResponse/properties/message": 240,
        "#/definitions/GroupPageBlock/properties/next_cursor": 4096,
    }


def test_response_max_lengths_cover_the_producer_bound() -> None:
    expected = _response_min_bounds()
    found = {
        pointer: node["maxLength"]
        for pointer, node in _walk(_load(GROUP))
        if "maxLength" in node and _is_response(pointer)
    }
    unexpected = sorted(set(found) - set(expected))
    assert not unexpected, f"response maxLength without a stated producer bound: {unexpected}"
    too_tight = {
        pointer: (found[pointer], bound)
        for pointer, bound in expected.items()
        if pointer in found and bound is not None and found[pointer] < bound
    }
    assert not too_tight, (
        f"response maxLength below the producer bound (ours, producer): {too_tight}"
    )


def test_run_ids_are_unbounded_like_their_producer() -> None:
    schema = _load(GROUP)
    for pointer in (
        "#/definitions/ExperimentGroupOverview/properties/run_id",
        "#/definitions/GroupedConfigurationRun/properties/experiment_run_id",
        "#/definitions/GroupedConfigurationRun/properties/run_name",
    ):
        node = _resolve(schema, pointer)
        assert "maxLength" not in node, pointer


def _resolve(schema: dict[str, Any], pointer: str) -> Any:
    node: Any = schema
    for part in pointer.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[int(part)] if isinstance(node, list) else node[part]
    return node


CUSTOMER_CONTENT = "customer_content"
CUSTOMER_IDENTIFIER = "customer_identifier"

PINNED_CLASSES = {
    # responses
    "#/definitions/CanonicalDatasetId/oneOf/0": CUSTOMER_IDENTIFIER,
    "#/definitions/ExperimentGroupOverview/properties/agent_id": CUSTOMER_IDENTIFIER,
    "#/definitions/ExperimentGroupOverview/properties/agent_name": CUSTOMER_CONTENT,
    "#/definitions/ExperimentGroupOverview/properties/dataset_label": CUSTOMER_CONTENT,
    "#/definitions/ExperimentGroupOverview/properties/run_id": CUSTOMER_IDENTIFIER,
    "#/definitions/ExperimentGroupSourceExperiment/properties/name": CUSTOMER_CONTENT,
    "#/definitions/ColumnKey": CUSTOMER_IDENTIFIER,
    "#/definitions/GroupedConfigurationRunProvenance/properties/agent_id": CUSTOMER_IDENTIFIER,
    "#/definitions/GroupedConfigurationRunProvenance/properties/experiment_name": CUSTOMER_CONTENT,
    "#/definitions/GroupedConfigurationRun/properties/experiment_run_id": CUSTOMER_IDENTIFIER,
    "#/definitions/GroupedConfigurationRun/properties/run_label": CUSTOMER_CONTENT,
    "#/definitions/GroupedConfigurationRun/properties/run_name": CUSTOMER_CONTENT,
    "#/definitions/GroupedConfigurationRun/properties/configuration": CUSTOMER_CONTENT,
    "#/definitions/GroupedConfigurationRun/properties/parameters": CUSTOMER_CONTENT,
    # requests (scalar predicate value and array item listed separately)
    "#/definitions/ColumnPredicate/properties/value/oneOf/0": CUSTOMER_CONTENT,
    "#/definitions/ColumnPredicate/properties/value/oneOf/1/items": CUSTOMER_CONTENT,
    "#/definitions/ColumnPredicate/oneOf/0/properties/value": CUSTOMER_CONTENT,
    "#/definitions/ColumnPredicate/oneOf/1/properties/value/items": CUSTOMER_CONTENT,
    "#/definitions/GroupedConfigurationRunQueryRequest/properties/source_experiment_run_ids/items": CUSTOMER_IDENTIFIER,  # noqa: E501
    "#/definitions/ExperimentGroupSearchRequest/properties/search": CUSTOMER_CONTENT,
    "#/definitions/ExperimentGroupSearchRequest/properties/agent_id": CUSTOMER_IDENTIFIER,
    "#/definitions/ExperimentGroupSearchRequest/properties/dataset_id": CUSTOMER_IDENTIFIER,
    "#/definitions/GroupConfigurationRunQuery/properties/source_experiment_run_ids/items": CUSTOMER_IDENTIFIER,  # noqa: E501
    "#/definitions/GroupConfigurationRunQuery/properties/predicates": CUSTOMER_CONTENT,
}


def test_tagged_properties_keep_their_intended_class() -> None:
    schema = _load(GROUP)
    actual = {
        pointer: node["x-content-class"]
        for pointer, node in _walk(schema)
        if "x-content-class" in node
    }
    assert actual == PINNED_CLASSES
