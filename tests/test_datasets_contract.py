"""Datasets contract: evaluation_set_id typo + missing routes (#124), create-request
admits the portal's client fields (#135/#123), score/confidence 0-1 unit (#139)."""
import json

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import SCHEMA_ID_BASE, build_registry
from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

D = get_schemas_dir() / "datasets"


def _load(name):
    with open(D / name, encoding="utf-8") as fh:
        return json.load(fh)


def test_evaluation_set_id_typo_fixed():
    text = (D / "evaluation_set_schema.json").read_text(encoding="utf-8")
    assert "evaluation set_id" not in text
    file_def = _load("evaluation_set_schema.json")["definitions"]["EvaluationSetFile"]
    assert "evaluation_set_id" in file_def["properties"]


def test_score_confidence_are_ratio_0_1():
    example = _load("evaluation_set_schema.json")["definitions"]["EvaluationSetExample"]

    score_prop = example["properties"]["score"]
    assert score_prop["maximum"] == 1, "score should be a 0-1 ratio, not 0-100"
    assert score_prop["minimum"] == 0
    assert "percentage" not in score_prop["description"].lower()

    # #314: confidence is now the canonical numeric Confidence common type,
    # $ref'd (via allOf) rather than inlined — resolve it to check the bounds.
    confidence_prop = example["properties"]["confidence"]
    assert confidence_prop["allOf"][0]["$ref"] == (
        "../common_types_schema.json#/definitions/Confidence"
    )
    confidence_def = get_schemas_dir().joinpath("common_types_schema.json")
    with open(confidence_def, encoding="utf-8") as fh:
        common_types = json.load(fh)
    resolved_confidence = common_types["definitions"]["Confidence"]
    assert resolved_confidence["maximum"] == 1, "confidence should be a 0-1 ratio, not 0-100"
    assert resolved_confidence["minimum"] == 0
    assert "percentage" not in confidence_prop["description"].lower()


def test_dataset_create_request_admits_client_fields_and_omits_server_fields():
    create = _load("dataset_create_request_schema.json")
    for client_field in ("model_parameters", "processing_functions", "draft_id"):
        assert client_field in create["properties"], client_field
    for server_field in ("id", "examples_count", "created_at", "updated_at"):
        assert server_field not in create["properties"], server_field
    assert set(create["required"]) == {"name", "type", "label"}
    assert create["additionalProperties"] is True


def test_create_route_accepts_portal_body():
    v = SchemaValidator(contract="backend")
    assert v._endpoint_schemas["POST:/api/v1/projects/{project_id}/datasets"] == "dataset_create_request_schema"
    body = {
        "name": "my_ds", "type": "input-output", "label": "L",
        "model_parameters": {"temperature": 0.4}, "processing_functions": [], "draft_id": "d1",
    }
    assert v.validate_request("/api/v1/projects/p-1/datasets", "POST", body) == []
    # domain fields still required
    assert v.validate_request("/api/v1/projects/p-1/datasets", "POST", {"label": "L"})


def test_missing_dataset_routes_added():
    cat = _load("datasets_endpoints.json")
    paths = cat["paths"]
    scoped = "/api/v1/projects/{project_id}/datasets"
    assert "post" in paths["/api/v1/projects/{project_id}/dataset-generations"]
    assert scoped + "/{dataset_id}/generate-examples" not in paths
    assert "get" in paths[scoped + "/{dataset_id}/files"]
    assert "post" in paths[scoped + "/{dataset_id}/files"]
    assert "delete" in paths[scoped + "/{dataset_id}/files/{file_id}"]
    ex_path = paths[scoped + "/{dataset_id}/examples/{example_id}"]
    assert "patch" in ex_path and "put" not in ex_path
    assert "delete" in ex_path  # pre-existing DELETE must be preserved


def test_generate_examples_request_bounds():
    v = SchemaValidator(contract="backend")
    route = "/api/v1/projects/p-1/dataset-generations"
    assert v.validate_request(route, "POST", {"dataset_id": "ds-1", "count": 200})  # exceeds max 100
    assert v.validate_request(route, "POST", {"count": 5})  # dataset_id is required
    assert v.validate_request(route, "POST", {"dataset_id": "ds-1", "count": 5, "k_examples": 3}) == []


# --------------------------------------------------------------------------- #
# Standalone /api/v1/example-sets read contracts (unblocks TraigentBackend#3353)
#
# Both routes were undeclared in this repo, which is why #3353 could change
# their response shape with no schema lane objecting. The item shapes are
# transcribed from the serializers, NOT $ref'd from example_set_schema.json —
# that file's closed resource definition omits fields the serializers emit and
# requires fields they do not, so reusing it would declare a contract the
# backend violates on every row.
# --------------------------------------------------------------------------- #

_SET_ITEM_KEYS = {
    "id", "example_set_id", "tenant_id", "project_id", "agent_id", "name",
    "description", "type", "selection_method", "num_examples",
    "similarity_threshold", "tags", "created_at", "updated_at",
}
_EXAMPLE_ITEM_KEYS = {
    "example_id", "tenant_id", "project_id", "example_set_id", "input",
    "output", "explanation", "tags",
}


def test_example_set_read_routes_are_declared():
    paths = _load("datasets_endpoints.json")["paths"]
    assert "get" in paths["/api/v1/example-sets"]
    assert "get" in paths["/api/v1/example-sets/{set_id}/examples"]


def test_example_set_list_item_matches_the_serializer_not_the_resource_schema():
    """The summary form ExampleSet.to_dict(include_examples=False) emits 14 keys."""
    schema = _load("example_set_list_response_schema.json")
    item = schema["definitions"]["SerializedExampleSet"]
    assert set(item["properties"]) == _SET_ITEM_KEYS
    assert set(item["required"]) == _SET_ITEM_KEYS
    assert item["additionalProperties"] is False
    # the list is summary-only: example rows are never embedded (num_examples stays)
    assert "examples" not in item["properties"]
    assert "examples" not in item["required"]
    assert "num_examples" in item["required"]
    # the divergence this transcription exists to avoid
    resource = _load("example_set_schema.json")
    assert resource["additionalProperties"] is False
    omitted = _SET_ITEM_KEYS - set(resource["properties"])
    assert {"agent_id", "type", "selection_method", "tags"} <= omitted, (
        "if example_set_schema.json ever grows these, revisit the transcription"
    )
    # the list response must not $ref the closed resource definition
    items_ref = schema["properties"]["data"]["properties"]["items"]["items"]
    assert items_ref == {"$ref": "#/definitions/SerializedExampleSet"}


def test_example_item_matches_the_serializer_and_allows_a_null_output():
    """Example.to_dict() (src/models/agent.py:338-349); `output` is a nullable
    column, but example_set_schema.json#/definitions/Example requires it."""
    schema = _load("example_set_examples_list_response_schema.json")
    item = schema["definitions"]["SerializedExample"]
    assert set(item["properties"]) == _EXAMPLE_ITEM_KEYS
    assert set(item["required"]) == _EXAMPLE_ITEM_KEYS
    assert item["additionalProperties"] is False
    assert item["properties"]["output"]["type"] == ["string", "null"]
    closed = _load("example_set_schema.json")["definitions"]["Example"]
    assert "output" in closed["required"], "the divergence being avoided"
    assert "explanation" not in closed["properties"]
    assert set(item["properties"]) - set(closed["properties"]) >= {
        "explanation", "tags", "example_set_id", "tenant_id", "project_id",
    }


def test_example_content_fields_carry_the_privacy_annotation():
    """input/output/explanation are user content wherever they appear."""
    item = _load("example_set_examples_list_response_schema.json")["definitions"][
        "SerializedExample"
    ]
    for field in ("input", "output", "explanation"):
        prop = item["properties"][field]
        assert prop.get("x-content") is True, field
        assert prop.get("x-privacy-classification") == "user_content", field


def test_example_set_list_is_summary_only_and_rows_stay_on_the_paged_surface():
    """The list embeds no example rows; rows live on the per-set paged route."""
    item = _load("example_set_list_response_schema.json")["definitions"]["SerializedExampleSet"]
    assert "examples" not in item["properties"]
    paths = _load("datasets_endpoints.json")["paths"]
    assert "get" in paths["/api/v1/example-sets/{set_id}/examples"]
    # an oversized page size is a declared 400, not a clamp
    assert "400" in paths["/api/v1/example-sets"]["get"]["responses"]


# --------------------------------------------------------------------------- #
# Project-scoped POST /api/v1/projects/{project_id}/model-parameters
# --------------------------------------------------------------------------- #

def test_standalone_model_parameters_route_binds_its_own_request_schema():
    """It is not a synonym for the agent-scoped route: camelCase array body,
    agent named in the body, and a DIFFERENT request contract."""
    v = SchemaValidator(contract="backend")
    assert v._endpoint_schemas["POST:/api/v1/projects/{project_id}/model-parameters"] == (
        "standalone_model_parameters_create_request_schema"
    )
    assert (
        "POST:/api/v1/projects/{project_id}/agents/{agent_ref}/model-parameters"
        not in v._endpoint_schemas
    )
    body = {
        "agentId": "a1",
        "modelParameters": [{"temperature": 0.7, "maxTokens": 1000, "topP": 0.9}],
    }
    assert v.validate_request("/api/v1/projects/p1/model-parameters", "POST", body) == []
    # agentId is what the handler refuses to mint an ownerless row without
    assert v.validate_request(
        "/api/v1/projects/p1/model-parameters",
        "POST",
        {"modelParameters": [{"temperature": 0.7, "maxTokens": 1000, "topP": 0.9}]},
    )
    # an empty array is the bare-400 branch, and the contract rejects it too
    assert v.validate_request(
        "/api/v1/projects/p1/model-parameters", "POST", {"agentId": "a1", "modelParameters": []}
    )


# ---------------------------------------------------------------------------
# Project-scoped dataset paths: additive canonical routes, old routes deprecated
# ---------------------------------------------------------------------------

_SCOPED = "/api/v1/projects/{project_id}/datasets"
# (method, old suffix == new suffix, canonical operationId)
_SCOPED_OPS = [
    ("get", "", "dataset.get_datasets"),
    ("post", "", "dataset.create_dataset"),
    ("get", "/{dataset_id}", "dataset.get_dataset"),
    ("patch", "/{dataset_id}", "dataset.patch_dataset"),
    ("delete", "/{dataset_id}", "dataset.delete_dataset"),
    ("get", "/{dataset_id}/examples", "dataset.get_dataset_examples"),
    ("post", "/{dataset_id}/examples", "dataset.add_dataset_examples"),
    ("patch", "/{dataset_id}/examples/{example_id}", "dataset.patch_dataset_example"),
    ("delete", "/{dataset_id}/examples/{example_id}", "dataset.delete_dataset_example"),
    ("get", "/{dataset_id}/files", "dataset.get_dataset_files"),
    ("post", "/{dataset_id}/files", "dataset.upload_dataset_files"),
    ("delete", "/{dataset_id}/files/{file_id}", "dataset.delete_dataset_file"),
    (
        "get",
        "/{dataset_id}/versions/{version_id}/content-identity",
        "dataset_version.get_dataset_version_content_identity",
    ),
    ("put", "/{dataset_id}/public-benchmark", "dataset_version.set_dataset_public_benchmark"),
    ("get", "/versions-by-root", "getDatasetVersionsByRoot"),
    ("post", "/{dataset_id}/archive", "dataset.archive_dataset"),
    ("post", "/{dataset_id}/unarchive", "dataset.unarchive_dataset"),
    ("post", "/{dataset_id}/versions", "dataset_version.create_dataset_version"),
    ("get", "/{dataset_id}/versions", "dataset_version.list_dataset_versions"),
    ("get", "/{dataset_id}/versions/{version_id}", "dataset_version.get_dataset_version"),
    (
        "get",
        "/{dataset_id}/versions/{version_id}/snapshot",
        "dataset_version.get_dataset_version_snapshot",
    ),
    ("get", "/{dataset_id}/example-candidates", "dataset.get_dataset_example_candidates"),
    (
        "post",
        "/{dataset_id}/example-candidates/decisions",
        "dataset.decide_dataset_example_candidates",
    ),
    ("get", "/{dataset_id}/experiment-runs", "dataset.get_dataset_experiment_runs"),
]
_CONTENT_IDENTITY_SUFFIXES = {
    "/{dataset_id}/versions/{version_id}/content-identity",
    "/{dataset_id}/public-benchmark",
    "/versions-by-root",
}
# Declared at the project-scoped address only: the backend serves them at the unscoped address
# today and the unscoped address was never declared here.
_PROJECT_ONLY_OPS = [
    row for row in _SCOPED_OPS if row[1] in _CONTENT_IDENTITY_SUFFIXES or row in _SCOPED_OPS[-9:]
]
_PARAM_NAMES = {
    "/{dataset_id}/archive": ["project_id", "dataset_id"],
    "/{dataset_id}/unarchive": ["project_id", "dataset_id"],
    "/{dataset_id}/versions": ["project_id", "dataset_id"],
    "/{dataset_id}/versions/{version_id}": ["project_id", "dataset_id", "version_id"],
    "/{dataset_id}/versions/{version_id}/snapshot": ["project_id", "dataset_id", "version_id"],
    "/{dataset_id}/versions/{version_id}/content-identity": ["project_id", "dataset_id", "version_id"],
    "/{dataset_id}/public-benchmark": ["project_id", "dataset_id"],
    "/versions-by-root": ["project_id"],
    "/{dataset_id}/example-candidates": ["project_id", "dataset_id"],
    "/{dataset_id}/example-candidates/decisions": ["project_id", "dataset_id"],
    "/{dataset_id}/experiment-runs": ["project_id", "dataset_id"],
}
_UNSCOPED_STAYS = [
    "/api/v1/content-identity/purpose-keys",
    "/api/v1/example-sets",
    "/api/v1/example-sets/{set_id}/examples",
]


def _scoped_paths(suffix):
    name = "content_identity_endpoints.json" if suffix in _CONTENT_IDENTITY_SUFFIXES else "datasets_endpoints.json"
    return _load(name)["paths"]


# Every deprecated root dataset operation was removed from the catalogue; its project-scoped twin
# is the only declaration. The content-identity, public-benchmark and by-root operations are declared only at the project address.
_ROOT_REMOVED_OPS = [
    r for r in _SCOPED_OPS if r[1] not in _CONTENT_IDENTITY_SUFFIXES and r not in _PROJECT_ONLY_OPS
]


# The only dataset operation served outside a project address.
_ROOT_KEPT = ["/api/v1/datasets/generate"]


def test_root_dataset_operations_are_removed_and_project_twins_asserted():
    paths = _load("datasets_endpoints.json")["paths"]
    assert len(_ROOT_REMOVED_OPS) == 12
    for method, suffix, op_id in _ROOT_REMOVED_OPS:
        root = paths.get("/api/v1/datasets" + suffix, {})
        assert method not in root, (method, suffix)
        op = paths[_SCOPED + suffix][method]
        assert op["operationId"] == op_id
        assert op.get("x-asserted-against-backend") is not False
        assert "deprecated" not in op
    assert [p for p in paths if p.startswith("/api/v1/datasets")] == _ROOT_KEPT


@pytest.mark.parametrize("method,suffix,op_id", _PROJECT_ONLY_OPS)
def test_project_only_dataset_operations_are_declared_with_backend_param_names(
    method, suffix, op_id
):
    paths = _scoped_paths(suffix)
    op = paths[_SCOPED + suffix][method]
    assert op["operationId"] == op_id
    if suffix in ("/{dataset_id}/archive", "/{dataset_id}/unarchive"):
        assert op["x-asserted-against-backend"] is False
    else:
        assert "x-asserted-against-backend" not in op
    assert [p["name"] for p in op["parameters"] if p["in"] == "path"] == _PARAM_NAMES[suffix]
    assert all(p["required"] for p in op["parameters"] if p["in"] == "path")
    # only the main catalogue holds the kept address; the content-identity one has no root address
    root = [p for p in paths if p.startswith("/api/v1/datasets")]
    assert root == ([] if op_id in {"dataset_version.get_dataset_version_content_identity", "dataset_version.set_dataset_public_benchmark", "getDatasetVersionsByRoot"} else _ROOT_KEPT)
    assert {"200", "201"} & set(op["responses"])


_DEFERRED = [
    ("post", "/generate"),
]


def _actual_scoped_operations():
    found = []
    for name in ("datasets_endpoints.json", "content_identity_endpoints.json"):
        for path, item in _load(name)["paths"].items():
            if path.startswith(_SCOPED):
                for method, op in item.items():
                    found.append((method, path[len(_SCOPED):], op["operationId"]))
    return found


def test_scoped_dataset_operation_set_equals_the_spec_and_ids_are_distinct():
    actual = _actual_scoped_operations()
    assert len(actual) == len({op_id for _, _, op_id in actual})
    assert sorted(actual) == sorted(_SCOPED_OPS)
    assert len(actual) == 24


def test_generation_session_status_is_declared_at_the_project_address_without_the_datasets_segment():
    paths = _load("datasets_endpoints.json")["paths"]
    path = "/api/v1/projects/{project_id}/generation-sessions/{session_id}/status"
    op = paths[path]["get"]
    assert op["operationId"] == "dataset.get_dataset_generation_session_status"
    assert [p["name"] for p in op["parameters"] if p["in"] == "path"] == ["project_id", "session_id"]
    assert "/api/v1/projects/{project_id}/datasets/generation-sessions/{session_id}/status" not in paths


def test_deferred_dataset_operations_are_all_absent():
    assert len(_DEFERRED) == 1
    actual = {(method, suffix) for method, suffix, _ in _actual_scoped_operations()}
    for deferred in _DEFERRED:
        assert deferred not in actual, deferred
    declared_scoped_paths = {
        path
        for name in ("datasets_endpoints.json", "content_identity_endpoints.json")
        for path in _load(name)["paths"]
        if path.startswith(_SCOPED)
    }
    for _, suffix in _DEFERRED:
        assert _SCOPED + suffix not in declared_scoped_paths, suffix


_EXAMPLE_ROUTES = [
    ("PATCH", "/api/v1/projects/p-1/datasets/ds-1/examples/ex-1"),
]


@pytest.mark.parametrize("method,route", _EXAMPLE_ROUTES)
def test_example_patch_route_validates_through_the_fragment_ref(method, route):
    v = SchemaValidator(contract="backend")
    template = "/api/v1/projects/{project_id}/datasets/{dataset_id}/examples/{example_id}"
    assert v._endpoint_schemas[f"{method}:{template}"].endswith("#/definitions/EvaluationSetExample")
    valid = {"example_id": "ex-1", "input_text": "What is 2+2?", "expected_output": "4"}
    assert v.validate_request(route, method, valid) == []
    errors = v.validate_request(route, method, {"example_id": "ex-1", "score": 5})
    assert errors and not any("Schema not found" in e for e in errors)


def test_unscoped_dataset_routes_stay_undeprecated():
    all_paths = {**_scoped_paths(""), **_scoped_paths("/{dataset_id}/public-benchmark")}
    for path in _UNSCOPED_STAYS:
        for op in all_paths[path].values():
            assert not op.get("deprecated")
    assert not any(path.startswith(_SCOPED + "/generate") for path in all_paths)
    assert not any(p.startswith("/api/v1/datasets/") and "/archive" in p for p in all_paths)


def test_dataset_version_list_bounds_page_and_page_size_as_the_server_does():
    paths = _load("datasets_endpoints.json")["paths"]
    params = {
        p["name"]: p["schema"]
        for p in paths[_SCOPED + "/{dataset_id}/versions"]["get"]["parameters"]
        if p["in"] == "query"
    }
    assert params["page"] == {"type": "integer", "minimum": 1, "maximum": 1000000, "default": 1}
    assert params["per_page"] == {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}


_NO_ACTIVE_MODEL = {
    "success": False,
    "message": "No active model is available. Activate a model, then try again.",
    "error": "No active model",
    "error_code": "NO_ACTIVE_MODEL",
}


def _generate_conflict_errors(body):
    catalog = "datasets/datasets_endpoints.json"
    responses = _load("datasets_endpoints.json")["paths"]["/api/v1/datasets/generate"]["post"]
    schema = responses["responses"]["409"]["content"]["application/json"]["schema"]
    validator = Draft7Validator(
        {"$id": SCHEMA_ID_BASE + catalog, **schema}, registry=build_registry()
    )
    return list(validator.iter_errors(body))


def test_generate_conflict_accepts_no_active_model_and_the_idempotency_body():
    assert _generate_conflict_errors(_NO_ACTIVE_MODEL) == []
    assert _generate_conflict_errors({"error": "conflict", "message": "Key reused"}) == []


@pytest.mark.parametrize(
    "change",
    [{"message": "Another message"}, {"error_code": "OTHER_CODE"}, {"extra": "value"}],
)
def test_generate_conflict_refuses_other_coded_bodies(change):
    assert _generate_conflict_errors({**_NO_ACTIVE_MODEL, **change})
