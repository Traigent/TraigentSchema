"""#140: v1beta ops mis-bound — measures PUT wrong schema, annotation PATCH
documents a forbidden `note`, evaluator execute/backfill wrong status code,
evaluator create binds server-managed fields."""
import json

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()


def _cat(rel):
    with open(S / rel, encoding="utf-8") as fh:
        return json.load(fh)


def test_measures_put_accepts_measures_body():
    v = SchemaValidator(contract="backend")
    route = "/api/v1/projects/{project_id}/configuration-runs/{configuration_run_ref}"
    branches = v._inline_request_schemas[f"PATCH:{route}"]["oneOf"]
    assert {"$ref": "./configuration_run_measures_request_schema.json"} in branches
    assert v.validate_request(route, "PATCH", {"measures": {"f1": 0.9}}) == []
    assert v.validate_request(route, "PATCH", {"measures": [{"example_id": "e", "score": 1}]}) == []
    # inherits the MeasuresDict cap
    assert v.validate_request(route, "PATCH", {"measures": {f"m{i}": 1 for i in range(51)}})


def test_annotation_patch_forbids_note_and_requires_a_field():
    v = SchemaValidator(contract="backend")
    route = "/api/v1beta/projects/{project_id}/annotation-queues/{queue_id}/items/{item_id}"
    assert v.validate_request(route, "PATCH", {"note": "x"})            # note forbidden
    assert v.validate_request(route, "PATCH", {})                       # at least one field
    assert v.validate_request(route, "PATCH", {"status": "completed"}) == []
    assert v.validate_request(route, "PATCH", {"assigned_user_id": "u1"}) == []


def test_evaluator_execute_backfill_are_202():
    cat = _cat("observability/observability_endpoints.json")
    for path in ("/api/v1/projects/{project_id}/evaluators/{evaluator_id}/execute",
                 "/api/v1/projects/{project_id}/evaluators/{evaluator_id}/backfill"):
        codes = set(cat["paths"][path]["post"]["responses"])
        assert "202" in codes, f"{path} should be 202, not 201"
        assert "201" not in codes, f"{path} should be 202, not 201"


def test_evaluator_create_omits_server_managed_fields():
    v = SchemaValidator(contract="backend")
    assert v._endpoint_schemas["POST:/api/v1/projects/{project_id}/evaluators"] == "evaluator_definition_create_request_schema"
    judge = {"instructions": "score it", "model_id": "gpt-4o", "context_type": "output"}
    body = {"name": "e", "measure_id": "m", "target_type": "observability_trace", "judge_config": judge}
    assert v.validate_request("/api/v1/projects/{project_id}/evaluators", "POST", body) == []
    # server-managed id is forbidden (extra=forbid)
    assert v.validate_request("/api/v1/projects/{project_id}/evaluators", "POST", {**body, "id": "x"})
    # missing a required domain field is rejected
    assert v.validate_request("/api/v1/projects/{project_id}/evaluators", "POST", {"name": "e"})
    # target_type is the canonical EvaluationTargetType enum (not any string)
    assert v.validate_request("/api/v1/projects/{project_id}/evaluators", "POST", {**body, "target_type": "not-a-target"})
    # #335: judge_config now uses the same strict JudgeConfig contract as update —
    # an incomplete config (missing model_id/context_type) is rejected on create too
    assert v.validate_request("/api/v1/projects/{project_id}/evaluators", "POST", {**body, "judge_config": {}})
    assert v.validate_request(
        "/api/v1/projects/{project_id}/evaluators", "POST", {**body, "judge_config": {"instructions": "x"}}
    )


def test_annotation_patch_status_accepts_null_with_another_field():
    v = SchemaValidator(contract="backend")
    route = "/api/v1beta/projects/{project_id}/annotation-queues/{queue_id}/items/{item_id}"
    # BE at-least-one is on non-null fields; status:null + a real assigned_user_id is valid
    assert v.validate_request(route, "PATCH", {"assigned_user_id": "u1", "status": None}) == []


def test_evaluator_create_stays_201():
    cat = _cat("observability/observability_endpoints.json")
    assert "201" in cat["paths"]["/api/v1/projects/{project_id}/evaluators"]["post"]["responses"]


def test_execution_mode_selector_removed_canonical_selectors_still_validate():
    """#334 established that canonical selectors (algorithm/offline) with no
    execution_mode must validate. Traigent#2271 goes further and removes the
    execution_mode selector entirely (schemas/execution/execution_mode_schema.json
    deleted — it was never $ref'd from the reachable request-schema graph, only
    exercised standalone by this file's now-removed conditional test). The
    surviving regression: canonical selectors validate on the real, reachable
    session-create endpoint, and execution_mode — in any value, including the
    former hybrid_api case this test used to exercise via the if/then binding —
    is now unconditionally rejected rather than conditionally accepted. See
    tests/test_execution_contract_vnext.py for the full rejection matrix."""
    v = SchemaValidator(contract="sdk_tuning")
    payload = {
        "function_name": "f",
        "configuration_space": {"x": [0, 1]},
        "objectives": ["accuracy"],
        "algorithm": "grid",
        "offline": True,
    }
    assert v.validate_request("/api/v1/sessions", "POST", payload) == []
    assert (
        v.validate_request(
            "/api/v1/sessions", "POST", {**payload, "execution_mode": "hybrid_api"}
        )
        != []
    )
