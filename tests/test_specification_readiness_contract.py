"""Specification readiness block: one closed definition required in both envelopes."""

import copy

from jsonschema import Draft7Validator

from tests._schema_refs import build_registry, load_json
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
REGISTRY = build_registry()
SYNC = "specification/specification_sync_request_schema.json"
GET = "specification/specification_get_response_schema.json"
VECTORS = load_json(S.parent / "data" / "specification" / "digest_vectors.json")


def _errors(rel, body):
    schema = {**load_json(S / rel), "$id": "https://schemas.traigent.ai/" + rel}
    return list(Draft7Validator(schema, registry=REGISTRY).iter_errors(body))


def _block():
    return copy.deepcopy(VECTORS["vectors"][1]["input"]["readiness"])


def _sync(block=None):
    doc = copy.deepcopy(VECTORS["vectors"][1]["input"])
    doc["readiness"] = block if block is not None else _block()
    return doc


def _get(block=None):
    return {
        "success": True,
        "message": "Specification retrieved",
        "data": {
            "specification_revision_id": "spr_" + "a" * 32,
            "revision": 2,
            "document_digest": "sha256:" + "d" * 64,
            "versions": copy.deepcopy(VECTORS["vectors"][1]["input"]["versions"]),
            "readiness": block if block is not None else _block(),
        },
    }


ENVELOPES = [("sync", _sync, SYNC), ("get", _get, GET)]


def _set(path, value):
    def mutate(b):
        node = b
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value

    return mutate


def _percent_100_gate_false(b):
    b.update(percent=100, gate_met=False)


def _too_many_explanations(b):
    b["explanations"] = [{"code": "realization_stale", "requirement_ref": "R1"}] * 65


MUTATIONS = {
    "extra_key": lambda b: b.update(extra=1),
    "label_field": lambda b: b.update(label="Ready"),
    "text_field": lambda b: b.update(text="all good"),
    "missing_computed_by": lambda b: b.pop("computed_by"),
    "computed_by_other": _set(["computed_by"], "server"),
    "missing_truncated_flag": lambda b: b.pop("explanations_truncated"),
    "free_code": _set(["explanations", 0, "code"], "Diabetes data stale"),
    "free_condition_key": lambda b: b["conditions"].update({"my own check": "met"}),
    "free_condition_state": _set(["conditions", "test_set_sealed"], "looks fine"),
    "free_pillar_key": lambda b: b["pillars"].update({"custom": "ready"}),
    "free_pillar_state": _set(["pillars", "agent"], "almost"),
    "pillar_state_from_condition_set": _set(["pillars", "agent"], "met"),
    "label_in_explanation": lambda b: b["explanations"][0].update(label="x"),
    "percent_100_gate_false": _percent_100_gate_false,
    "percent_over_100": _set(["percent"], 101),
    "percent_negative": _set(["percent"], -1),
    "percent_float_string": _set(["percent"], "50"),
    "negative_count": _set(["confirmed"], -1),
    "missing_condition_key": lambda b: b["conditions"].pop("baseline_measured"),
    "missing_pillar_key": lambda b: b["pillars"].pop("agent"),
    "conditions_as_list": lambda b: b.update(conditions=[{"key": "met"}] * 5),
    "pillars_as_list": lambda b: b.update(pillars=[{"key": "agent", "state": "ready"}] * 3),
    "65_explanations": _too_many_explanations,
    "ref_not_matching": _set(["explanations", 0, "requirement_ref"], "R1-diabetes"),
    "ref_zero": _set(["explanations", 0, "requirement_ref"], "R0"),
    "ref_server_id": _set(["explanations", 0, "requirement_ref"], "req_" + "b" * 32),
    "ref_missing": lambda b: b["explanations"][0].pop("requirement_ref"),
    "baseline_extra_key": lambda b: b["baseline_counts"].update(note="x"),
    "baseline_negative": _set(["baseline_counts", "failed"], -1),
}


def test_every_leaf_of_the_block_carries_a_content_class():
    common = load_json(S / "specification" / "specification_common_schema.json")
    scalar = {"integer", "boolean", "null", "string"}

    def walk(node, path):
        if isinstance(node, dict):
            kind = node.get("type")
            kinds = set(kind) if isinstance(kind, list) else {kind}
            if "$ref" not in node and ("enum" in node or "const" in node or kinds & scalar):
                assert "x-content-class" in node, path
            if node.get("type") == "object" and "properties" in node:
                assert node["additionalProperties"] is False, path
            for key, value in node.items():
                if key not in ("properties", "if", "then"):
                    walk(value, path + [key])
            for key, value in node.get("properties", {}).items():
                walk(value, path + [key])
        elif isinstance(node, list):
            for i, value in enumerate(node):
                walk(value, path + [i])

    walk(common["definitions"]["Readiness"], ["Readiness"])
