"""Specification sync contract (specification domain): closed documents, routes, digest vectors."""

import copy
import json

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import build_registry, load_json
from traigent_schema import specification_digest
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
DOMAIN = S / "specification"
DATA = S.parent / "data" / "specification"
REGISTRY = build_registry()
VECTORS = load_json(DATA / "digest_vectors.json")
BASE = "/api/v1/projects/{project_id}/agents/{agent_ref}/specification"
SYNC = "specification/specification_sync_request_schema.json"
IDS = {
    "specification_revision_id": "spr_" + "a" * 32,
    "requirement_id": "req_" + "b" * 32,
    "realization_id": "rlz_" + "c" * 32,
}


READ = "specification_read_endpoints.json"


def _paths():
    """Every operation of the family: the closed routes and the read routes."""
    out = dict(load_json(DOMAIN / "specification_endpoints.json")["paths"])
    out.update(load_json(DOMAIN / READ)["paths"])
    return out


def _errors(rel, body):
    schema = load_json(S / rel)
    schema = {**schema, "$id": "https://schemas.traigent.ai/" + rel}
    return list(Draft7Validator(schema, registry=REGISTRY).iter_errors(body))


def _sync():
    return copy.deepcopy(VECTORS["vectors"][1]["input"])


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["name"])
def test_digest_vectors_recompute(vector):
    doc = vector["input"]
    assert specification_digest.document_digest(doc) == vector["expected_document_digest"]
    assert doc["document_digest"] == vector["expected_document_digest"]


def test_digest_ignores_own_digest_field_and_depends_on_content():
    doc = _sync()
    first = specification_digest.document_digest(doc)
    doc["document_digest"] = "sha256:" + "f" * 64
    assert specification_digest.document_digest(doc) == first
    doc["base_revision"] += 1
    assert specification_digest.document_digest(doc) != first


def test_digest_framing():
    doc = _sync()
    pre = specification_digest.preimage(doc)
    assert pre.startswith(b"traigent.specification.sync.v1\x00")
    assert b"document_digest" not in pre


def test_no_free_text_string_anywhere():
    """Every string-typed node carries an enum, const or pattern; `format` alone does not count."""
    bad = []

    def walk(node, where):
        if isinstance(node, dict):
            if node.get("type") == "string" and not any(
                k in node for k in ("enum", "const", "pattern")
            ):
                bad.append(where)
            for k, v in node.items():
                walk(v, f"{where}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{where}/{i}")

    for path in sorted(DOMAIN.glob("*_schema.json")):
        walk(load_json(path), path.name)
    assert bad == []


def test_closed_objects():
    def walk(node, where):
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                assert node.get("additionalProperties") is False, where
            for k, v in node.items():
                walk(v, f"{where}/{k}")
        elif isinstance(node, list):
            for v in node:
                walk(v, where)

    for path in sorted(DOMAIN.glob("*_schema.json")):
        walk(load_json(path), path.name)


def test_endpoints_registered_and_refs_resolve():
    mep = load_json(S / "mep_endpoints.json")
    assert "./specification/specification_endpoints.json" in json.dumps(mep)
    assert "./specification/" + READ in json.dumps(mep)

    def refs(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "$ref":
                    yield v
                else:
                    yield from refs(v)
        elif isinstance(node, list):
            for v in node:
                yield from refs(v)

    docs = {"a": load_json(DOMAIN / "specification_endpoints.json"), "b": load_json(DOMAIN / READ)}
    for ref in set(refs(docs)):
        file_part, _, pointer = ref.partition("#")
        target = load_json((DOMAIN / file_part).resolve())
        for part in [p for p in pointer.split("/") if p]:
            target = target[part]


def _sync_response():
    return {
        "success": True,
        "message": "Specification stored",
        "data": {
            "specification_revision_id": IDS["specification_revision_id"],
            "revision": 5,
            "document_digest": "sha256:" + "d" * 64,
            "requirements": [{"local_ref": "R1", "requirement_id": IDS["requirement_id"]}],
            "realizations": [{"local_ref": "Z1", "realization_id": IDS["realization_id"]}],
        },
    }


def _req_item(**over):
    base = copy.deepcopy(VECTORS["vectors"][1]["input"]["requirements"][0])
    item = {
        "requirement_id": IDS["requirement_id"],
        **base,
        "realization": {
            "status": "confirmed",
            "lint_state": "realized",
            "example_counts": {"tuning": 1, "holdout": 2},
        },
    }
    item.update(over)
    return item


def _real_item(**over):
    base = copy.deepcopy(VECTORS["vectors"][1]["input"]["realizations"][0])
    item = {"realization_id": IDS["realization_id"], **base}
    item.update(over)
    return item


REQ_ITEM = "specification/specification_requirement_item_schema.json"
REAL_ITEM = "specification/specification_realization_item_schema.json"


def test_requirement_list_item_has_realization_summary_and_no_verdict():
    item = _req_item()
    assert not _errors(REQ_ITEM, item)
    assert _errors(REQ_ITEM, {**item, "latest_verdict": None})
    # a runtime-only Requirement has no Realization
    assert not _errors(REQ_ITEM, _req_item(realization=None))
    # the summary status is optional (absent means stale)
    del item["realization"]["status"]
    assert not _errors(REQ_ITEM, item)


def _all_patterns():
    found = []

    def walk(node, where):
        if isinstance(node, dict):
            if isinstance(node.get("pattern"), str):
                found.append((where, node["pattern"]))
            for k, v in node.items():
                walk(v, f"{where}/{k}")
        elif isinstance(node, list):
            for v in node:
                walk(v, where)

    for path in sorted(DOMAIN.glob("*.json")):
        walk(load_json(path), path.name)
    return found


EXAMPLES = {
    "^R[1-9][0-9]{0,5}(?![\\s\\S])": "R12",
    "^Z[1-9][0-9]{0,5}(?![\\s\\S])": "Z12",
    "^T[1-9][0-9]{0,5}(?![\\s\\S])": "T12",
    "^spr_[0-9a-f]{32}(?![\\s\\S])": "spr_" + "a" * 32,
    "^req_[0-9a-f]{32}(?![\\s\\S])": "req_" + "a" * 32,
    "^rlz_[0-9a-f]{32}(?![\\s\\S])": "rlz_" + "a" * 32,
    "^[0-9a-f]{32}(?![\\s\\S])": "a" * 32,
    "^sha256:[0-9a-f]{64}(?![\\s\\S])": "sha256:" + "a" * 64,
    "^-?(0|[1-9][0-9]{0,17})(\\.[0-9]{1,6})?(?![\\s\\S])": "0.9",
    "^fp1:[0-9a-f]{64}(?![\\s\\S])": "fp1:" + "a" * 64,
    "^P[1-9][0-9]{0,5}(?![\\s\\S])": "P12",
    "^(?:configuration_run_[0-9a-f]{32}|trial_[0-9a-f]{16})(?![\\s\\S])": "trial_" + "a" * 16,
    "^customer:[0-9a-f]{64}(?![\\s\\S])": "customer:" + "a" * 64,
    "^(0|[1-9][0-9]*)(\\.[0-9]+)?(?![\\s\\S])": "0.0000001",
    "^[0-9a-f]{64}(?![\\s\\S])": "a" * 64,
    (
        "^(?!\\.\\.?(?:/|:|(?![\\s\\S])))[A-Za-z0-9_.-]+"
        "(/(?!\\.\\.?(?:/|:|(?![\\s\\S])))[A-Za-z0-9_.-]+)*"
        "(:[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*)?(?![\\s\\S])"
    ): "pkg/mod.py:Cls.method",
    "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\\s\\S])": (
        "0f8fad5b-d9cb-469f-a165-70867728950e"
    ),
}


def test_every_family_pattern_has_an_example_and_rejects_a_trailing_newline():
    import re

    patterns = {p for _, p in _all_patterns() if not p.startswith("^project_")}
    assert any(p.startswith("^project_") for _, p in _all_patterns())  # the project id: repo-wide
    assert patterns == set(EXAMPLES), patterns ^ set(EXAMPLES)
    for pattern, example in EXAMPLES.items():
        assert pattern.endswith("(?![\\s\\S])")
        assert re.search(pattern, example)
        assert not re.search(pattern, example + "\n")
        assert not re.search(pattern, example + " x")


MISMATCH = (
    "https://schemas.traigent.ai/specification/specification_error_schema.json"
    "#/definitions/DocumentDigestMismatch"
)


def _mismatch_errors(body):
    return list(Draft7Validator({"$ref": MISMATCH}, registry=REGISTRY).iter_errors(body))


def test_document_digest_mismatch_is_a_closed_422_that_echoes_nothing():
    body = {
        "success": False,
        "message": "Document digest mismatch",
        "error": "document_digest_mismatch",
        "error_code": "document_digest_mismatch",
    }
    assert not _mismatch_errors(body)
    # no details object and no extra key can carry a client value
    assert _mismatch_errors({**body, "details": {"claimed": "sha256:" + "a" * 64}})
    assert _mismatch_errors({**body, "document_digest": "sha256:" + "a" * 64})
    assert _mismatch_errors({**body, "message": "sha256:" + "a" * 64})
    schema = load_json(DOMAIN / "specification_error_schema.json")
    node = schema["definitions"]["DocumentDigestMismatch"]
    assert node["additionalProperties"] is False
    assert set(node["properties"]) == {"success", "message", "error", "error_code"}
    for prop in node["properties"].values():
        assert "const" in prop or "enum" in prop  # fixed values only


def _ref_errors(name, body):
    ref = f"https://schemas.traigent.ai/specification/specification_error_schema.json#/definitions/{name}"
    return list(Draft7Validator({"$ref": ref}, registry=REGISTRY).iter_errors(body))


def _closed_body(message, code):
    return {"success": False, "message": message, "error": code, "error_code": code}


NEW_BODIES = {
    "DuplicateLocalRef": ("Duplicate local ref", "duplicate_local_ref"),
    "DanglingLocalRef": ("Dangling local ref", "dangling_local_ref"),
    "RealizationBindingInvalid": (
        "Realization binding invalid", "realization_binding_invalid"),
    "SpecificationConflictNoHead": (
        "Specification conflict: no head", "specification_conflict_no_head"),
    "SpecificationUnavailable": (
        "Specification service unavailable", "specification_unavailable"),
}  # fmt: skip


@pytest.mark.parametrize("name", sorted(NEW_BODIES))
def test_new_closed_bodies_reject_extra_fields_and_client_strings(name):
    body = _closed_body(*NEW_BODIES[name])
    assert not _ref_errors(name, body)
    assert _ref_errors(name, {**body, "details": {"ref": "R1"}})
    assert _ref_errors(name, {**body, "local_ref": "R1"})
    assert _ref_errors(name, {**body, "message": "R1 is duplicated"})
    assert _ref_errors(name, {**body, "error": "R1"})
    assert _ref_errors(name, {**body, "error_code": "R1"})


def test_rate_limited_body_is_closed_with_a_bounded_retry():
    body = _closed_body("Rate limit exceeded", "rate_limited") | {"retry_after_seconds": 30}
    assert not _ref_errors("SpecificationRateLimited", body)
    assert _ref_errors("SpecificationRateLimited", {**body, "retry_after_seconds": "30"})
    assert _ref_errors("SpecificationRateLimited", {**body, "retry_after_seconds": 86401})
    assert _ref_errors("SpecificationRateLimited", {**body, "scope": "R1"})
    assert _ref_errors("SpecificationRateLimited", {**body, "message": "R1"})


def test_every_operation_states_the_masked_404_and_wires_429_503():
    paths = _paths()
    for path, item in paths.items():
        for op in item.values():
            assert "same SpecificationNotFound body" in op["description"], path
            assert "foreign-tenant" in op["description"] and "feature-disabled" in op["description"]
            assert "SpecificationRateLimited" in json.dumps(op["responses"]["429"])
            assert "SpecificationUnavailable" in json.dumps(op["responses"]["503"])


REMOVED_CODES = (
    "evaluation_set_unsealed",
    "evaluation_set_version_not_raised",
    "evaluation_set_version_mismatch",
)


def test_evaluation_set_summary_documents_operation_and_codes_are_gone():
    assert not (DOMAIN / "evaluation_set_summary_schema.json").exists()
    assert not (DOMAIN / "specification_evaluation_set_response_schema.json").exists()
    text = "".join(p.read_text() for p in DOMAIN.glob("*.json"))
    for code in REMOVED_CODES:
        assert code not in text
    for word in ("EvaluationSet", "get_evaluation_set", "evaluation-set", "evaluation_set_summary"):
        assert word not in text


CONTENT = {
    "requirements": ("requirement_statement", "requirement_schema.json"),
    "realizations": ("realization_text", "realization_schema.json"),
}
ITEMS = {
    "requirements": "specification_requirement_item_schema.json",
    "realizations": "specification_realization_item_schema.json",
}


def test_fp1_is_classed_digest_and_not_opaque_ref_in_the_manifest():
    manifest = load_json(S.parent.parent / "docs" / "content-class-manifest.json")["classes"]
    key = "specification/specification_common_schema.json#/definitions/ContentFp1"
    assert manifest[key] == "digest"


def _lint_module():
    import importlib.util
    import sys

    script = S.parent.parent / "scripts" / "content_class_lint.py"
    spec = importlib.util.spec_from_file_location("content_class_lint_spec", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


INVALID = "realization_binding_invalid"
MISSING = "realization_binding_missing"


def binding_outcome(doc):
    """Reference checker (test-only) of the rule as the PUT description states it.

    A Requirement with at least one promotion monitor is realized by exactly one Realization,
    matched by requirement_ref plus requirement_revision. Returns None when the document binds,
    INVALID (422) when a Requirement has several Realizations or a Realization binds no such
    Requirement, else MISSING (409) when such a Requirement has none. INVALID is checked first.
    """
    monitored = {
        (r["local_ref"], r["revision"]) for r in doc["requirements"] if r["promotion_monitors"]
    }
    keys = [(z["requirement_ref"], z["requirement_revision"]) for z in doc["realizations"]]
    if any(k not in monitored for k in keys):
        return INVALID
    if any(keys.count(k) > 1 for k in monitored):
        return INVALID
    if any(k not in keys for k in monitored):
        return MISSING
    return None


def test_binding_checker_accepts_every_positive_vector():
    for vector in VECTORS["vectors"]:
        assert binding_outcome(vector["input"]) is None, vector["name"]


FLOAT_REFUSED = "digest_refused_float"


@pytest.mark.parametrize(
    "name, message, code",
    [
        ("RealizationBindingInvalid", "Realization binding invalid", INVALID),
        ("RealizationBindingMissing", "Realization binding missing", MISSING),
        ("ContentMissing", "Content missing", "content_missing"),
    ],
)
def test_binding_and_content_refusals_are_closed_bodies(name, message, code):
    body = _closed_body(message, code)
    assert not _ref_errors(name, body)
    assert _ref_errors(name, {**body, "details": {"ref": "R1"}})
    assert _ref_errors(name, {**body, "local_ref": "R1"})
    assert _ref_errors(name, {**body, "message": "R1 is missing"})
    node = load_json(DOMAIN / "specification_error_schema.json")["definitions"][name]
    assert node["additionalProperties"] is False
    assert set(node["properties"]) == {"success", "message", "error", "error_code"}
    for prop in node["properties"].values():
        assert "const" in prop or "enum" in prop


def _doc_with(**req_over):
    doc = _sync()
    doc["requirements"][0].update(req_over)
    return doc


def test_vectors_cover_a_stale_realization_with_missing_parts():
    vector = next(v for v in VECTORS["vectors"] if v["name"] == "stale_realization_with_missing_parts")
    z = vector["input"]["realizations"][0]
    assert "status" not in z and z["missing_part"] == ["implementation", "checker", "examples"]
    assert z["evaluator_version_id"] is None and z["implementation"] == []


TRIPLE = ("content_class", "content_fp1", "content_location")


def test_no_specification_schema_declares_a_property_named_variable():
    def walk(node, where):
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                assert "variable" not in props, where
            for key, value in node.items():
                walk(value, where)
        elif isinstance(node, list):
            for value in node:
                walk(value, where)

    for path in sorted(DOMAIN.glob("*.json")):
        walk(load_json(path), path.name)


def _all_objects(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _all_objects(value)
    elif isinstance(node, list):
        for value in node:
            yield from _all_objects(value)


ERROR_BODY_PROPERTIES = {"success", "message", "error", "error_code"}


def test_every_specification_error_body_declares_exactly_its_closed_properties():
    errors = load_json(DOMAIN / "specification_error_schema.json")["definitions"]
    extra = {
        "SpecificationConflict": {"details"},
        "SpecificationRateLimited": {"retry_after_seconds"},
    }
    seen = 0
    for name, node in errors.items():
        if node.get("type") != "object":
            continue
        seen += 1
        props = node["properties"]
        assert node["additionalProperties"] is False, name
        assert set(props) == ERROR_BODY_PROPERTIES | extra.get(name, set()), (name, sorted(props))
        assert not {"requirement_id", "realization_id", "agent_ref", "project_id", "path", "id"} & set(props), name
        for prop, spec in props.items():
            if prop in extra.get(name, set()):
                continue
            assert "const" in spec or "enum" in spec, (name, prop)
    assert seen >= 10
    not_found = errors["SpecificationNotFound"]["properties"]
    assert set(not_found) == ERROR_BODY_PROPERTIES
    assert all("const" in v or "enum" in v for v in not_found.values())
