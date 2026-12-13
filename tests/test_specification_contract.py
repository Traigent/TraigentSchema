"""Specification sync contract (specification domain): closed documents, routes, digest vectors."""

import copy
import itertools
import json
from pathlib import Path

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


def test_vector_documents_validate():
    for vector in VECTORS["vectors"]:
        assert not _errors(SYNC, vector["input"]), vector["name"]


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


@pytest.mark.parametrize("field", ["statement", "label"])
def test_requirement_with_text_field_is_rejected(field):
    doc = _sync()
    doc["requirements"][0][field] = "never worse than 90 percent"
    assert _errors(SYNC, doc)


@pytest.mark.parametrize("ref", ["R1-diabetes", "R0", "r1", "R1234567", "Z1"])
def test_bad_requirement_ref_is_rejected(ref):
    doc = _sync()
    doc["requirements"][0]["local_ref"] = ref
    assert _errors(SYNC, doc)


def test_float_limit_value_is_rejected():
    doc = _sync()
    doc["requirements"][0]["max_rate"] = 0.9
    assert _errors(SYNC, doc)


def test_blocks_promotion_is_required():
    doc = _sync()
    del doc["requirements"][1]["blocks_promotion"]
    assert _errors(SYNC, doc)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["realizations"][0].update(stale_reason="x"),
        lambda d: d["realizations"][0].update(function_name="f"),
        lambda d: d["realizations"][0].update(lint_state="other"),
        lambda d: d["realizations"][0].update(metric_ref="M1"),
        lambda d: d.update(extra=1),
        lambda d: d["versions"].pop("evaluator"),
        lambda d: d.update(document_digest="sha256:ABC"),
        lambda d: d.update(local_agent_uuid="0123456789ABCDEF0123456789ABCDEF"),
        lambda d: d.update(base_revision=-1),
        lambda d: d["requirements"][0].update(content_fp1="fp1:ABC"),
        lambda d: d["requirements"][0].update(kind="latency"),
        lambda d: d["requirements"][0]["promotion_monitors"][0]["decision"].update(method="x"),
        lambda d: d["requirements"][0]["promotion_monitors"][0]["decision"].update(min_samples=0),
        lambda d: d["requirements"][0].update(revision=0),
    ],
)
def test_other_violations_are_rejected(mutate):
    doc = _sync()
    mutate(doc)
    assert _errors(SYNC, doc)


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


def test_routes_and_operation_ids():
    paths = _paths()
    found = {
        (path, method): op["operationId"]
        for path, item in paths.items()
        for method, op in item.items()
    }
    assert found == {
        (BASE, "put"): "specification.sync",
        (BASE, "get"): "specification.get",
        (BASE + "/requirements", "get"): "specification.list_requirements",
        (BASE + "/requirements/{requirement_id}", "get"): "specification.get_requirement",
        (BASE + "/realizations", "get"): "specification.list_realizations",
        (BASE + "/runs/{configuration_run_ref}/verdicts", "put"): "specification.put_verdicts",
        (BASE + "/runs/{configuration_run_ref}/verdicts", "get"): "specification.get_verdicts",
    }
    put = paths[BASE]["put"]
    assert set(put["responses"]) >= {"200", "201", "409", "422", "413", "429", "503"}
    params = {p["name"]: p["schema"] for p in paths[BASE + "/requirements"]["get"]["parameters"]}
    assert params["limit"]["default"] == 20 and params["limit"]["maximum"] == 100
    assert {"status", "blocks_promotion", "cursor"} <= set(params)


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


def test_sync_response_and_conflict_body():
    assert not _errors("specification/specification_sync_response_schema.json", _sync_response())
    bad = _sync_response()
    bad["data"]["requirements"][0]["requirement_id"] = "R1"
    assert _errors("specification/specification_sync_response_schema.json", bad)
    conflict = {
        "success": False,
        "message": "Specification conflict",
        "error": "specification_conflict",
        "error_code": "specification_conflict",
        "details": {"head_revision": 7, "head_document_digest": "sha256:" + "e" * 64},
    }
    ref = "https://schemas.traigent.ai/specification/specification_error_schema.json"
    schema = {"$ref": ref + "#/definitions/SpecificationConflict"}
    assert not list(Draft7Validator(schema, registry=REGISTRY).iter_errors(conflict))
    conflict["details"]["state"] = "x"
    assert list(Draft7Validator(schema, registry=REGISTRY).iter_errors(conflict))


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
    "^[A-Za-z0-9_=-]+\\.[0-9a-f]{64}(?![\\s\\S])": "eyJhIjoxfQ==." + "a" * 64,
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


@pytest.mark.parametrize("ref", ["R1\n", "Z1\n"])
def test_local_ref_with_trailing_newline_is_rejected(ref):
    doc = _sync()
    doc["requirements"][0]["local_ref"] = ref
    assert _errors(SYNC, doc)


def test_decimal_with_trailing_newline_is_rejected():
    doc = _sync()
    doc["requirements"][0]["max_rate"] = "0.9\n"
    assert _errors(SYNC, doc)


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


def test_put_wires_the_422_digest_mismatch_and_states_the_check_order():
    put = load_json(DOMAIN / "specification_endpoints.json")["paths"][BASE]["put"]
    refs = json.dumps(put["responses"]["422"])
    assert "DocumentDigestMismatch" in refs
    text = put["description"]
    order = [text.index(f"({n})") for n in (1, 2, 3, 4)]
    assert order == sorted(order)
    assert "never trusts" in text and "document_digest_mismatch" in text


def test_status_sets_match_the_release_routes_and_422_has_one_meaning():
    paths = _paths()
    assert sorted(paths[BASE]["put"]["responses"]) == [
        "200", "201", "400", "401", "403", "404", "409", "413", "422", "429", "500", "503",
    ]  # fmt: skip
    for path, item in paths.items():
        for method, op in item.items():
            codes = set(op["responses"])
            # the verdict read has no 403: nothing on it emits one (the masked 404 covers every denial)
            required = {"401", "404", "429", "500", "503"} | (
                set() if path.endswith("/verdicts") and method == "get" else {"403"}
            )
            assert required <= codes, (method, path)
            if method == "get" and path != BASE:
                assert "400" in codes, path
            if "422" in codes:
                body = json.dumps(op["responses"]["422"])
                if path.endswith("/verdicts"):  # the verdict refusals have their own closed bodies
                    assert "VerdictBodyInvalid" in body and "ErrorBody" not in body
                else:
                    assert "DocumentDigestMismatch" in body and "ErrorBody" not in body
    # 400 and 403 reuse the release routes' closed refusal body
    put = paths[BASE]["put"]["responses"]
    for code in ("400", "403"):
        assert "ReleaseRefusal" in json.dumps(put[code])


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


def test_put_refusal_wiring_and_descriptions():
    put = load_json(DOMAIN / "specification_endpoints.json")["paths"][BASE]["put"]
    r422 = json.dumps(put["responses"]["422"])
    r409 = json.dumps(put["responses"]["409"])
    assert "ErrorBody" not in r422 and "anyOf" in r422
    for n in ("DocumentDigestMismatch", "DuplicateLocalRef", "DanglingLocalRef",
              "RealizationBindingInvalid"):
        assert n in r422
    for n in ("SpecificationConflict", "SpecificationConflictNoHead"):
        assert n in r409
    assert "PayloadTooLarge" in json.dumps(put["responses"]["413"])
    text = put["description"]
    for code in ("duplicate_local_ref", "dangling_local_ref", "realization_binding_invalid",
                 "specification_conflict_no_head"):
        assert code in text
    assert "before any write" in text and "no row changes" in text


def test_every_operation_states_the_masked_404_and_wires_429_503():
    paths = _paths()
    for path, item in paths.items():
        for op in item.values():
            assert "same SpecificationNotFound body" in op["description"], path
            assert "foreign-tenant" in op["description"] and "feature-disabled" in op["description"]
            assert "SpecificationRateLimited" in json.dumps(op["responses"]["429"])
            assert "SpecificationUnavailable" in json.dumps(op["responses"]["503"])


def test_requirement_read_path_uses_the_server_requirement_id():
    paths = _paths()
    path = BASE + "/requirements/{requirement_id}"
    assert BASE + "/requirements/{requirement_ref}" not in paths
    param = [p for p in paths[path]["get"]["parameters"] if p["name"] == "requirement_id"][0]
    assert param["schema"]["$ref"].endswith("#/definitions/RequirementId")
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    assert common["RequirementId"]["pattern"] == "^req_[0-9a-f]{32}(?![\\s\\S])"


@pytest.mark.parametrize("value, ok", [
    ("9" * 18, True), ("9" * 18 + ".123456", True), ("-" + "9" * 18, True),
    ("9" * 19, False), ("1" * 19 + ".5", False), ("1.1234567", False),
])  # fmt: skip
def test_decimal_integer_part_is_at_most_18_digits(value, ok):
    doc = _sync()
    doc["requirements"][0]["max_rate"] = value
    assert bool(_errors(SYNC, doc)) is (not ok)


REMOVED_CODES = (
    "evaluation_set_unsealed",
    "evaluation_set_version_not_raised",
    "evaluation_set_version_mismatch",
)


def test_sync_request_has_no_evaluation_set_block_and_the_schema_is_closed():
    schema = load_json(DOMAIN / "specification_sync_request_schema.json")
    assert "evaluation_set" not in schema["properties"]
    assert "evaluation_set" not in schema["required"]
    assert schema["additionalProperties"] is False
    doc = _sync()
    assert not _errors(SYNC, doc)
    doc["evaluation_set"] = {"version": 0}
    assert _errors(SYNC, doc)
    # the version counter and the per-Realization example counts stay
    assert "evaluation_set" in doc["versions"]
    assert "example_counts" in doc["realizations"][0]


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


@pytest.mark.parametrize("kind", sorted(CONTENT))
def test_content_fields_are_required_closed_and_in_every_vector(kind):
    cls, request_file = CONTENT[kind]
    for file in (request_file, ITEMS[kind]):
        schema = load_json(DOMAIN / file)
        triple = {"content_class", "content_fp1", "content_location"}
        if kind == "requirements":  # every Requirement has a statement
            assert triple <= set(schema["required"])
        else:  # a Realization has text only sometimes: optional as a group
            assert not triple & set(schema["required"])
            assert {k: set(v) for k, v in schema["dependencies"].items() if k in triple} == {
                k: triple - {k} for k in triple
            }
        assert schema["properties"]["content_class"]["const"] == cls
    for vector in VECTORS["vectors"]:
        for item in vector["input"][kind]:
            if kind == "realizations" and "content_class" not in item:
                assert not {"content_fp1", "content_location"} & set(item)
                continue
            assert item["content_class"] == cls
            assert item["content_location"] in ("hosted", "connector")
            assert item["content_fp1"].startswith("fp1:") and len(item["content_fp1"]) == 68


@pytest.mark.parametrize("kind", sorted(CONTENT))
@pytest.mark.parametrize(
    "mutate",
    [
        lambda i, cls: i.pop("content_class"),
        lambda i, cls: i.pop("content_fp1"),
        lambda i, cls: i.pop("content_location"),
        lambda i, cls: i.update(content_class="other"),
        lambda i, cls: i.update(
            content_class="realization_text" if cls == "requirement_statement" else "requirement_statement"
        ),
        lambda i, cls: i.update(content_fp1="fp1:" + "a" * 63),
        lambda i, cls: i.update(content_fp1="fp1:" + "A" * 64),
        lambda i, cls: i.update(content_fp1="fp1:" + "a" * 64 + "\n"),
        lambda i, cls: i.update(content_fp1="sha256:" + "a" * 64),
        lambda i, cls: i.update(content_location="cloud"),
    ],
)
def test_bad_or_missing_content_fields_are_rejected(kind, mutate):
    doc = _sync()
    mutate(doc[kind][0], CONTENT[kind][0])
    assert _errors(SYNC, doc)


def test_read_items_require_the_content_fields():
    for rel, item in ((REQ_ITEM, _req_item()), (REAL_ITEM, _real_item())):
        assert not _errors(rel, item)
        for field in ("content_class", "content_fp1", "content_location"):
            assert _errors(rel, {k: v for k, v in item.items() if k != field})


def test_read_items_carry_no_wording_field():
    for rel, make, field in ((REQ_ITEM, _req_item, "statement"), (REAL_ITEM, _real_item, "text")):
        for location in ("hosted", "connector"):
            assert _errors(rel, make(content_location=location, **{field: "wording"}))
        assert not _errors(rel, make())
        assert field not in load_json(DOMAIN / Path(rel).name)["properties"]


def test_every_read_document_is_a_lint_root_and_in_the_lint_walk():
    lint = _lint_module()
    result = lint.run_lint()
    assert result.ok, (result.missing[:3], result.invalid[:3], result.unresolved[:3])
    roots = {p for p in lint.EXTRA_ROOT_FILES if p.startswith("specification/")}
    on_disk = {f"specification/{p.name}" for p in DOMAIN.glob("*.json")}
    assert on_disk and roots == on_disk, (sorted(on_disk - roots), sorted(roots - on_disk))
    walked = "\n".join(result.documents)
    for name in list(ITEMS.values()) + [
        READ,
        "specification_requirement_list_response_schema.json",
        "specification_realization_list_response_schema.json",
        "specification_requirement_response_schema.json",
    ]:
        assert f"specification/{name}" in roots, name
        assert name in walked, name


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


def test_runtime_only_requirement_without_realization_is_a_valid_vector():
    vector = next(v for v in VECTORS["vectors"] if v["name"] == "runtime_only_requirement_no_realization")
    doc = vector["input"]
    assert doc["realizations"] == []
    assert doc["requirements"][0]["promotion_monitors"] == []
    assert not _errors(SYNC, doc)
    assert binding_outcome(doc) is None


FLOAT_REFUSED = "digest_refused_float"


def test_digest_reference_refuses_a_float_anywhere():
    vector = next(v for v in VECTORS["negative_vectors"] if v["name"] == "float_base_revision")
    assert vector["expected_outcome"] == FLOAT_REFUSED
    assert isinstance(vector["input"]["base_revision"], float) and vector["input"]["base_revision"] == 0.0
    with pytest.raises(ValueError, match="float") as refused:
        specification_digest.document_digest(vector["input"])
    assert str(refused.value) == "float values are not allowed in a specification document"
    assert "400 invalid_request" in VECTORS["description"]
    put = load_json(DOMAIN / "specification_endpoints.json")["paths"][BASE]["put"]["description"]
    assert "400 invalid_request" in put and "float" in put
    with pytest.raises(ValueError, match="float"):
        specification_digest.preimage(vector["input"])
    for mutate in (
        lambda d: d.update(base_revision=1.0),
        lambda d: d["versions"].update(agent=1.0),
        lambda d: d["requirements"][0].update(max_rate=0.9),
        lambda d: d["requirements"][0]["promotion_monitors"][0]["decision"].update(min_samples=2.0),
        lambda d: d.update(extra=[{"x": float("nan")}]),
    ):
        doc = _sync()
        mutate(doc)
        with pytest.raises(ValueError, match="float"):
            specification_digest.document_digest(doc)
    assert specification_digest.document_digest(_sync()).startswith("sha256:")  # ints still hash


def test_binding_checker_flags_each_negative_vector_that_is_otherwise_valid():
    negatives = VECTORS["negative_vectors"]
    expected = {
        "requirement_with_zero_realizations": MISSING,
        "requirement_with_two_realizations": INVALID,
        "realization_with_wrong_requirement_revision": INVALID,
        "realization_for_runtime_only_requirement": INVALID,
        "float_base_revision": FLOAT_REFUSED,
    }
    assert {v["name"]: v["expected_outcome"] for v in negatives} == expected
    for vector in negatives:
        if vector["expected_outcome"] == FLOAT_REFUSED:
            continue
        doc = vector["input"]
        assert not _errors(SYNC, doc), vector["name"]  # schema-valid: only the refusal applies
        assert binding_outcome(doc) == vector["expected_outcome"], vector["name"]
        assert specification_digest.document_digest(doc) == vector["expected_document_digest"]


def test_put_declares_the_closed_binding_refusals_and_states_the_rule():
    put = load_json(DOMAIN / "specification_endpoints.json")["paths"][BASE]["put"]
    assert "RealizationBindingInvalid" in json.dumps(put["responses"]["422"])
    assert "realization_binding_invalid" in put["responses"]["422"]["description"]
    assert "RealizationBindingMissing" in json.dumps(put["responses"]["409"])
    assert "realization_binding_missing" in put["responses"]["409"]["description"]
    text = put["description"]
    assert "exactly one Realization" in text
    assert "at least one promotion monitor" in text and "no promotion monitor needs no Realization" in text
    # the match key stated in the description is the key the reference checker applies
    assert "matched by requirement_ref and requirement_revision" in text
    doc = copy.deepcopy(VECTORS["vectors"][1]["input"])
    assert binding_outcome(doc) is None
    doc["realizations"][0]["requirement_revision"] += 1  # right ref, wrong revision
    assert binding_outcome(doc) == INVALID
    doc = copy.deepcopy(VECTORS["vectors"][1]["input"])
    doc["realizations"][0]["requirement_ref"] = "R2"  # wrong ref, right revision
    assert binding_outcome(doc) == INVALID
    # a Requirement with a promotion monitor and no Realization is missing (409), not invalid
    doc = copy.deepcopy(VECTORS["vectors"][1]["input"])
    doc["realizations"].pop(0)
    assert binding_outcome(doc) == MISSING
    # a Requirement without monitors needs none; one monitor is enough to need one
    doc = copy.deepcopy(VECTORS["vectors"][2]["input"])
    assert binding_outcome(doc) is None
    doc["requirements"][0]["promotion_monitors"] = copy.deepcopy(
        VECTORS["vectors"][1]["input"]["requirements"][0]["promotion_monitors"]
    )
    assert binding_outcome(doc) == MISSING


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


def test_put_409_union_has_content_missing_and_the_description_states_it():
    put = load_json(DOMAIN / "specification_endpoints.json")["paths"][BASE]["put"]
    assert "ContentMissing" in json.dumps(put["responses"]["409"])
    assert "content_missing" in put["responses"]["409"]["description"]
    assert "content_missing" in put["description"] and "no content for" in put["description"]


def _doc_with(**req_over):
    doc = _sync()
    doc["requirements"][0].update(req_over)
    return doc


def test_requirement_closed_structured_fields():
    doc = _sync()
    assert not _errors(SYNC, doc)
    req = doc["requirements"][0]
    assert req["limit_form"] == "rate_bound" and req["unit"] == "invocation"
    assert req["violation"]["checker"].startswith("customer:") and req["max_rate"] == "0.1"
    # the removed concept-level fields are gone (no compatibility copy)
    for old in ("limit", "confidence", "min_samples"):
        assert _errors(SYNC, _doc_with(**{old: 1}))
    # predicate: metric+exceeds, or checker+label_in; nothing mixed, no names, no free labels
    metric = {"metric": "cost_usd", "exceeds": "0.5"}
    assert not _errors(SYNC, _doc_with(violation=metric))
    assert _errors(SYNC, _doc_with(violation={"metric": "price", "exceeds": "0.5"}))
    assert _errors(SYNC, _doc_with(violation={**metric, "checker": "traigent.refusal.v1"}))
    assert _errors(SYNC, _doc_with(violation={"metric": "cost_usd"}))
    ck = "traigent.refusal.v1"
    assert not _errors(SYNC, _doc_with(violation={"checker": ck, "label_in": ["complied", 1]}))
    for bad in ("my_checker", "customer:abc", "customer:" + "A" * 64):
        assert _errors(SYNC, _doc_with(violation={"checker": bad, "label_in": ["complied"]}))
    assert _errors(SYNC, _doc_with(violation={"checker": ck, "label_in": ["failed"]}))
    assert _errors(SYNC, _doc_with(violation={"checker": ck, "label_in": []}))
    assert _errors(SYNC, _doc_with(unit="session"))
    assert _errors(SYNC, _doc_with(limit_form="accuracy"))
    assert _errors(SYNC, _doc_with(blocks_promotion="yes"))
    # variant rules: each limit form requires its own fields
    for form, needs in (("rate_bound", "max_rate"), ("zero_tolerance", "violation")):
        bad = _doc_with(limit_form=form)
        del bad["requirements"][0][needs]
        assert _errors(SYNC, bad), form
    agg = _sync()["requirements"][1]
    assert agg["limit_form"] == "aggregate_bound"
    for needs in ("aggregate", "bound"):
        bad = _sync()
        del bad["requirements"][1][needs]
        assert _errors(SYNC, bad), needs
    for bound in ({"lte": "5", "gte": "1"}, {"eq": "5"}, {}):
        bad = _sync()
        bad["requirements"][1]["bound"] = bound
        assert _errors(SYNC, bad), bound
    bad = _sync()
    bad["requirements"][1]["aggregate"]["source_digest"] = "sha256:" + "a" * 64
    assert _errors(SYNC, bad)


def test_promotion_monitors_are_an_ordered_closed_array():
    doc = _sync()
    mons = doc["requirements"][0]["promotion_monitors"]
    assert mons and mons[0]["monitor_ref"] == "P1" and mons[0]["decision"]["method"]
    assert _errors(SYNC, _doc_with(promotion_monitors=None))
    bad = _sync()
    del bad["requirements"][0]["promotion_monitors"]
    assert _errors(SYNC, bad)
    two = copy.deepcopy(mons[0])
    two["monitor_ref"] = "P9"
    two["decision"] = {"method": "exact_count_v1", "min_samples": 5}
    ok = _doc_with(promotion_monitors=[mons[0], two])
    assert not _errors(SYNC, ok)
    # declaration order is significant: the digest depends on the order
    swapped = _doc_with(promotion_monitors=[two, mons[0]])
    assert not _errors(SYNC, swapped)
    assert specification_digest.document_digest(ok) != specification_digest.document_digest(swapped)
    schema = load_json(DOMAIN / "requirement_schema.json")
    assert "declaration order is significant" in schema["properties"]["promotion_monitors"]["description"]
    for mutate in (
        lambda m: m.update(monitor_ref="gate_80"),
        lambda m: m.update(name="gate_80"),
        lambda m: m["decision"].update(method="rate_bound"),
        lambda m: m["decision"].update(min_samples="30"),
        lambda m: m["decision"].update(min_samples=0),
        lambda m: m["decision"].update(confidence=0.95),
        lambda m: m["decision"].update(model="free text"),
        lambda m: m["evidence"].update(source="notes"),
        lambda m: m.pop("evidence"),
        lambda m: m.pop("decision"),
    ):
        mon = copy.deepcopy(mons[0])
        mutate(mon)
        assert _errors(SYNC, _doc_with(promotion_monitors=[mon])), mon
    for method in ("clopper_pearson_exact_v1", "clopper_pearson_rational_v2", "exact_aggregate_v1", "exact_count_v1"):
        mon = copy.deepcopy(mons[0])
        mon["decision"]["method"] = method
        assert not _errors(SYNC, _doc_with(promotion_monitors=[mon])), method


def test_realization_revision_fields():
    doc = _sync()
    z = doc["realizations"][0]
    assert not _errors(SYNC, doc)
    assert z["implementation"] == [{"tuned_variable": "T1"}] and z["checker"]
    # no Metric thresholds or combination rule on the Realization
    for key in ("metric_ref", "threshold", "combination_rule", "limit", "verdict"):
        assert _errors(SYNC, {**doc, "realizations": [{**z, key: "x"}, *doc["realizations"][1:]]})
    # status is optional and closed; absent means stale
    no_status = copy.deepcopy(doc)
    no_status["realizations"][0].pop("status", None)
    assert not _errors(SYNC, no_status)
    for bad in ("draft", "retired", "other"):
        assert _errors(SYNC, {**doc, "realizations": [{**z, "status": bad}, *doc["realizations"][1:]]})
    schema = load_json(DOMAIN / "realization_schema.json")
    assert "status" not in schema["required"] and "stale" in schema["description"]

    def with_(**kw):
        return {**doc, "realizations": [{**z, **kw}, *doc["realizations"][1:]]}

    # implementation: exactly one of a Tuned variable local ref or a code identifier
    assert not _errors(SYNC, with_(implementation=[{"code": "pkg.mod:fn"}, {"tuned_variable": "T2"}]))
    assert not _errors(SYNC, with_(implementation=[]))
    for bad in ([{"tuned_variable": "T1", "code": "b"}], [{}], [{"code": "has space"}], [{"code": "x" * 129}], [{"function_name": "f"}]):
        assert _errors(SYNC, with_(implementation=bad)), bad
    for ok in ("agents/handler.py", "pkg/mod.py:Cls.method", "a-b/c_d.e.py", "handler.py"):
        assert not _errors(SYNC, with_(implementation=[{"code": ok}])), ok
    for bad_code in ("/etc/passwd", "../x.py", "a/../x.py", "./x.py", "a/./x.py", "a//b.py", "a/",
                     "a b.py", "a.py\n", "a\nb.py", "a/b.py:", "a/b.py:-x", "a\\b.py", "x" * 129):
        assert _errors(SYNC, with_(implementation=[{"code": bad_code}])), repr(bad_code)
    # the checker is the catalogue checker or a hosted token
    assert not _errors(SYNC, with_(checker="traigent.refusal.v1"))
    assert _errors(SYNC, with_(checker="customer:M4"))
    # evaluator_version_id: required, nullable, a UUID
    assert not _errors(SYNC, with_(evaluator_version_id=None))
    assert _errors(SYNC, with_(evaluator_version_id="0f8fad5b-d9cb-469f-a165-70867728950e\n"))
    assert _errors(SYNC, with_(evaluator_version_id="not-a-uuid"))
    missing = copy.deepcopy(doc)
    del missing["realizations"][0]["evaluator_version_id"]
    assert _errors(SYNC, missing)
    # tagged counts by partition
    assert _errors(SYNC, with_(example_counts={"tuning": 1}))
    assert _errors(SYNC, with_(example_counts={"tuning": 1, "holdout": 1, "other": 1}))
    # missing_part is a closed list over TVL's parts
    assert not _errors(SYNC, with_(missing_part=["implementation", "checker", "examples"]))
    for bad in (["tests"], ["checker", "checker"], "checker"):
        assert _errors(SYNC, with_(missing_part=bad)), bad


def test_vectors_cover_a_stale_realization_with_missing_parts():
    vector = next(v for v in VECTORS["vectors"] if v["name"] == "stale_realization_with_missing_parts")
    z = vector["input"]["realizations"][0]
    assert "status" not in z and z["missing_part"] == ["implementation", "checker", "examples"]
    assert z["evaluator_version_id"] is None and z["implementation"] == []


def test_every_operation_has_one_identical_closed_404_body():
    paths = _paths()
    want = {"$ref": "./specification_error_schema.json#/definitions/SpecificationNotFound"}
    seen = 0
    for path, item in paths.items():
        for method, op in item.items():
            assert op["responses"]["404"]["content"]["application/json"]["schema"] == want, (
                method,
                path,
            )
            seen += 1
    assert seen == 7
    errors = load_json(DOMAIN / "specification_error_schema.json")["definitions"]
    node = errors["SpecificationNotFound"]
    assert node["additionalProperties"] is False
    assert node["properties"]["error"]["const"] == "specification_not_found"
    assert node["properties"]["error_code"]["enum"] == ["specification_not_found"]
    # no second not-found body exists in the family
    assert [k for k in errors if "NotFound" in k] == ["SpecificationNotFound"]


TRIPLE = ("content_class", "content_fp1", "content_location")


def test_realization_content_group_is_all_or_none_in_request_and_read_item():
    for rel, make in (("specification/realization_schema.json", None), (REAL_ITEM, _real_item)):
        def build(drop=()):
            if make is None:
                z = copy.deepcopy(_sync()["realizations"][0])
            else:
                z = make()
            return {k: v for k, v in z.items() if k not in drop}

        full = build()
        assert all(k in full for k in TRIPLE)
        assert not _errors(rel, full)  # all three
        assert not _errors(rel, build(drop=TRIPLE))  # none: a Realization with no text
        for keep in range(1, 3):
            for kept in itertools.combinations(TRIPLE, keep):  # any one or two alone
                dropped = tuple(k for k in TRIPLE if k not in kept)
                assert _errors(rel, build(drop=dropped)), (rel, kept)


def test_requirement_content_group_stays_required():
    for kind in ("requirements",):
        for field in TRIPLE:
            doc = _sync()
            del doc[kind][0][field]
            assert _errors(SYNC, doc), field
        doc = _sync()
        for field in TRIPLE:
            del doc[kind][0][field]
        assert _errors(SYNC, doc)


def test_a_document_with_realizations_without_text_is_a_valid_vector():
    vector = next(v for v in VECTORS["vectors"] if v["name"] == "realizations_without_text")
    doc = vector["input"]
    assert doc["realizations"] and not any(set(TRIPLE) & set(z) for z in doc["realizations"])
    assert not _errors(SYNC, doc)
    assert binding_outcome(doc) is None
    assert specification_digest.document_digest(doc) == vector["expected_document_digest"]


def test_content_fp1_and_realization_descriptions_state_the_optional_group():
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]["ContentFp1"]
    assert "absent means no text" in common["description"]
    assert "present means the Realization has text" in common["description"]
    for file in ("realization_schema.json", "specification_realization_item_schema.json"):
        text = load_json(DOMAIN / file)["description"]
        assert "optional as a group" in text and "none when it has no text" in text


def test_implementation_ref_names_a_tuned_variable_by_local_ref_only():
    doc = _sync()
    z = doc["realizations"][0]

    def errors_for(impl):
        return _errors(SYNC, {**doc, "realizations": [{**z, "implementation": impl}, *doc["realizations"][1:]]})

    assert not errors_for([{"tuned_variable": "T1"}])
    # the name of a Tuned variable is never sent, and the old key is gone
    for bad in ("temperature", "t1", "T0", "T01", "T1234567", "T1\n"):
        assert errors_for([{"tuned_variable": bad}]), bad
    for value in ("T1", "temperature", "a.b"):
        assert errors_for([{"variable": value}]), value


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


def test_tuned_variable_ref_is_a_local_tool_id_never_checked_for_presence():
    vector = next(v for v in VECTORS["vectors"] if any(
        {"tuned_variable": "T1"} in r["implementation"] for r in v["input"]["realizations"]
    ))
    assert not _errors(SYNC, vector["input"])
    assert "tuned_variable" not in {k for key in ("requirements", "realizations") for e in vector["input"][key] for k in e if k != "implementation"}
    put = _paths()[BASE]["put"]["description"]
    # refs resolved within the document must be present; T<n> is exempt
    assert "resolved within the submitted document (R<n>, Z<n> or P<n>)" in put
    assert "T<n>" in put and "never checked for presence" in put and "never a dangling_local_ref" in put
    err = load_json(DOMAIN / "specification_error_schema.json")["definitions"]["DanglingLocalRef"]["description"]
    assert "T<n> is never checked for presence" in err


def _all_objects(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _all_objects(value)
    elif isinstance(node, list):
        for value in node:
            yield from _all_objects(value)


def test_sync_documents_carry_no_wording_property():
    wording = {"text", "statement", "description", "name", "wording"}
    for file in ("requirement_schema.json", "realization_schema.json"):
        schema = load_json(DOMAIN / file)
        assert schema["additionalProperties"] is False, file
        for obj in _all_objects(schema):
            if isinstance(obj.get("properties"), dict):
                assert not wording & set(obj["properties"]), (file, wording & set(obj["properties"]))
        assert not wording & set(schema["properties"]), file
    real = load_json(DOMAIN / "realization_schema.json")
    assert set(real["properties"]) == {
        "local_ref", "requirement_ref", "requirement_revision", "revision", "status", "implementation",
        "checker", "evaluator_version_id", "example_counts", "missing_part", "lint_state",
        "content_class", "content_fp1", "content_location",
    }
    z = _sync()["realizations"][0]
    for field in sorted(wording):
        assert _errors(SYNC, {**_sync(), "realizations": [{**z, field: "wording"}]}), field
        doc = _sync()
        doc["requirements"][0][field] = "wording"
        assert _errors(SYNC, doc), field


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


CURSOR = "specification/specification_common_schema.json"


def _cursor_errors(value):
    schema = {"$ref": "https://schemas.traigent.ai/" + CURSOR + "#/definitions/Cursor"}
    return list(Draft7Validator(schema, registry=REGISTRY).iter_errors(value))


def test_the_specification_cursor_is_the_padded_base64url_dot_64_hex_form():
    assert not _cursor_errors("eyJhIjoxfQ==." + "a" * 64)
    assert not _cursor_errors("eyJhIjoxfQ." + "0" * 64)
    assert _cursor_errors("eyJhIjoxfQ==." + "a" * 32)
    assert _cursor_errors("eyJhIjoxfQ==." + "A" * 64)
    assert _cursor_errors("eyJhIjoxfQ==." + "a" * 64 + "\n")
    assert _cursor_errors("x" * (4096 - 64) + "." + "a" * 64)
    assert not _cursor_errors("x" * (4096 - 65) + "." + "a" * 64)


def test_no_specification_document_points_at_the_fleet_cursor_or_page():
    for path in DOMAIN.glob("*.json"):
        text = path.read_text()
        assert "fleet_observe_responses_schema.json#/definitions/Cursor" not in text, path.name
        assert "fleet_observe_responses_schema.json#/definitions/Page" not in text, path.name


def test_list_pages_accept_the_specification_cursor():
    page = {"limit": 10, "next_cursor": "eyJhIjoxfQ==." + "a" * 64, "has_more": True}
    schema = {"$ref": "https://schemas.traigent.ai/" + CURSOR + "#/definitions/Page"}
    assert not list(Draft7Validator(schema, registry=REGISTRY).iter_errors(page))
    page["next_cursor"] = "eyJhIjoxfQ." + "a" * 32
    assert list(Draft7Validator(schema, registry=REGISTRY).iter_errors(page))
