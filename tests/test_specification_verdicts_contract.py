"""Specification verdicts contract: closed documents, route, vectors, closed refusals."""

import copy
import json

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import build_registry, load_json
from tests.test_specification_verdict_evidence import (  # noqa: F401  (tvl is the shared TVL-loading fixture)
    ZERO,
    ZERO_MON,
    _to_schema_verdict,
    _tvl_outcome,
    tvl,
)
from traigent_schema import specification_digest
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
DOMAIN = S / "specification"
DATA = S.parent / "data" / "specification"
REGISTRY = build_registry()
VECTORS = load_json(DATA / "verdict_vectors.json")
BASE = "/api/v1/projects/{project_id}/agents/{agent_ref}/specification"
PATH = BASE + "/runs/{configuration_run_ref}/verdicts"
REQUEST = "specification/specification_verdicts_request_schema.json"
ITEM = "specification/specification_verdict_item_schema.json"
PAGE = "specification/specification_verdict_page_schema.json"
RESPONSE = "specification/specification_verdicts_response_schema.json"
ERRORS = "specification/specification_error_schema.json"

# Copied exactly from RFC 0014 (verdict set: summary line 11; reasons: table lines 60, 61, 64).
VERDICTS = ["met", "not_met", "design_too_small", "not_shown", "no_decision"]
REASONS = ["engine_required", "incomplete", "aggregate_precision_limit"]


def _errors(rel, body, pointer=""):
    schema = load_json(S / rel)
    schema = {**schema, "$id": "https://schemas.traigent.ai/" + rel}
    if pointer:
        schema = {"$ref": "https://schemas.traigent.ai/" + rel + pointer}
    return list(Draft7Validator(schema, registry=REGISTRY).iter_errors(body))


def _vec(name):
    return copy.deepcopy(next(v for v in VECTORS["vectors"] if v["name"] == name)["input"])


def test_the_closed_sets_are_copied_exactly_from_the_rfc():
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    assert common["RequirementVerdict"]["enum"] == VERDICTS
    assert common["NoDecisionReason"]["enum"] == REASONS


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["name"])
def test_vectors_validate_and_digests_recompute(vector):
    assert not _errors(REQUEST, vector["input"]), vector["name"]
    assert specification_digest.verdicts_digest(vector["input"]) == vector["expected_set_digest"]


def test_vectors_cover_all_five_outputs():
    seen = set()
    for vec in VECTORS["vectors"]:
        for entry in vec["input"]["verdicts"]:
            for mon in entry["monitors"]:
                ev = mon["evidence"]
                if ev["form"] == "count":
                    assert ev["n"] >= ev["k"]
            seen.add(entry["verdict"])
    assert seen == set(VERDICTS)


def test_digest_framing_and_sensitivity():
    body = _vec("all_five_outputs")
    assert specification_digest.verdicts_preimage(body).startswith(
        b"traigent.specification.verdicts.v1\x00"
    )
    first = specification_digest.verdicts_digest(body)
    body["specification_revision"] += 1
    assert specification_digest.verdicts_digest(body) != first


def _entry(body):
    return body["verdicts"][0]


def test_unknown_verdict_is_rejected():
    body = _vec("only_met")
    _entry(body)["verdict"] = "ok"
    assert _errors(REQUEST, body)
    body = _vec("only_met")
    _entry(body)["monitors"][0]["verdict"] = "NoDecision(incomplete)"
    assert _errors(REQUEST, body)


def test_unknown_reason_is_rejected():
    body = _vec("only_no_decision")
    _entry(body)["reason"] = "too_few_examples"
    assert _errors(REQUEST, body)
    body = _vec("only_no_decision")
    _entry(body)["monitors"][1]["reason"] = "insufficient"
    assert _errors(REQUEST, body)


def test_reason_missing_on_no_decision_is_rejected():
    body = _vec("only_no_decision")
    del _entry(body)["reason"]
    assert _errors(REQUEST, body)
    body = _vec("only_no_decision")
    del _entry(body)["monitors"][1]["reason"]
    assert _errors(REQUEST, body)


@pytest.mark.parametrize("verdict", [v for v in VERDICTS if v != "no_decision"])
def test_reason_present_on_any_other_verdict_is_rejected(verdict):
    body = _vec("only_met")
    _entry(body)["verdict"] = verdict
    _entry(body)["reason"] = "incomplete"
    assert _errors(REQUEST, body)
    body = _vec("only_met")
    _entry(body)["monitors"][0]["verdict"] = verdict
    _entry(body)["monitors"][0]["reason"] = "incomplete"
    assert _errors(REQUEST, body)


@pytest.mark.parametrize("reason", REASONS)
def test_every_reason_is_accepted_with_no_decision(reason):
    body = _vec("only_no_decision")
    _entry(body)["reason"] = reason
    assert not _errors(REQUEST, body)


def test_n_below_k_is_not_expressible_and_the_description_says_so():
    body = _vec("only_met")
    _entry(body)["monitors"][0]["evidence"].update(n=1, k=5)
    assert not _errors(REQUEST, body)  # JSON Schema cannot compare two instance values
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    text = common["CountEvidence"]["description"]
    assert "k <= n" in text and "cannot be expressed in JSON Schema" in text
    assert "verdict_body_invalid" in text and "verdict_join_mismatch" not in text


@pytest.mark.parametrize("where", ["body", "entry", "monitor"])
def test_extra_properties_are_rejected(where):
    body = _vec("only_met")
    target = {"body": body, "entry": _entry(body), "monitor": _entry(body)["monitors"][0]}[where]
    target["statement"] = "free text"
    assert _errors(REQUEST, body)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.pop("specification_revision"),
        lambda b: b.pop("verdicts"),
        lambda b: _entry(b).pop("monitors"),
        lambda b: _entry(b).update(monitors=[]),
        lambda b: _entry(b).pop("requirement_revision"),
        lambda b: _entry(b)["monitors"][0].pop("evidence"),
        lambda b: _entry(b)["monitors"][0]["evidence"].update(k=-1),
        lambda b: _entry(b)["monitors"][0]["evidence"].update(k=1.5),
        lambda b: _entry(b).update(requirement_ref="R0"),
        lambda b: _entry(b)["monitors"][0].update(monitor_ref="P1\n"),
    ],
)
def test_other_violations_are_rejected(mutate):
    body = _vec("only_met")
    mutate(body)
    assert _errors(REQUEST, body)


def test_read_item_and_page_are_closed_and_carry_the_same_rules():
    item = {
        "requirement_id": "req_" + "b" * 32,
        "requirement_revision": 1,
        "realization_id": "rlz_" + "c" * 32,
        "realization_revision": 1,
        "monitors": [{"monitor_ref": "P1", "verdict": "no_decision", "reason": "incomplete", "evidence": {"form": "count", "n": 3, "k": 0, "u": 0, "pl": 0, "complete": False}}],
        "verdict": "no_decision",
        "reason": "incomplete",
        "verification_status": "unverified",
    }
    assert not _errors(ITEM, item)
    page = {
        "success": True,
        "message": "Verdicts retrieved",
        "data": {
            "specification_revision_id": "spr_" + "a" * 32,
            "set_digest": "sha256:" + "0" * 64,
            "verification_status": "unverified",
            "items": [item],
            "page": {"next_cursor": None, "limit": 20, "has_more": False},
        },
    }
    assert _errors(PAGE, page) == []
    for mutate in (
        lambda i: i.pop("reason"),
        lambda i: i.update(reason="other"),
        lambda i: i.update(extra=1),
        lambda i: i["monitors"][0].update(verdict="met"),
    ):
        bad = copy.deepcopy(item)
        mutate(bad)
        assert _errors(ITEM, bad)
    ok = copy.deepcopy(item)
    ok.update(verdict="met")
    del ok["reason"]
    ok["monitors"][0].update(verdict="met")
    del ok["monitors"][0]["reason"]
    assert not _errors(ITEM, ok)


def test_put_response_is_closed():
    body = {
        "success": True,
        "message": "Verdicts stored",
        "data": {"specification_revision_id": "spr_" + "a" * 32, "set_digest": "sha256:" + "0" * 64, "verdict_count": 5, "verification_status": "unverified"},
    }
    assert not _errors(RESPONSE, body)
    body["data"]["note"] = "x"
    assert _errors(RESPONSE, body)


def _ops():
    return load_json(DOMAIN / "specification_endpoints.json")["paths"][PATH]


def test_route_operations_and_statuses():
    ops = _ops()
    assert set(ops) == {"put", "get"}
    assert ops["put"]["operationId"] == "specification.put_verdicts"
    assert ops["get"]["operationId"] == "specification.get_verdicts"
    put = ops["put"]
    assert set(put["responses"]) == {"200", "201", "400", "401", "403", "404", "409", "413", "422", "429", "500", "503"}
    run_param = next(p for p in put["parameters"] if p["name"] == "configuration_run_ref")
    assert run_param["in"] == "path" and run_param["required"] is True
    assert put["requestBody"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "specification_verdicts_request_schema.json"
    )
    names = {
        r["$ref"].rsplit("/", 1)[1]
        for r in put["responses"]["422"]["content"]["application/json"]["schema"]["anyOf"]
    }
    assert names == {
        "VerdictBodyInvalid",
        "VerdictDuplicateRequirement",
        "VerdictWithoutBinding",
        "VerdictMonitorsIncomplete",
        "VerdictEvidenceFormMismatch",
    }
    assert put["responses"]["409"]["content"]["application/json"]["schema"]["$ref"].endswith("/VerdictsConflict")
    assert ops["get"]["responses"]["200"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "specification_verdict_page_schema.json"
    )
    for status in ("401", "404", "429", "500", "503"):
        assert status in ops["get"]["responses"]
    # nothing on the read emits a 403: a viewer or a caller outside the run access rule is the masked 404
    assert "403" not in ops["get"]["responses"]


def test_masked_404_is_the_family_body_on_both_operations():
    ops = _ops()
    for op in ops.values():
        ref = op["responses"]["404"]["content"]["application/json"]["schema"]["$ref"]
        assert ref.endswith("specification_error_schema.json#/definitions/SpecificationNotFound")
    assert "SpecificationNotFound" in ops["put"]["description"]
    assert "absence is never reported as met" in ops["get"]["description"]


@pytest.mark.parametrize(
    "name,code,status",
    [
        ("VerdictWithoutBinding", "verdict_without_binding", 422),
        ("VerdictDuplicateRequirement", "verdict_duplicate_requirement", 422),
        ("VerdictMonitorsIncomplete", "verdict_monitors_incomplete", 422),
        ("VerdictEvidenceFormMismatch", "verdict_evidence_form_mismatch", 422),
        ("VerdictsConflict", "verdicts_conflict", 409),
    ],
)
def test_refusal_bodies_are_closed_and_echo_nothing(name, code, status):
    schema = load_json(DOMAIN / "specification_error_schema.json")["definitions"][name]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["error"]["const"] == code
    assert schema["properties"]["error_code"]["enum"] == [code]
    assert schema["description"].startswith(f"{status}:")
    body = {
        "success": False,
        "message": schema["properties"]["message"]["const"],
        "error": code,
        "error_code": code,
    }
    assert not _errors(ERRORS, body, "#/definitions/" + name)
    body["details"] = {"requirement_ref": "R1"}
    assert _errors(ERRORS, body, "#/definitions/" + name)


def test_the_new_documents_are_content_class_lint_roots_and_the_route_is_registered():
    text = (S.parent.parent / "scripts" / "content_class_lint.py").read_text()
    for rel in (ITEM, PAGE, REQUEST, RESPONSE):
        assert f'"{rel}"' in text
    assert "./specification/specification_endpoints.json" in json.dumps(load_json(S / "mep_endpoints.json"))


RUN_REF = "specification/specification_common_schema.json#/definitions/ConfigurationRunRef"
ISSUED_REFS = ["configuration_run_" + "a" * 32, "trial_" + "0123456789abcdef"]
# the verdict routes accept only an issued reference: exactly the two issued forms
GOOD_REFS = list(ISSUED_REFS)
BAD_REFS = [
    "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d",
    "cfg_vauthz_abc123",
    "a" * 100,
    "run.v2",
    "configuration_run_" + "a" * 32 + "\n",
    "trial_" + "a" * 16 + "\n",
    "a" * 101,
    "",
    "_leading_underscore",
    "-leading-hyphen",
    "has space",
    "trailing\n",
    "tab\there",
    "nul\x00byte",
    "del\x7fchar",
    "a/b",
    "../etc",
    "a..b",
    "a.b",
    "caf\u00e9",
]
# not accepted by the published trial-reference schema (the two issued forms are)
NEAR_MISS_ISSUED = [
    "configuration_run_" + "A" * 32,
    "configuration_run_" + "a" * 31,
    "configuration_run_" + "a" * 33,
    "trial_" + "A" * 16,
    "trial_" + "a" * 15,
    "trial_" + "a" * 17,
    "experiment_run_" + "a" * 32,
]


def _run_param(op):
    return next(p for p in _ops()[op]["parameters"] if p["name"] == "configuration_run_ref")


def _run_param_schema(op):
    return next(p for p in _ops()[op]["parameters"] if p["name"] == "configuration_run_ref")["schema"]


@pytest.mark.parametrize("op", ["put", "get"])
def test_run_id_accepts_only_the_two_issued_forms_and_refuses_the_rest(op):
    ref = _run_param_schema(op)
    assert ref["$ref"].endswith("#/definitions/ConfigurationRunRef")
    for good in GOOD_REFS:
        assert _errors("specification/specification_common_schema.json", good, "#/definitions/ConfigurationRunRef") == []
    for bad in BAD_REFS:
        assert _errors("specification/specification_common_schema.json", bad, "#/definitions/ConfigurationRunRef"), bad


def test_both_issued_forms_match_the_published_trial_reference_pattern():
    published = load_json(S / "analytics" / "experiment_run_trial_ref_schema.json")
    for good in ISSUED_REFS:
        assert not _errors("analytics/experiment_run_trial_ref_schema.json", good)
    published_errs = [bool(_errors("analytics/experiment_run_trial_ref_schema.json", b)) for b in NEAR_MISS_ISSUED]
    assert all(published_errs) and published["maxLength"] == 50


def test_run_ref_is_one_closed_anchored_node_with_the_column_length():
    node = load_json(S / "specification" / "specification_common_schema.json")["definitions"]["ConfigurationRunRef"]
    assert node["type"] == "string" and node["maxLength"] <= 100
    assert node["x-content-class"] == "opaque_ref"
    assert ".*" not in json.dumps(node)


ISSUED_MALFORMED = [
    "configuration_run_" + "A" * 32,
    "configuration_run_" + "a" * 31,
    "configuration_run_" + "a" * 33,
    "configuration_run_" + "g" * 32,
    "trial_" + "A" * 16,
    "trial_" + "a" * 15,
    "trial_" + "a" * 17,
    "run.v2",
    "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d",
    "",
    "configuration_run_" + "a" * 32 + "\n",
    "trial_" + "a" * 16 + "\n",
]


@pytest.mark.parametrize("op", ["put", "get"])
def test_the_run_path_parameter_uses_the_issued_ref_definition(op):
    assert _run_param_schema(op) == {"$ref": "./specification_common_schema.json#/definitions/ConfigurationRunRef"}


@pytest.mark.parametrize("good", ISSUED_REFS)
def test_issued_ref_definition_accepts_each_issued_form(good):
    assert _errors("specification/specification_common_schema.json", good, "#/definitions/ConfigurationRunRef") == []


@pytest.mark.parametrize("bad", ISSUED_MALFORMED)
def test_issued_ref_definition_refuses_everything_else(bad):
    assert _errors("specification/specification_common_schema.json", bad, "#/definitions/ConfigurationRunRef"), repr(bad)


def test_duplicate_requirement_refusal_is_documented_on_the_put():
    put = _ops()["put"]
    assert "verdict_duplicate_requirement" in put["description"]
    assert "verdict_duplicate_requirement" in put["responses"]["422"]["description"]
    assert "array order" in put["description"] and "verdicts_conflict" in put["description"]


def test_put_description_names_the_check_order_and_the_evidence_form_rule():
    put = _ops()["put"]["description"]
    assert "verdict_evidence_form_mismatch" in put and "limit form" in put
    assert put.index("(4) Each monitor's evidence form") < put.index("(5) The run has no verdict set yet")
    assert "verdict_monitor_kind_unsupported" not in put
    for n in range(1, 7):
        assert f"({n})" in put


def _tiebreak_monitors():
    # One zero_tolerance Requirement, count evidence on both monitors (TVL checks u/pl before complete).
    # P1 alone is incomplete (TVL: no_decision(incomplete)); P2 alone has u=1 (TVL: no_decision(engine_required)).
    return [
        {"monitor_ref": "P1", "verdict": "no_decision", "reason": "incomplete",
         "evidence": {"form": "count", "n": 8, "k": 0, "u": 0, "pl": 0, "complete": False}},
        {"monitor_ref": "P2", "verdict": "no_decision", "reason": "engine_required",
         "evidence": {"form": "count", "n": 8, "k": 0, "u": 1, "pl": 0, "complete": True}},
    ]


def test_tiebreak_fixture_uses_the_zero_tolerance_count_form():
    for monitor in _tiebreak_monitors():
        assert monitor["evidence"]["form"] == "count"
        assert isinstance(monitor["evidence"]["complete"], bool), monitor["monitor_ref"]


def test_tiebreak_fixture_verdicts_are_what_tvl_gives(tvl):
    for monitor in _tiebreak_monitors():
        outcome = _tvl_outcome(monitor["evidence"])
        result = tvl.evaluate_promotion_monitor(ZERO, ZERO_MON, outcome)
        assert _to_schema_verdict(result, outcome["n"], ZERO, ZERO_MON) == (monitor["verdict"], monitor["reason"]), monitor["monitor_ref"]


def test_the_join_reason_is_the_first_declared_no_decision_monitor_not_payload_order(tvl):
    from tvl.requirement_verdict import join_requirement_verdicts, monitor_minimum, requirement_verdict

    first, second = _tiebreak_monitors()
    words = {}
    for monitor in (first, second):
        outcome = _tvl_outcome(monitor["evidence"])
        result = tvl.evaluate_promotion_monitor(ZERO, ZERO_MON, outcome)
        words[monitor["monitor_ref"]] = requirement_verdict(result, outcome["n"], monitor_minimum(ZERO, ZERO_MON))
    assert join_requirement_verdicts([words["P1"], words["P2"]]) == "NoDecision(incomplete)"  # declaration order
    assert join_requirement_verdicts([words["P2"], words["P1"]]) == "NoDecision(engine_required)"  # payload order would differ
    body = _vec("only_no_decision")
    entry = _entry(body)
    entry["monitors"] = [second, first]  # reverse of declaration order
    entry["verdict"], entry["reason"] = "no_decision", "incomplete"
    assert not _errors(REQUEST, body)
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    assert "declaration order" in json.dumps(common["RequirementVerdictEntry"])


def test_put_documents_the_complete_rule_and_the_closed_body_refusal():
    put = _ops()["put"]
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    for text in (put["description"], common["CountEvidence"]["description"]):
        assert "null for rate_bound" in text and "boolean for zero_tolerance" in text
        assert "verdict_evidence_form_mismatch" in text
    refs = {r["$ref"].rsplit("/", 1)[1] for r in put["responses"]["422"]["content"]["application/json"]["schema"]["anyOf"]}
    assert "VerdictBodyInvalid" in refs
    assert "verdict_body_invalid" in put["description"] and "verdict_body_invalid" in put["responses"]["422"]["description"]
    body = load_json(DOMAIN / "specification_error_schema.json")["definitions"]["VerdictBodyInvalid"]
    assert body["additionalProperties"] is False and "details" not in body["properties"]
    assert body["properties"]["error_code"]["enum"] == ["verdict_body_invalid"]
    ok = {"success": False, "message": "Verdict body invalid", "error": "verdict_body_invalid", "error_code": "verdict_body_invalid"}
    assert not _errors(ERRORS, ok, "#/definitions/VerdictBodyInvalid")
    assert _errors(ERRORS, {**ok, "details": {"field": "n"}}, "#/definitions/VerdictBodyInvalid")
    assert "permanently" in put["description"]


def _all_descriptions(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "description" and isinstance(value, str):
                yield value
            else:
                yield from _all_descriptions(value)
    elif isinstance(node, list):
        for item in node:
            yield from _all_descriptions(item)


BOUNDARY_PHRASE = "is not representable, and a local tool must not push it"


EXPECTED_COUNT_EVIDENCE = (
    "The count record TVL reads for a rate_bound or zero_tolerance Requirement: n examples, k failing"
    " units, u unresolved units, pl units at the precision limit, all integers of at least 0. "
    "complete is the zero_tolerance completeness flag: null for rate_bound, a boolean for "
    "zero_tolerance (TVL ignores it for rate_bound, so a boolean there is refused). On the wire, for "
    "zero_tolerance an outcome with no complete flag is sent as complete: false, which TVL treats the same way, giving "
    "no_decision with reason incomplete; for rate_bound complete is always null, and false there is a form mismatch. "
    "complete is never absent on the wire. The body does not"
    " carry the limit form, so the server's evidence-form check covers complete and refuses a "
    "mismatch with the closed 422 verdict_evidence_form_mismatch. The rule k <= n cannot be expressed"
    " in JSON Schema. An invalid count outcome (k > n, or a negative or non-integer count) is not "
    "representable, and a local tool must not push it: the server refuses k > n and a negative count, or a "
    "count not written as a JSON integer token "
    "(1.0 and 1e0 included), is refused with the closed 422 verdict_body_invalid (a structural check, made "
    "without recomputing any verdict); a refused body "
    "stores nothing. Counts above the Schema's Count maximum are refused, never truncated."
)


def test_boundary_of_representable_outcomes_is_stated_once():
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    missing = common["MissingEvidence"]["description"]
    assert "No outcome was recorded" in missing and "invalid" not in missing and "{}" not in missing
    texts = [t for path in sorted(DOMAIN.glob("*.json")) for t in _all_descriptions(load_json(path))]
    holders = [t for t in texts if BOUNDARY_PHRASE in t]
    assert holders == [common["CountEvidence"]["description"]]
    assert common["CountEvidence"]["description"] == EXPECTED_COUNT_EVIDENCE
    rule = holders[0]
    assert "verdict_join_mismatch" not in rule and "verdict_body_invalid" in rule and "stores nothing" in rule
    assert sum(t.count("a refused body stores nothing") for t in texts) == 1
    put = _ops()["put"]["description"]
    assert "Which count outcomes are representable is defined once, in CountEvidence." in put
    assert "must not push" not in put


@pytest.mark.parametrize("bad", [-1, 1.5, "2", None])
def test_negative_and_non_integer_counts_fail_the_request_schema(bad):
    for field in ("n", "k", "u", "pl"):
        body = _vec("only_met")
        _entry(body)["monitors"][0]["evidence"][field] = bad
        assert _errors(REQUEST, body), (field, bad)


EXPECTED_400 = (
    "invalid_request. Closed envelope; nothing is echoed. A malformed request: the body is absent, is not parseable "
    "JSON, or is valid JSON that is not an object (an array, string, number, boolean or null), the content type is "
    "wrong, or the query string carries a provider credential (the last is answered before the route, for every "
    "caller alike). A body that is a JSON object and fails the request schema, an unknown field included, "
    "is the 422 verdict_body_invalid, not this."
)
EXPECTED_422 = (
    "One of verdict_body_invalid (a JSON object body that fails the request schema; a body that is valid JSON but "
    "not an object is the 400 invalid_request instead), verdict_without_binding, verdict_duplicate_requirement, "
    "verdict_monitors_incomplete, verdict_evidence_form_mismatch; each body is closed and echoes nothing."
)
NON_OBJECT_BODY_TEXT = (
    "For an authorized caller, an absent body, or a body that is valid JSON but not an object (an array, "
    "string, number, boolean or null), is refused with the closed 400 invalid_request, never 422."
)
SCHEMA_FAIL_BODY_TEXT = (
    "For an authorized caller, a JSON object body that fails the request schema (for example a count above the "
    "Count maximum, or missing evidence with the verdict met) is refused before checks (2) to (6) with the closed "
    "422 verdict_body_invalid"
)


def test_a_body_that_is_not_a_json_object_is_the_400_and_never_the_422_by_exact_text():
    put = _ops()["put"]
    assert put["responses"]["422"]["description"] == EXPECTED_422
    assert NON_OBJECT_BODY_TEXT in put["description"]
    assert SCHEMA_FAIL_BODY_TEXT in put["description"]
    assert "A body that parses but fails the request schema" not in put["responses"]["400"]["description"]
    assert "400" in put["responses"]


def test_400_and_422_descriptions_are_disjoint_about_unknown_fields():
    put = _ops()["put"]
    assert put["responses"]["400"]["description"] == EXPECTED_400
    body = load_json(DOMAIN / "specification_error_schema.json")["definitions"]["VerdictBodyInvalid"]
    assert "an unknown field is refused with 422, never 400" in body["description"]


def test_the_linked_422_definition_names_the_non_object_400_like_its_endpoint():
    body = load_json(DOMAIN / "specification_error_schema.json")["definitions"]["VerdictBodyInvalid"]
    assert "a JSON object body that fails the request schema" in body["description"]
    assert "valid JSON but not an object is the 400 invalid_request" in body["description"]
    assert "the verdicts body fails the request schema" not in body["description"]


@pytest.mark.parametrize("verdict,reason", [("met", None), ("not_met", None), ("not_shown", None), ("no_decision", "incomplete")])
def test_the_read_item_allows_missing_evidence_only_with_design_too_small(verdict, reason):
    monitor = {"monitor_ref": "P1", "verdict": verdict, "evidence": {"form": "missing"}}
    item = {
        "requirement_id": "req_" + "b" * 32, "requirement_revision": 1,
        "realization_id": "rlz_" + "c" * 32, "realization_revision": 1,
        "monitors": [monitor], "verdict": verdict, "verification_status": "unverified",
    }
    if reason:
        monitor["reason"] = item["reason"] = reason
    assert _errors(ITEM, item), verdict
    monitor["verdict"] = item["verdict"] = "design_too_small"
    monitor.pop("reason", None)
    item.pop("reason", None)
    assert not _errors(ITEM, item)


# ---------------------------------------------------------------- verdicts are client attestations

VERIFICATION_STATUS_DESCRIPTION = (
    "Verdicts are client attestations; the server stores them unverified. A later certificate issuance "
    "verifies them; until then every read reports unverified."
)


def _read_item():
    return {
        "requirement_id": "req_" + "b" * 32, "requirement_revision": 1,
        "realization_id": "rlz_" + "c" * 32, "realization_revision": 1,
        "monitors": [{"monitor_ref": "P1", "verdict": "met",
                      "evidence": {"form": "count", "n": 9, "k": 0, "u": 0, "pl": 0, "complete": None}}],
        "verdict": "met",
        "verification_status": "unverified",
    }


def test_verification_status_enum_and_description_are_pinned_by_exact_text():
    status = load_json(DOMAIN / "specification_common_schema.json")["definitions"]["VerificationStatus"]
    assert status["enum"] == ["unverified"]
    assert status["description"] == VERIFICATION_STATUS_DESCRIPTION
    assert status["x-content-class"] == "closed_enum"


def test_every_read_shape_requires_verification_status():
    ref = "./specification_common_schema.json#/definitions/VerificationStatus"
    item = load_json(DOMAIN / "specification_verdict_item_schema.json")
    page = load_json(DOMAIN / "specification_verdict_page_schema.json")["properties"]["data"]
    put_ok = load_json(DOMAIN / "specification_verdicts_response_schema.json")["properties"]["data"]
    for shape in (item, page, put_ok):
        assert "verification_status" in shape["required"]
        assert shape["properties"]["verification_status"] == {"$ref": ref}
    assert not _errors(ITEM, _read_item())


@pytest.mark.parametrize("bad", ["verified", "unverified ", None, True, ""])
def test_an_item_with_a_wrong_verification_status_fails(bad):
    item = _read_item()
    item["verification_status"] = bad
    assert _errors(ITEM, item)


def test_an_item_without_verification_status_fails():
    item = _read_item()
    del item["verification_status"]
    assert _errors(ITEM, item)


@pytest.mark.parametrize("shape", ["page", "response"])
def test_a_set_level_read_without_or_with_verified_status_fails(shape):
    data = {"specification_revision_id": "spr_" + "a" * 32, "set_digest": "sha256:" + "0" * 64,
            "verification_status": "unverified"}
    if shape == "page":
        data.update(items=[_read_item()], page={"next_cursor": None, "limit": 20, "has_more": False})
        envelope, rel = {"success": True, "message": "Verdicts retrieved", "data": data}, PAGE
    else:
        data["verdict_count"] = 1
        envelope, rel = {"success": True, "message": "Verdicts stored", "data": data}, RESPONSE
    assert not _errors(rel, envelope)
    data["verification_status"] = "verified"
    assert _errors(rel, envelope)
    del data["verification_status"]
    assert _errors(rel, envelope)


def test_the_put_request_does_not_accept_verification_status():
    body = _vec("only_met")
    body["verification_status"] = "unverified"
    assert _errors(REQUEST, body)
    body = _vec("only_met")
    _entry(body)["verification_status"] = "unverified"
    assert _errors(REQUEST, body)


def test_k_greater_than_n_is_refused_as_body_invalid_not_a_join_mismatch():
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    text = common["CountEvidence"]["description"]
    assert "the server refuses k > n and a negative count" in text
    assert "closed 422 verdict_body_invalid" in text
    put = _ops()["put"]["description"]
    assert "a count above the Count maximum, or missing evidence with the verdict met" in put
    assert (
        "The request schema accepts a count with k greater than n; the server refuses it with the same 422 "
        "verdict_body_invalid." in put
    )
    assert "a count with k greater than n, or" not in put and "greater than n fails" not in put


def test_verdict_join_mismatch_appears_nowhere_in_the_specification_schemas():
    for path in sorted(DOMAIN.glob("*.json")):
        text = path.read_text()
        assert "verdict_join_mismatch" not in text, path.name
        assert "VerdictJoinMismatch" not in text, path.name
        assert "join mismatch" not in text.lower(), path.name


def test_the_put_states_attestation_and_no_recompute_at_upload():
    put = _ops()["put"]["description"]
    assert "Verdicts are client attestations: the server stores them as sent and does not recompute them at upload." in put
    assert "recomputes" not in put and "TVL reference implementation" not in put
    info = load_json(DOMAIN / "specification_endpoints.json")["info"]["description"]
    assert "TVL reference revision" not in info


ROLE_DENIAL_TEXT = (
    "and so does a project member without the editor role: a member who lacks the editor role "
    "receives the masked 404 SpecificationNotFound, the same as a non-member, never 403."
)
RUN_ID_TEXT = (
    "The configuration run the verdicts judge, named by its issued configuration_run_ref only, in one of exactly two shapes: a configuration-run reference (configuration_run_ plus 32 lowercase hex) or a trial reference (trial_ plus 16 lowercase hex). Any other value that is a non-empty single URL path segment, including an internal row id or an optimizer-supplied id, gets the same masked 404 as an unknown run, as does a value naming no accessible run, including a run that is not this Agent's in this project and tenant. An empty value, or a value containing `/` (encoded or not), is not a single path segment: it does not reach this route and gets the service's generic 404 instead."
)


def test_put_role_denial_is_the_masked_404_by_exact_text():
    assert ROLE_DENIAL_TEXT in _ops()["put"]["description"]


@pytest.mark.parametrize("op", ["put", "get"])
def test_run_id_description_is_pinned_by_exact_text(op):
    assert _run_param(op)["description"] == RUN_ID_TEXT


def test_put_check_numbering_ends_at_six():
    put = _ops()["put"]["description"]
    assert "refused before checks (2) to (6) with the closed 422 verdict_body_invalid" in put
    assert "(2) to (7)" not in put and "(7)" not in put


def test_no_specification_endpoint_text_says_a_viewer_or_insufficient_role_gets_403():
    import re

    bad = re.compile(r"(viewer|insufficient|role|permission)[^.]{0,120}\b403\b|\b403\b[^.]{0,120}(viewer|insufficient|role|permission)", re.I)
    found = []
    for path in sorted(DOMAIN.glob("*endpoints*.json")):
        for text in _all_descriptions(load_json(path)):
            for sentence in re.split(r"(?<=[.;])\s", text):
                if bad.search(sentence) and not re.search(r"\b(never|not|instead of) 403\b", sentence):
                    found.append((path.name, sentence[:80]))
    assert found == []


def test_verdict_paths_name_the_run_parameter_configuration_run_ref_by_exact_text():
    base = "/api/v1/projects/{project_id}/agents/{agent_ref}/specification/runs/{configuration_run_ref}/verdicts"
    paths = load_json(DOMAIN / "specification_endpoints.json")["paths"]
    verdict_paths = [p for p in paths if p.endswith("/verdicts")]
    assert verdict_paths == [base]
    assert PATH == base
    for op in ("put", "get"):
        params = paths[base][op]["parameters"]
        path_names = [p["name"] for p in params if p["in"] == "path"]
        assert "configuration_run_ref" in path_names
        assert "run_id" not in path_names


RUN_ACCESS_PUT = (
    "The existing configuration-run access policy also applies: the caller must be allowed to write the run under "
    "the run routes' own rule, which is parent-experiment ownership in a shared tenant plus, for an API key, its experiment scope: "
    "a key whose scope is project-wide has run access across the project with no grant; a grant-scoped key needs a grant for the run's experiment with the matching write permission, and a grant-scoped key with zero grants is refused. A caller who passes the project and agent checks but not the run access rule receives "
    "the masked 404 and nothing is written."
)
RUN_ACCESS_GET = (
    "The existing configuration-run access policy also applies: the caller must be allowed to read the run under "
    "the run routes' own rule, which is parent-experiment ownership in a shared tenant plus, for an API key, its experiment scope: "
    "a key whose scope is project-wide has run access across the project with no grant; a grant-scoped key needs a grant for the run's experiment with the matching read permission, and a grant-scoped key with zero grants is refused. A caller who passes the project and agent checks but not the run access rule receives "
    "the masked 404."
)
PRE_ROUTE_PUT = (
    "Two app-wide checks run before any route and answer every caller alike, echoing nothing: the 413 for an "
    "oversized body and the 400 for a provider credential in the query string. Inside the route, authorization and "
    "scope are resolved first: the masked 404 precedes every body and query check, so any caller the masked 404 "
    "covers receives that 404 even with a schema-invalid body that is not oversized; 422 applies only to an "
    "authorized caller."
)
PRE_ROUTE_GET = (
    "One app-wide check runs before any route and answers every caller alike, echoing nothing: the 400 for a "
    "provider credential in the query string. Inside the route, the masked 404 precedes every query check."
)
FORBIDDEN_PUT = (
    "The one 403 forbidden is for a signed service token, which cannot make this write: it is answered before the "
    "store is reached and nothing is written."
)


def test_both_verdict_routes_state_the_run_access_policy_by_exact_text():
    ops = _ops()
    assert RUN_ACCESS_PUT in ops["put"]["description"]
    assert RUN_ACCESS_GET in ops["get"]["description"]
    assert "the caller may write it under the run access rule above" in ops["put"]["description"]


def test_pre_route_checks_are_separated_from_in_route_validation_by_exact_text():
    ops = _ops()
    assert PRE_ROUTE_PUT in ops["put"]["description"]
    assert PRE_ROUTE_GET in ops["get"]["description"]
    for op in ops.values():
        assert "even with an oversized" not in op["description"]
    assert ops["put"]["responses"]["413"]["description"].endswith("Answered before the route, for every caller alike.")


def test_the_403_is_stated_on_the_put_and_absent_from_the_get():
    ops = _ops()
    assert FORBIDDEN_PUT in ops["put"]["description"]
    assert "signed service token" in ops["put"]["responses"]["403"]["description"]
    assert "403" not in ops["get"]["responses"]
    assert "403" not in ops["get"]["description"]


def test_shared_run_ref_vectors_match_the_definition():
    cases = VECTORS["run_ref_cases"]
    assert cases["pattern"] == load_json(S / "specification" / "specification_common_schema.json")["definitions"]["ConfigurationRunRef"]["pattern"]
    for good in cases["accepted"]:
        assert _errors("specification/specification_common_schema.json", good, "#/definitions/ConfigurationRunRef") == []
    for bad in cases["refused"]:
        assert _errors("specification/specification_common_schema.json", bad, "#/definitions/ConfigurationRunRef"), repr(bad)


def _is_single_segment(value: str) -> bool:
    return value != "" and "/" not in value and "%2f" not in value.lower()


def test_run_ref_vectors_separate_the_masked_404_from_the_generic_404():
    cases = VECTORS["run_ref_cases"]
    ref = "specification/specification_common_schema.json"
    # refused: a non-empty single path segment that reaches the route and gets the masked 404
    assert cases["refused"] and all(_is_single_segment(v) for v in cases["refused"])
    # generic_404: never reaches the route; every one fails the schema, none is a single non-empty segment
    generic = cases["generic_404"]
    assert not any(_is_single_segment(v) for v in generic)
    assert not set(generic) & set(cases["refused"])
    for v in generic:
        assert _errors(ref, v, "#/definitions/ConfigurationRunRef"), repr(v)
    # the four shapes the contract tells apart are all present
    assert "" in generic
    assert any("/" in v for v in generic)
    assert any("%2F" in v for v in generic) and any("%2f" in v for v in generic)


def test_run_ref_vector_description_promises_the_masked_404_only_for_a_single_segment():
    text = VECTORS["description"]
    assert (
        "any value in refused is a non-empty single path segment, including an internal row id or an "
        "optimizer-supplied id, and gets the same masked 404 as an unknown run; any value in generic_404 is an "
        "empty value or a value that is not a single path segment (a literal or an encoded slash), does not reach "
        "the verdict route, and gets the service's generic 404 instead, not the masked 404."
    ) in text
    assert "any value in refused, including" not in text



def test_put_text_states_the_400_and_422_body_rules():
    text = _ops()["put"]["description"]
    assert "an absent body, or a body that is valid JSON but not an object" in text
    assert (
        "a JSON object whose specification_revision is missing, is not an integer or is below 1, and a "
        "verdicts item that carries any key outside the closed verdict item shape, a value of the wrong "
        "type or a value outside a closed enum; no client key or value is echoed in any error body"
    ) in text


@pytest.mark.parametrize("case", VECTORS["body_cases"], ids=lambda c: c["name"])
def test_body_cases_pin_the_400_and_the_422(case):
    if case["status"] == 400:
        assert case["error"] == "invalid_request"
        assert not isinstance(case["body"], dict)
        return
    assert case["status"] == 422 and case["error"] == "verdict_body_invalid"
    assert isinstance(case["body"], dict)
    assert _errors(REQUEST, case["body"]), case["name"]


def test_body_cases_cover_every_stated_refusal():
    names = {c["name"] for c in VECTORS["body_cases"]}
    assert {
        "absent_body",
        "array_body",
        "revision_missing",
        "revision_not_integer",
        "revision_below_one",
        "item_unknown_key",
        "item_wrong_type",
        "item_unknown_enum",
    } <= names
