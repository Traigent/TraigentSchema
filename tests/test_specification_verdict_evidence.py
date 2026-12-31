"""Specification verdict evidence: each monitor entry carries TVL's own counts record.

Oracle tests written from the RFC tables and from TVL only. Positive vectors are PUT body monitor entries
that must validate and whose verdict TVL computes; negatives must be rejected. The server stores verdicts as
client attestations and does not recompute them at upload: these tests document what a later verifier computes.
"""

import copy
import importlib
import json
import os
import re
import subprocess
import sys

import pytest
from jsonschema import Draft7Validator

from tests._schema_refs import build_registry, load_json
from traigent_schema.specification_digest import verdicts_digest
from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
DOMAIN = S / "specification"
REGISTRY = build_registry()
REQUEST = "specification/specification_verdicts_request_schema.json"
PATH = "/api/v1/projects/{project_id}/agents/{agent_ref}/specification/runs/{configuration_run_ref}/verdicts"
TVL_CLONE = os.environ.get("TRAIGENT_TVL_REPO")
SKIP_REASON = "TRAIGENT_TVL_REPO is not set to a TVL clone; verdict recomputation skipped"

# TVL document form: the limits are numbers, as TVL reads them.
RATE = {"kind": "rate_bound", "max_rate": 0.1}
RATE_MON = {"decision": {"min_samples": 5, "false_alarm_budget": 0.05, "confidence": 0.8}}
ZERO = {"kind": "zero_tolerance"}
ZERO_MON = {"decision": {"min_samples": 5}}
AGG_SUM = {"kind": "aggregate_bound", "aggregate": {"op": "sum"}, "bound": {"lte": "10"}}
AGG_MEAN = {"kind": "aggregate_bound", "aggregate": {"op": "mean"}, "bound": {"lte": "2"}}
TVL_REVISION = "2725949ec41f384a4530dab5417431a30be99c3b"


def _count(n, k, u=0, pl=0, complete=None):
    return {"form": "count", "n": n, "k": k, "u": u, "pl": pl, "complete": complete}


def _agg(n, total, complete=True):
    return {"form": "aggregate", "n": n, "sum": total, "complete": complete}


# name, requirement, monitor, evidence, schema verdict, reason, TVL outcome for the recompute (None = no direct call)
VECTORS = [
    ("met_rate", RATE, RATE_MON, _count(20, 0), "met", None, {"n": 20, "k": 0}),
    ("not_met_zero_tolerance", ZERO, ZERO_MON, _count(8, 1, complete=True), "not_met", None, {"n": 8, "k": 1, "complete": True}),
    ("engine_required_unresolved", RATE, RATE_MON, _count(20, 0, u=2), "no_decision", "engine_required", {"n": 20, "k": 0, "u": 2}),
    ("incomplete_aggregate", AGG_SUM, {}, _agg(4, "3", complete=False), "no_decision", "incomplete", {"n": 4, "sum": "3", "complete": False}),
    ("insufficient_rate_n_below_m", RATE, RATE_MON, _count(3, 0), "design_too_small", None, {"n": 3, "k": 0}),
    ("inconclusive_not_shown", RATE, RATE_MON, _count(20, 3), "not_shown", None, {"n": 20, "k": 3}),
    ("aggregate_precision_limit", AGG_SUM, {}, _agg(4, None), "no_decision", "aggregate_precision_limit", None),  # recomputed by test_a_null_sum_is_exactly_a_sum_tvl_could_not_parse
    ("missing_outcome", RATE, RATE_MON, {"form": "missing"}, "design_too_small", None, None),
    ("zero_tolerance_complete_false", ZERO, ZERO_MON, _count(8, 0, complete=False), "no_decision", "incomplete", {"n": 8, "k": 0, "complete": False}),
    ("mean_aggregate_met", AGG_MEAN, {}, _agg(5, "9"), "met", None, {"n": 5, "sum": "9", "complete": True}),
    ("sum_aggregate_not_met", AGG_SUM, {}, _agg(5, "11"), "not_met", None, {"n": 5, "sum": "11", "complete": True}),
    ("u_positive_engine_required", ZERO, ZERO_MON, _count(8, 0, u=1, complete=True), "no_decision", "engine_required", {"n": 8, "k": 0, "u": 1, "complete": True}),
    ("inconclusive_n_below_min_k", RATE, RATE_MON, _count(10, 0), "design_too_small", None, {"n": 10, "k": 0}),
]


def _errors(rel, body, pointer=""):
    schema = load_json(S / rel)
    schema = {**schema, "$id": "https://schemas.traigent.ai/" + rel}
    if pointer:
        schema = {"$ref": "https://schemas.traigent.ai/" + rel + pointer}
    return list(Draft7Validator(schema, registry=REGISTRY).iter_errors(body))


def _body(evidence, verdict, reason=None):
    monitor = {"monitor_ref": "P1", "verdict": verdict, "evidence": copy.deepcopy(evidence)}
    entry = {"requirement_ref": "R1", "requirement_revision": 1, "monitors": [monitor], "verdict": verdict}
    if reason:
        monitor["reason"] = reason
        entry["reason"] = reason
    return {"specification_revision": 1, "verdicts": [entry]}


def _mon(body):
    return body["verdicts"][0]["monitors"][0]


def _vector_body(vec):
    _, _, _, evidence, verdict, reason, _ = vec
    return _body(evidence, verdict, reason)


# ---------------------------------------------------------------- schema: positives


def test_the_vectors_cover_every_row_of_the_rfc_table_and_the_extras():
    assert len(VECTORS) >= 11
    assert {v[4] for v in VECTORS} == {"met", "not_met", "design_too_small", "not_shown", "no_decision"}
    assert {v[5] for v in VECTORS if v[5]} == {"engine_required", "incomplete", "aggregate_precision_limit"}


@pytest.mark.parametrize("vec", VECTORS, ids=lambda v: v[0])
def test_positive_vector_validates(vec):
    assert not _errors(REQUEST, _vector_body(vec)), vec[0]


# ---------------------------------------------------------------- schema: negatives


def _neg_missing_with_met():
    return _body({"form": "missing"}, "met")


def _neg_negative_u():
    return _body(_count(5, 0, u=-1), "met")


def _neg_sum_null_not_met():
    return _body(_agg(5, None), "not_met")


def _neg_extra_key():
    body = _body(_count(5, 0), "met")
    _mon(body)["evidence"]["note"] = "x"
    return body


def _neg_free_text_sum():
    return _body(_agg(5, "about ten"), "met")


def _neg_old_top_level_counts():
    body = _body(_count(5, 0), "met")
    ev = _mon(body).pop("evidence")
    _mon(body).update(n=ev["n"], k=ev["k"])
    return body


def _neg_old_counts_beside_evidence():
    body = _body(_count(5, 0), "met")
    _mon(body).update(n=5, k=0)
    return body


def _neg_unknown_form():
    return _body({"form": "ratio", "n": 5, "k": 0}, "met")


def _neg_no_evidence():
    body = _body(_count(5, 0), "met")
    del _mon(body)["evidence"]
    return body


def _neg_missing_with_extra_count():
    body = _body({"form": "missing"}, "design_too_small")
    _mon(body)["evidence"]["n"] = 0
    return body


def _neg_count_missing_u():
    body = _body(_count(5, 0), "met")
    del _mon(body)["evidence"]["u"]
    return body


def _neg_aggregate_missing_complete():
    body = _body(_agg(5, "3"), "met")
    del _mon(body)["evidence"]["complete"]
    return body


def _neg_aggregate_complete_null():
    return _body(_agg(5, "3", complete=None), "met")


# Server-only negatives (k > n, and a form that does not follow the Requirement's limit form) are not
# schema cases: the server refuses them.
NEGATIVES = [
    _neg_missing_with_met,
    _neg_negative_u,
    _neg_sum_null_not_met,
    _neg_extra_key,
    _neg_free_text_sum,
    _neg_old_top_level_counts,
    _neg_old_counts_beside_evidence,
    _neg_unknown_form,
    _neg_no_evidence,
    _neg_missing_with_extra_count,
    _neg_count_missing_u,
    _neg_aggregate_missing_complete,
    _neg_aggregate_complete_null,
]


@pytest.mark.parametrize("make", NEGATIVES, ids=lambda f: f.__name__)
def test_negative_is_rejected(make):
    assert _errors(REQUEST, make())


def test_sum_null_is_allowed_only_with_the_precision_limit_reason():
    assert not _errors(REQUEST, _body(_agg(5, None), "no_decision", "aggregate_precision_limit"))
    assert _errors(REQUEST, _body(_agg(5, None), "no_decision", "incomplete"))


NULL_SUM_CASES = [
    # complete, n, the one verdict and reason TVL gives an unparseable sum there
    (False, 4, "no_decision", "incomplete"),
    (True, 0, "design_too_small", None),
    (True, 4, "no_decision", "aggregate_precision_limit"),
]
ALL_VERDICTS = [
    ("met", None),
    ("not_met", None),
    ("not_shown", None),
    ("design_too_small", None),
    ("no_decision", "incomplete"),
    ("no_decision", "engine_required"),
    ("no_decision", "aggregate_precision_limit"),
]


@pytest.mark.parametrize("complete,n,verdict,reason", NULL_SUM_CASES)
def test_a_null_sum_allows_exactly_the_one_verdict_tvl_gives_there(complete, n, verdict, reason):
    evidence = _agg(n, None, complete=complete)
    for candidate in ALL_VERDICTS:
        body = _body(evidence, *candidate)
        assert bool(_errors(REQUEST, body)) is (candidate != (verdict, reason)), candidate
        item = {
            "requirement_id": "req_" + "0" * 32,
            "requirement_revision": 1,
            "realization_id": "rlz_" + "0" * 32,
            "realization_revision": 1,
            "monitors": [_mon(body)],
            "verdict": candidate[0],
            "verification_status": "unverified",
        }
        if candidate[1]:
            item["reason"] = candidate[1]
        errors = _errors("specification/specification_verdict_item_schema.json", item)
        assert bool(errors) is (candidate != (verdict, reason)), (candidate, errors[:1])


# TVL's numeric-length limit at the pinned revision, pinned here as data; a TVL-gated test reads it from source.
TVL_NUMERIC_LIMIT = 256


def test_the_sum_is_tvls_decimal_grammar_with_its_length_limit():
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    agg_sum = common["AggregateSum"]
    assert agg_sum["maxLength"] == TVL_NUMERIC_LIMIT
    limit = TVL_NUMERIC_LIMIT

    def accepted(raw):
        return not _errors(REQUEST, _body(_agg(4, raw), "met"))

    assert accepted("0.0000001")
    assert accepted("0")
    assert accepted("9" * limit)
    assert accepted("1" + "0" * (limit - 3) + ".5")
    assert not accepted("9" * (limit + 1))
    for raw in ("1e5", "-1", "+1", "01", "1.", ".5", "1.5.2", "", " 1", "1\n", "about ten", "1,5", "NaN"):
        assert not accepted(raw), raw


def test_the_pinned_numeric_limit_is_the_one_in_tvl_source(tvl):
    assert _numeric_limit() == TVL_NUMERIC_LIMIT


# sample, whether TVL's decimal parser accepts it within its limit (pinned data; the TVL-gated test below checks it)
SUM_SAMPLES = [
    ("0", True), ("0.5", True), ("10", True), ("007", False), ("1e5", False), ("-1", False), ("1.", False),
    (".5", False), ("", False), ("abc", False), ("9" * TVL_NUMERIC_LIMIT, True),
    ("9" * (TVL_NUMERIC_LIMIT + 1), False), ("1\n", False), ("0.0000001", True),
]


def test_the_sum_pattern_accepts_exactly_the_pinned_samples():
    pattern = re.compile(load_json(DOMAIN / "specification_common_schema.json")["definitions"]["AggregateSum"]["pattern"])
    for raw, accepted in SUM_SAMPLES:
        assert bool(pattern.search(raw) and len(raw) <= TVL_NUMERIC_LIMIT) is accepted, raw


def test_the_sum_pattern_accepts_what_tvl_parses_up_to_its_limit(tvl):
    from tvl.runtime_aggregate import _decimal

    pattern = re.compile(load_json(DOMAIN / "specification_common_schema.json")["definitions"]["AggregateSum"]["pattern"])
    limit = _numeric_limit()
    samples = ["0", "0.5", "10", "007", "1e5", "-1", "1.", ".5", "", "abc", "9" * limit, "9" * (limit + 1), "1\n", "0.0000001"]
    for raw in samples:
        tvl_parses = False
        try:
            tvl_parses = _decimal(raw) is not None
        except Exception:
            tvl_parses = False  # over the limit: TVL's precision-limit result
        assert bool(pattern.search(raw) and len(raw) <= limit) is tvl_parses, raw


def test_a_count_above_the_count_maximum_is_refused_not_truncated():
    common = load_json(DOMAIN / "specification_common_schema.json")["definitions"]
    top = common["Count"]["maximum"]
    assert top == 1000000000
    assert not _errors(REQUEST, _body(_count(top, 0), "met"))
    assert _errors(REQUEST, _body(_count(top + 1, 0), "met"))
    assert _errors(REQUEST, _body(_agg(top + 1, "3"), "met"))
    for name in ("CountEvidence", "AggregateEvidence"):
        assert "refused, never truncated" in common[name]["description"]


def test_missing_is_allowed_only_with_design_too_small():
    for verdict in ("met", "not_met", "not_shown"):
        assert _errors(REQUEST, _body({"form": "missing"}, verdict)), verdict
    assert _errors(REQUEST, _body({"form": "missing"}, "no_decision", "incomplete"))


# ---------------------------------------------------------------- refusal bodies


def test_verdict_evidence_form_mismatch_refusal_exists_and_is_closed():
    schema = load_json(DOMAIN / "specification_error_schema.json")["definitions"]["VerdictEvidenceFormMismatch"]
    assert schema["additionalProperties"] is False
    assert schema["properties"]["error"]["const"] == "verdict_evidence_form_mismatch"
    assert schema["properties"]["error_code"]["enum"] == ["verdict_evidence_form_mismatch"]
    assert schema["description"].startswith("422:")
    body = {
        "success": False,
        "message": schema["properties"]["message"]["const"],
        "error": "verdict_evidence_form_mismatch",
        "error_code": "verdict_evidence_form_mismatch",
    }
    assert not _errors("specification/specification_error_schema.json", body, "#/definitions/VerdictEvidenceFormMismatch")
    body["details"] = {"requirement_ref": "R1"}
    assert _errors("specification/specification_error_schema.json", body, "#/definitions/VerdictEvidenceFormMismatch")


def test_verdict_monitor_kind_unsupported_is_gone_everywhere():
    errors = load_json(DOMAIN / "specification_error_schema.json")
    assert "VerdictMonitorKindUnsupported" not in errors["definitions"]
    put = load_json(DOMAIN / "specification_endpoints.json")["paths"][PATH]["put"]
    refs = {r["$ref"].rsplit("/", 1)[1] for r in put["responses"]["422"]["content"]["application/json"]["schema"]["anyOf"]}
    assert "VerdictMonitorKindUnsupported" not in refs
    assert "VerdictEvidenceFormMismatch" in refs
    for rel in ("specification_endpoints.json", "specification_error_schema.json", "specification_common_schema.json"):
        assert "verdict_monitor_kind_unsupported" not in (DOMAIN / rel).read_text()


# ---------------------------------------------------------------- TVL recomputation


@pytest.fixture(scope="module")
def tvl(tmp_path_factory):
    if not TVL_CLONE:
        pytest.skip(SKIP_REASON)
    probe = subprocess.run(
        ["git", "-C", TVL_CLONE, "cat-file", "-e", TVL_REVISION + "^{commit}"], capture_output=True, text=True
    )
    if probe.returncode != 0:
        pytest.skip(SKIP_REASON)
    target = tmp_path_factory.mktemp("tvl_source")
    archive = subprocess.run(
        ["git", "-C", TVL_CLONE, "archive", TVL_REVISION, "python/tvl"], capture_output=True, check=True
    ).stdout
    subprocess.run(["tar", "-x", "-C", str(target)], input=archive, check=True)
    saved = {k: v for k, v in sys.modules.items() if k == "tvl" or k.startswith("tvl.")}
    sys.path.insert(0, str(target / "python"))
    for name in [m for m in sys.modules if m == "tvl" or m.startswith("tvl.")]:
        del sys.modules[name]
    try:
        # Yield, not return: the tests import tvl submodules lazily, so the tmp copy stays live until teardown.
        yield importlib.import_module("tvl.promotion_monitor")
    finally:
        for name in [m for m in sys.modules if m == "tvl" or m.startswith("tvl.")]:
            del sys.modules[name]
        sys.modules.update(saved)
        sys.path.remove(str(target / "python"))


def _wire_verdict(word):
    """TVL writes NoDecision(<reason>); the wire carries no_decision and the reason."""
    match = re.fullmatch(r"NoDecision\((.*)\)", word)
    return ("no_decision", match.group(1)) if match else (word, None)


def _to_schema_verdict(result, n, req, mon):
    """A monitor answer to the wire verdict, by TVL's own requirement_verdict and monitor_minimum."""
    from tvl.requirement_verdict import monitor_minimum, requirement_verdict

    return _wire_verdict(requirement_verdict(result, n, monitor_minimum(req, mon)))


@pytest.mark.parametrize(
    "vec", [v for v in VECTORS if v[6] is not None or v[3]["form"] == "missing"], ids=lambda v: v[0]
)
def test_tvl_recomputes_each_positive_vectors_verdict(tvl, vec):
    name, req, mon, evidence, verdict, reason, outcome = vec
    if evidence["form"] == "missing":
        result = _gate_missing_outcome(tvl, req, mon)
        assert result["counts"] == {}
        assert _to_schema_verdict(result, 0, req, mon) == (verdict, reason), name
        return
    result = tvl.evaluate_promotion_monitor(req, mon, outcome)
    got = _to_schema_verdict(result, outcome["n"], req, mon)
    assert got == (verdict, reason), name
    # The evidence recorded in the entry is exactly the record TVL read.
    if evidence["form"] == "count":
        assert {k: evidence[k] for k in ("n", "k", "u", "pl")} == result["counts"]
        if req["kind"] == "zero_tolerance":
            assert evidence["complete"] is outcome["complete"]
        else:
            assert evidence["complete"] is None
    else:
        assert result["counts"]["n"] == evidence["n"]
        assert result["counts"]["complete"] is evidence["complete"]
        if evidence["sum"] is not None:
            assert result["counts"]["sum"] == evidence["sum"]


def test_a_missing_outcome_is_design_too_small_by_the_rfc_row():
    rows = [v for v in VECTORS if v[3]["form"] == "missing"]
    assert rows and all(v[4] == "design_too_small" and v[5] is None for v in rows)


def _gate_missing_outcome(tvl_module, requirement, monitor):
    """Run TVL's public promotion gate with a bound promotion monitor whose outcome is omitted."""
    from tvl.promotion import epsilon_pareto_gate

    req = {"name": "R1", **requirement}
    mon = {"name": "M1", "phase": "promotion", "requirement": "R1", **monitor}
    candidate = {"objective_values": {}, "monitor_outcomes": {}}
    _, evidence = epsilon_pareto_gate(
        {"objective_values": {}}, candidate, {}, [], requirements=[req], monitors=[mon]
    )
    return evidence["promotion_monitors"]["M1"]


@pytest.mark.parametrize("requirement,monitor", [(RATE, RATE_MON), (ZERO, ZERO_MON)], ids=["rate_bound", "zero_tolerance"])
def test_tvl_gate_runs_the_missing_outcome_branch_and_the_missing_vector_agrees(tvl, requirement, monitor):
    result = _gate_missing_outcome(tvl, requirement, monitor)
    assert (result["verdict"], result["reason"]) == ("UNKNOWN", "insufficient")
    assert result["counts"] == {}
    got = _to_schema_verdict(result, 0, requirement, monitor)
    assert got == ("design_too_small", None)
    assert result["requirement_verdict"] == "design_too_small"
    vec = next(v for v in VECTORS if v[0] == "missing_outcome")
    assert vec[3] == {"form": "missing"}
    assert (vec[4], vec[5]) == got


def _numeric_limit():
    """TVL's numeric-length limit, read from its source (never copied)."""
    src = subprocess.run(
        ["git", "-C", TVL_CLONE, "show", TVL_REVISION + ":python/tvl/runtime_aggregate.py"],
        capture_output=True, text=True, check=True,
    ).stdout
    match = re.search(r"^_MAX_NUMERIC_CHARS\s*=\s*(\d+)", src, re.M)
    assert match
    return int(match.group(1))


def test_a_null_sum_is_exactly_a_sum_tvl_could_not_parse(tvl):
    from tvl.runtime_aggregate import promotion_aggregate_verdict

    limit = _numeric_limit()
    unparseable = {"malformed": "abc", "over_long": "9" * (limit + 1), "empty": ""}
    for label, raw in unparseable.items():
        result = promotion_aggregate_verdict(AGG_SUM, {"n": 4, "sum": raw, "complete": True})
        assert (result["verdict"], result["reason"]) == ("UNKNOWN", "aggregate_precision_limit"), label
    # A parseable sum at the limit is not a precision-limit result.
    assert promotion_aggregate_verdict(AGG_SUM, {"n": 4, "sum": "9" * limit, "complete": True})["reason"] is None
    # TVL checks complete and n before it parses: the verdict an unparseable sum gets in each case.
    for complete, n, verdict, reason in NULL_SUM_CASES:
        for raw in unparseable.values():
            result = promotion_aggregate_verdict(AGG_SUM, {"n": n, "sum": raw, "complete": complete})
            assert _to_schema_verdict(result, n, AGG_SUM, {}) == (verdict, reason), (complete, n, raw)
    # The null-sum vector's verdict equals what TVL returns for every unparseable class.
    vec = next(v for v in VECTORS if v[0] == "aggregate_precision_limit")
    assert vec[3]["sum"] is None
    assert (vec[4], vec[5]) == _to_schema_verdict(
        promotion_aggregate_verdict(AGG_SUM, {"n": 4, "sum": unparseable["malformed"], "complete": True}), 4, AGG_SUM, {}
    )


# ---------------------------------------------------------------- every shared vector, recomputed by TVL

SHARED = load_json(get_schemas_dir().parent / "data" / "specification" / "verdict_vectors.json")
EVIDENCE_FORM = {"rate_bound": "count", "zero_tolerance": "count", "aggregate_bound": "aggregate"}


def _vector_requirements():
    for vec in SHARED["vectors"]:
        limits = vec["limits"]
        assert set(limits) == {e["requirement_ref"] for e in vec["input"]["verdicts"]}, vec["name"]
        for entry in vec["input"]["verdicts"]:
            yield vec["name"], entry, limits[entry["requirement_ref"]]


def test_monitor_refs_are_unique_within_each_requirement_verdict_and_the_description_says_so():
    assert "Monitor refs are unique within each Requirement verdict, not across the request" in SHARED["description"]
    assert "unique within each request" not in SHARED["description"]
    for vec in SHARED["vectors"]:
        for entry in vec["input"]["verdicts"]:
            refs = [m["monitor_ref"] for m in entry["monitors"]]
            assert len(refs) == len(set(refs)), (vec["name"], entry["requirement_ref"])
            declared = [item["monitor_ref"] for item in vec["limits"][entry["requirement_ref"]]["monitors"]]
            assert sorted(declared) == sorted(refs), (vec["name"], entry["requirement_ref"])


def test_two_requirement_verdicts_may_each_use_the_same_monitor_ref():
    vec = next(v for v in SHARED["vectors"] if v["name"] == "same_monitor_refs_in_two_requirements")
    verdicts = vec["input"]["verdicts"]
    assert len(verdicts) == 2
    refs = [{m["monitor_ref"] for m in e["monitors"]} for e in verdicts]
    assert "P1" in refs[0] and "P1" in refs[1]
    assert not _errors(REQUEST, vec["input"])
    assert vec["expected_set_digest"] == verdicts_digest(vec["input"])


def _tvl_outcome(evidence):
    if evidence["form"] == "aggregate":
        # A null sum stands for an unparseable sum (the stated recompute rule): TVL is fed a string it rejects.
        total = UNPARSEABLE_SUM if evidence["sum"] is None else evidence["sum"]
        return {"n": evidence["n"], "sum": total, "complete": evidence["complete"]}
    out = {key: evidence[key] for key in ("n", "k", "u", "pl")}
    if evidence["complete"] is not None:
        out["complete"] = evidence["complete"]
    return out


@pytest.mark.parametrize("name,entry,limit", list(_vector_requirements()), ids=lambda x: x if isinstance(x, str) else None)
def test_tvl_recomputes_every_monitor_and_requirement_verdict_of_every_vector(tvl, name, entry, limit):
    from tvl.requirement_verdict import join_requirement_verdicts, monitor_minimum, requirement_verdict

    req = {key: value for key, value in limit.items() if key != "monitors"}
    assert isinstance(limit["monitors"], list), name  # declaration order is the array order
    declared = [item["monitor_ref"] for item in limit["monitors"]]
    decisions = {item["monitor_ref"]: {k: v for k, v in item.items() if k != "monitor_ref"} for item in limit["monitors"]}
    by_ref = {m["monitor_ref"]: m for m in entry["monitors"]}
    assert set(by_ref) == set(declared), (name, entry["requirement_ref"])
    words = []
    for ref in declared:
        monitor, mon = by_ref[ref], decisions[ref]
        evidence = monitor["evidence"]
        assert evidence["form"] in (EVIDENCE_FORM[req["kind"]], "missing"), (name, ref)
        if evidence["form"] == "missing":
            result, n = _gate_missing_outcome(tvl, req, mon), 0
            assert result["counts"] == {}, (name, ref)
        else:
            if req["kind"] == "zero_tolerance":
                assert isinstance(evidence["complete"], bool), (name, ref)
            elif req["kind"] == "rate_bound":
                assert evidence["complete"] is None, (name, ref)
            outcome = _tvl_outcome(evidence)
            result, n = tvl.evaluate_promotion_monitor(req, mon, outcome), outcome["n"]
        word = requirement_verdict(result, n, monitor_minimum(req, mon))
        assert _wire_verdict(word) == (monitor["verdict"], monitor.get("reason")), (name, ref)
        words.append(word)
    assert _wire_verdict(join_requirement_verdicts(words)) == (entry["verdict"], entry.get("reason")), (name, entry["requirement_ref"])


def test_two_distinct_no_decision_reasons_on_one_requirement_the_first_declared_wins():
    vec = next(v for v in SHARED["vectors"] if v["name"] == "two_no_decision_reasons_first_declared_wins")
    entry = vec["input"]["verdicts"][0]
    limit = vec["limits"][entry["requirement_ref"]]
    reasons = {m["monitor_ref"]: m["reason"] for m in entry["monitors"]}
    assert sorted(reasons.values()) == ["engine_required", "incomplete"]
    declared = [item["monitor_ref"] for item in limit["monitors"]]
    assert declared != [m["monitor_ref"] for m in entry["monitors"]]  # payload order is not declaration order
    assert entry["reason"] == reasons[declared[0]]


def test_the_first_declared_reason_is_tvls_join_order(tvl):
    vec = next(v for v in SHARED["vectors"] if v["name"] == "two_no_decision_reasons_first_declared_wins")
    entry = vec["input"]["verdicts"][0]
    limit = vec["limits"][entry["requirement_ref"]]
    declared = [item["monitor_ref"] for item in limit["monitors"]]
    # The pinned TVL join, fed the words in declaration order, gives the entry's reason; the other order does not.
    from tvl.requirement_verdict import join_requirement_verdicts, monitor_minimum, requirement_verdict

    req = {key: value for key, value in limit.items() if key != "monitors"}
    words = {}
    for item in limit["monitors"]:
        mon = {k: v for k, v in item.items() if k != "monitor_ref"}
        monitor = next(m for m in entry["monitors"] if m["monitor_ref"] == item["monitor_ref"])
        outcome = _tvl_outcome(monitor["evidence"])
        result = tvl.evaluate_promotion_monitor(req, mon, outcome)
        words[item["monitor_ref"]] = requirement_verdict(result, outcome["n"], monitor_minimum(req, mon))
    assert _wire_verdict(join_requirement_verdicts([words[r] for r in declared])) == (entry["verdict"], entry["reason"])
    assert _wire_verdict(join_requirement_verdicts([words[r] for r in reversed(declared)])) != (entry["verdict"], entry["reason"])


def test_a_null_sum_is_the_precision_limit_in_the_schema_and_the_rule_is_pinned():
    assert NULL_SUM_STATEMENT in _common()["AggregateEvidence"]["description"]
    assert not _errors(REQUEST, _body(_agg(4, None, complete=True), "no_decision", "aggregate_precision_limit"))


def test_a_null_sum_through_the_vector_adapter_is_the_precision_limit_in_tvl(tvl):
    evidence = _agg(4, None, complete=True)
    outcome = _tvl_outcome(evidence)
    assert isinstance(outcome["sum"], str) and outcome["sum"] != ""
    result = tvl.evaluate_promotion_monitor(AGG_SUM, {}, outcome)
    assert _to_schema_verdict(result, outcome["n"], AGG_SUM, {}) == ("no_decision", "aggregate_precision_limit")
    assert not _errors(REQUEST, _body(evidence, "no_decision", "aggregate_precision_limit"))


def test_an_invalid_count_is_schema_valid_because_the_server_refuses_it():
    """k > n cannot be expressed in JSON Schema: the schema accepts it and the server refuses it."""
    assert not _errors(REQUEST, _body(_count(1, 2), "design_too_small"))


def test_tvl_gives_an_invalid_count_outcome_design_too_small_with_counts(tvl):
    """k > n has TVL counts (unlike a missing outcome)."""
    from tvl.promotion import epsilon_pareto_gate

    req = {"name": "R1", **RATE}
    mon = {"name": "M1", "phase": "promotion", "requirement": "R1", **RATE_MON}
    candidate = {"objective_values": {}, "monitor_outcomes": {"M1": {"n": 1, "k": 2}}}
    _, evidence = epsilon_pareto_gate(
        {"objective_values": {}}, candidate, {}, [], requirements=[req], monitors=[mon]
    )
    result = evidence["promotion_monitors"]["M1"]
    assert result["requirement_verdict"] == "design_too_small"
    assert result["counts"] != {} and result["counts"]["n"] == 1


# ---------------------------------------------------------------- statements pinned by exact text

COUNT_TOKEN_STATEMENT = (
    "A count: an integer from 0 to 1000000000, written as a JSON integer token. A token with a fraction or an exponent, "
    "1.0 and 1e0 included, is refused with the closed 422 verdict_body_invalid; the server checks the raw token, "
    "because a JSON Schema integer check accepts 1.0 and TVL rejects a float count."
)
COMPLETE_ABSENT_STATEMENT = (
    "On the wire, for zero_tolerance an outcome with no complete flag is sent as complete: false, which TVL treats the same way, "
    "giving no_decision with reason incomplete; for rate_bound complete is always null, and false there is a form mismatch. "
    "complete is never absent on the wire."
)
NULL_SUM_STATEMENT = (
    "A null sum stands for an unparseable sum: a verifier passes TVL a sum string that TVL's decimal grammar rejects."
)
UNPARSEABLE_SUM = "abc"  # a string TVL's decimal grammar rejects
AGGREGATE_BOUNDARY_STATEMENT = (
    "An invalid aggregate outcome (a negative or non-integer n) is not representable: a local tool must not push it, "
    "and the server refuses it with the closed 422 verdict_body_invalid."
)
BOUND_STATEMENT = (
    "The schema accepts a precision-limit verdict with a non-null sum, so an attestation can carry one; an honest TVL "
    "run on the hosted route does not produce it, because the stored bound is a DecimalString of at most 32 characters, "
    "below TVL's 256-character numeric limit, so a valid sum never meets an over-limit bound."
)
WIRE_ORDER = (
    "For an authorized caller, a body that lacks specification_revision, or carries it in the wrong shape, is refused with "
    "422 verdict_body_invalid; the masked 404 for a specification revision that is not this Agent's applies only to a "
    "well-formed revision reference."
)
REFUSAL_ORDER = (
    "Inside the route, authorization and scope are resolved first: the masked 404 precedes every body and "
    "query check, so any caller the masked 404 covers receives that 404 even with a schema-invalid body that "
    "is not oversized; 422 applies only to an authorized caller."
)
REVISION_BINDING = (
    "(a requirement_revision that differs from the one stored in the specification revision is refused "
    "with 422 verdict_without_binding)"
)


def _common():
    return load_json(DOMAIN / "specification_common_schema.json")["definitions"]


def _put_text():
    return load_json(DOMAIN / "specification_endpoints.json")["paths"][PATH]["put"]["description"]


def test_a_count_must_be_an_integer_token_and_the_statement_is_pinned():
    assert _common()["Count"]["description"] == COUNT_TOKEN_STATEMENT
    # The schema alone cannot tell 1.0 or 1e0 from 1: both parse to an integer-valued number.
    for token in ("1.0", "1e0"):
        body = json.loads(json.dumps(_body(_count(1, 0), "met")).replace('"n": 1,', '"n": ' + token + ","))
        assert isinstance(body["verdicts"][0]["monitors"][0]["evidence"]["n"], float)
        assert not _errors(REQUEST, body), token
    assert _errors(REQUEST, json.loads(json.dumps(_body(_count(1, 0), "met")).replace('"n": 1,', '"n": 1.5,')))


def test_complete_is_never_absent_and_the_statement_is_pinned():
    assert COMPLETE_ABSENT_STATEMENT in _common()["CountEvidence"]["description"]
    body = _body(_count(8, 0, complete=True), "met")
    del _mon(body)["evidence"]["complete"]
    assert _errors(REQUEST, body)


def test_a_rate_bound_with_no_flag_carries_null_and_false_there_is_a_form_mismatch():
    vec = next(v for v in VECTORS if v[0] == "met_rate")
    assert vec[1]["kind"] == "rate_bound" and "complete" not in vec[6]  # TVL's own outcome has no flag
    assert vec[3]["complete"] is None
    assert not _errors(REQUEST, _vector_body(vec))
    mapping = _common()["CountEvidence"]["description"]
    assert "for rate_bound complete is always null, and false there is a form mismatch" in mapping
    assert "verdict_evidence_form_mismatch" in mapping
    # JSON Schema cannot tell the limit form: the server's form check refuses false on a rate_bound.
    assert not _errors(REQUEST, _body(_count(20, 0, complete=False), "met"))


def test_tvl_gives_an_absent_complete_the_same_answer_as_false(tvl):
    absent = tvl.evaluate_promotion_monitor(ZERO, ZERO_MON, {"n": 8, "k": 0})
    false = tvl.evaluate_promotion_monitor(ZERO, ZERO_MON, {"n": 8, "k": 0, "complete": False})
    assert (absent["verdict"], absent["reason"]) == (false["verdict"], false["reason"]) == ("UNKNOWN", "incomplete")
    assert _to_schema_verdict(absent, 8, ZERO, ZERO_MON) == ("no_decision", "incomplete")


def test_the_refusal_order_on_the_put_is_pinned():
    assert REFUSAL_ORDER in _put_text()


def test_a_requirement_revision_that_differs_from_the_stored_one_is_without_binding():
    assert REVISION_BINDING in _put_text()


def test_an_over_limit_bound_is_tvls_precision_limit_case(tvl):
    from tvl.runtime_aggregate import promotion_aggregate_verdict

    over = "9" * (TVL_NUMERIC_LIMIT + 1)
    req = {"kind": "aggregate_bound", "aggregate": {"op": "sum"}, "bound": {"lte": over}}
    result = promotion_aggregate_verdict(req, {"n": 4, "sum": "3", "complete": True})
    assert (result["verdict"], result["reason"]) == ("UNKNOWN", "aggregate_precision_limit")


def test_an_over_limit_bound_cannot_arrive_and_the_statement_is_pinned():
    over = "9" * (TVL_NUMERIC_LIMIT + 1)
    common = _common()
    # The hosted Bound refuses that bound, so it never reaches the server.
    for key in ("lte", "gte"):
        assert _errors("specification/specification_common_schema.json", {key: over}, "#/definitions/Bound")
    assert _errors("specification/specification_common_schema.json", {"lte": "9" * 33}, "#/definitions/Bound")
    assert not _errors("specification/specification_common_schema.json", {"lte": "9" * 18}, "#/definitions/Bound")
    assert BOUND_STATEMENT in common["AggregateEvidence"]["description"]
    item = load_json(DOMAIN / "specification_verdict_item_schema.json")["description"]
    assert "so an attestation can carry one" in item and "cannot occur" not in item and "only when" not in item
    assert "cannot occur" not in common["AggregateEvidence"]["description"]
    # the schema really does accept it: a precision-limit verdict with a non-null sum validates
    body = _body({"form": "aggregate", "n": 4, "sum": "7", "complete": True}, "no_decision", "aggregate_precision_limit")
    assert not _errors(REQUEST, body)


def test_no_upload_recompute_statement_remains_and_the_changelog_is_balanced():
    for path in sorted(DOMAIN.glob("*.json")):
        text = path.read_text()
        assert "The server recomputes every monitor verdict" not in text, path.name
        assert TVL_REVISION not in text, path.name
    log = (S.parent.parent / "changelog.d" / "specification-verdicts.added.md").read_text()
    assert "The server recomputes every monitor verdict" not in log
    assert "verdict_join_mismatch" not in log
    assert "(additive, contract only).**" in log
    assert log.count("(") == log.count(")")


def test_the_wire_order_for_a_missing_or_malformed_revision_is_pinned():
    assert WIRE_ORDER in _put_text()


def test_the_aggregate_boundary_is_stated_once_and_negative_or_fractional_n_is_refused():
    assert AGGREGATE_BOUNDARY_STATEMENT in _common()["AggregateEvidence"]["description"]
    for bad in (-1, 1.5):
        assert _errors(REQUEST, _body(_agg(bad, "3"), "met")), bad


def test_the_added_tests_and_texts_carry_no_planning_words():
    banned = re.compile(r"\b(" + "|".join(["pl" + "an", "ca" + "rd", "sl" + "ice", "ro" + "und", "revie" + "wer"]) + r")s?\b", re.I)
    root = S.parent.parent
    files = [
        root / "tests" / "test_specification_verdict_evidence.py",
        root / "tests" / "test_specification_verdicts_contract.py",
        root / "changelog.d" / "specification-verdicts.added.md",
    ]
    for path in files:
        hits = [m.group(0) for m in banned.finditer(path.read_text())]
        assert not hits, (path.name, hits)
