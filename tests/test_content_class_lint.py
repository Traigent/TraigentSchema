"""Content-class lint for the optimization channel contracts (Phase 1).

``legacy_content`` is allowed while the content-less plan is rolled out, but only
through the checked-in manifest: every annotated location is pinned in
``docs/content-class-manifest.json``, ``legacy_content`` can be added nowhere, and a
location may leave it only with a disposition record
(``docs/content-class-dispositions.json``).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "content_class_lint.py"
META = (
    Path(__file__).resolve().parent.parent
    / "traigent_schema"
    / "schemas"
    / "x_extensions_meta_schema.json"
)

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "docs" / "content-class-manifest.json"
DISPOSITIONS = ROOT / "docs" / "content-class-dispositions.json"
MANIFEST_SCRIPT = ROOT / "scripts" / "content_class_manifest.py"
CONTENT_FREE = {
    "opaque_ref",
    "closed_enum",
    "number",
    "digest",
    "key_material",
    "timestamp",
    "code_identifier",
    "encrypted_blob",
    "auth_header",
    "version",
    "server_text",
}


def _load():
    spec = importlib.util.spec_from_file_location("content_class_lint", SCRIPT)
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


lint = _load()


def _mini(tmp_path: Path, schema: dict, name: str = "t_schema.json", *, close: bool = True):
    if close and schema.get("type") == "object":
        schema = {"additionalProperties": False, **schema}  # an omitted value means open
    root = tmp_path / "schemas"
    (root / "optimization").mkdir(parents=True, exist_ok=True)
    (root / "optimization" / name).write_text(json.dumps(schema), encoding="utf-8")
    return lint.run_lint(root)


def test_every_optimization_value_has_a_content_class() -> None:
    result = lint.run_lint()
    assert not result.invalid, result.invalid
    assert not result.unresolved, result.unresolved
    assert not result.missing, "unclassified: " + "; ".join(result.missing[:20])


def test_lint_walks_the_optimization_documents() -> None:
    docs = set(lint.run_lint().documents)
    assert "optimization/optimization_endpoints.json" in docs
    assert "optimization/session_submit_results_request_schema.json" in docs
    assert "guidance/guidance_result_submission_schema.json" in docs
    assert "evaluation/configuration_run_schema.json" in docs  # via $ref


def test_lint_walks_the_best_config_publish_and_rollback_contracts() -> None:
    """Phase 0c: the best-config endpoints and their publish / rollback request bodies were not
    lint roots, so their free-form values (config_id, function_ref, metadata) were invisible.
    They are roots now: every value is classified, and the customer-chosen ones are visible as
    ``legacy_content`` (never relabelled as a content-free class)."""
    result = lint.run_lint()
    docs = set(result.documents)
    for doc in (
        "execution/best_config_endpoints.json",
        "execution/best_config_publish_request_schema.json",
        "execution/best_config_rollback_request_schema.json",
    ):
        assert doc in docs, doc
    classes = {f.loc: f.cls for f in result.findings if f.cls}
    ep = "execution/best_config_endpoints.json#/paths/"
    get_one = ep + "~1api~1v1~1best-configs~1{config_id}/get/parameters/"
    assert classes[get_one + "0/schema"] == "legacy_content"  # config_id: customer-chosen
    assert classes[get_one + "3/schema"] == "legacy_content"  # function_ref: no code-id pattern
    assert classes[get_one + "1/schema"] == "auth_header"  # If-None-Match
    assert classes[ep + "~1api~1v1~1best-configs/post/parameters/0/schema"] == "auth_header"
    assert (
        classes[ep + "~1api~1v1~1best-configs~1{config_id}~1rollback/post/parameters/0/schema"]
        == "auth_header"
    )
    for doc in ("publish", "rollback"):
        meta = f"execution/best_config_{doc}_request_schema.json#/properties/metadata"
        assert classes[meta] == "legacy_content", meta  # free-form object: stays legacy
        assert classes[meta + "/propertyNames"] == "legacy_content"
    rollback = "execution/best_config_rollback_request_schema.json#/properties/version"
    assert classes[rollback] == "number"


def test_class_vocabulary_matches_the_registered_extension() -> None:
    meta = json.loads(META.read_text(encoding="utf-8"))["properties"]
    assert set(meta["x-content-class"]["enum"]) == set(lint.CONTENT_CLASSES)
    # server_text is a value class at one allow-listed location, never a map-key class
    assert set(meta["x-content-key-class"]["enum"]) == set(lint.CONTENT_CLASSES) - {"server_text"}
    assert "x-content-note" in meta
    assert "legacy_content" in lint.CONTENT_CLASSES


def _manifest_module():
    spec = importlib.util.spec_from_file_location("content_class_manifest", MANIFEST_SCRIPT)
    assert spec
    assert spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_manifest_equals_the_live_annotations() -> None:
    live = {f.loc: f.cls for f in lint.run_lint().findings if f.cls}
    recorded = json.loads(MANIFEST.read_text(encoding="utf-8"))["classes"]
    changed = sorted(k for k in live.keys() & recorded.keys() if live[k] != recorded[k])
    added = sorted(live.keys() - recorded.keys())
    removed = sorted(recorded.keys() - live.keys())
    assert not (changed or added or removed), (
        "content-class manifest is stale (python3 scripts/content_class_manifest.py --update): "
        f"changed={changed[:5]} added={added[:5]} removed={removed[:5]}"
    )
    assert _manifest_module().render(live) == MANIFEST.read_text(encoding="utf-8")


def test_legacy_content_is_never_added() -> None:
    register = set(json.loads(DISPOSITIONS.read_text(encoding="utf-8"))["legacy_register"])
    recorded = json.loads(MANIFEST.read_text(encoding="utf-8"))["classes"]
    legacy_now = {k for k, v in recorded.items() if v == "legacy_content"}
    assert legacy_now <= register, (
        "new legacy_content locations (use a real content class): "
        f"{sorted(legacy_now - register)[:10]}"
    )


def test_every_legacy_removal_has_a_disposition() -> None:
    data = json.loads(DISPOSITIONS.read_text(encoding="utf-8"))
    recorded = json.loads(MANIFEST.read_text(encoding="utf-8"))["classes"]
    register = set(data["legacy_register"])
    by_loc = {d["location"]: d for d in data["dispositions"]}
    assert len(by_loc) == len(data["dispositions"]), "duplicate disposition entries"
    for loc, d in by_loc.items():
        assert loc in register, f"disposition for a location never in the register: {loc}"
        assert d["from"] == "legacy_content"
        assert d["to"] in CONTENT_FREE | {"removed"}, d
        assert len(d["reason"].strip()) >= 20, f"{loc}: reason too short"
        why = _manifest_module().reference_problem(d["reference"])
        assert why is None, f"{loc}: {why}"
    for loc in sorted(register):
        now = recorded.get(loc)
        if now == "legacy_content":
            assert loc not in by_loc, f"{loc} is still legacy_content but has a disposition"
            continue
        assert loc in by_loc, (
            f"{loc} left legacy_content ({now or 'removed'}) with no disposition in "
            "docs/content-class-dispositions.json"
        )
        assert by_loc[loc]["to"] == (now or "removed"), (
            f"{loc}: disposition says {by_loc[loc]['to']}"
        )


def test_a_declassified_location_without_a_disposition_is_caught() -> None:
    register = {"a.json#/properties/x"}
    recorded = {"a.json#/properties/x": "opaque_ref"}
    data = {"legacy_register": sorted(register), "dispositions": []}
    missing = [
        loc
        for loc in register
        if recorded.get(loc) != "legacy_content"
        and loc not in {d["location"] for d in data["dispositions"]}
    ]
    assert missing == ["a.json#/properties/x"]


def test_every_legacy_content_location_is_justified() -> None:
    legacy = lint.run_lint().legacy
    assert legacy
    assert all(f.note and f.note.startswith("INV") for f in legacy)


def test_lint_flags_unclassified_property(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {"type": "object", "properties": {"a": {"type": "string"}}},
    )
    assert result.missing == ["optimization/t_schema.json#/properties/a"]


def test_lint_recurses_into_items_maps_and_keys(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "properties": {
                "list": {"type": "array", "items": {"type": "string"}},
                "by_name": {
                    "type": "object",
                    "additionalProperties": {"type": "number"},
                },
                "pat": {
                    "type": "object",
                    "patternProperties": {"^k_": {"type": "string"}},
                },
                "free": {"type": "object", "additionalProperties": True},
                "ref": {"$ref": "#/definitions/D"},
            },
            "definitions": {"D": {"type": "string"}},
        },
    )
    missing = "\n".join(result.missing)
    for part in (
        "/properties/list/items",
        "/properties/by_name/additionalProperties",
        "/properties/by_name (map keys",
        "/properties/pat/patternProperties/^k_",
        "/properties/pat (map keys",
        "/properties/free",
        "/definitions/D",
    ):
        assert part in missing, part


def test_classified_schema_passes_and_counts(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
                    "x-content-class": "opaque_ref",
                },
                "scores": {
                    "type": "object",
                    "propertyNames": {
                        "type": "string",
                        "enum": ["f1", "cost"],
                        "x-content-class": "closed_enum",
                    },
                    "additionalProperties": {"type": "number", "x-content-class": "number"},
                },
                "name": {
                    "type": "string",
                    "x-content-class": "legacy_content",
                    "x-content-note": "INV S1-1 (LEAK): name",
                },
                "alias": {"$ref": "#/definitions/D"},
            },
            "definitions": {
                "D": {
                    "type": "string",
                    "pattern": "^sha256:[0-9a-f]{64}$",
                    "x-content-class": "digest",
                }
            },
        },
    )
    assert result.ok, (result.missing, result.invalid)
    assert result.counts["legacy_content"] == 1
    assert result.counts["opaque_ref"] == 1
    assert result.counts["digest"] == 1


def test_legacy_content_requires_a_note_and_unknown_class_is_rejected(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "properties": {
                "a": {"type": "string", "x-content-class": "legacy_content"},
                "b": {"type": "string", "x-content-class": "free_text"},
            },
        },
    )
    assert len(result.invalid) == 2


# --- class semantics: a class name must be backed by a constraint ------------------------


def _bad(tmp_path: Path, prop: dict) -> list[str]:
    result = _mini(tmp_path, {"type": "object", "properties": {"a": prop}})
    assert not result.missing, result.missing
    return result.invalid


def _ok(tmp_path: Path, prop: dict) -> None:
    result = _mini(tmp_path, {"type": "object", "properties": {"a": prop}})
    assert result.ok, (result.missing, result.invalid)


UUID = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
B64 = "^[A-Za-z0-9_-]+$"


VERSION = "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}(?![\\s\\S])"
SERVER_TEXT = {
    "type": "string",
    "maxLength": 400,
    "x-content-note": "Server-authored from fixed templates.",
    "x-content-class": "server_text",
}


def test_version_requires_an_anchored_digit_group_pattern_and_max_length(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "version"})
    assert _bad(tmp_path, {"type": "string", "pattern": VERSION, "x-content-class": "version"})
    assert _bad(
        tmp_path,
        {"type": "string", "maxLength": 11, "pattern": "^[0-9a-z.]+$", "x-content-class": "version"},
    )
    assert _bad(
        tmp_path,
        {"type": "string", "maxLength": 11, "pattern": r"^[0-9]{1,3}\.[0-9]{1,3}", "x-content-class": "version"},
    )
    assert _bad(
        tmp_path, {"type": "integer", "maxLength": 11, "pattern": VERSION, "x-content-class": "version"}
    )
    # the `$` end anchor lets a trailing newline through: only the absolute-end form is accepted
    assert _bad(
        tmp_path,
        {
            "type": "string",
            "maxLength": 11,
            "pattern": VERSION.replace("(?![\\s\\S])", "$"),
            "x-content-class": "version",
        },
    )
    _ok(
        tmp_path,
        {"type": "string", "maxLength": 11, "pattern": VERSION, "x-content-class": "version"},
    )


def _mini_at(tmp_path: Path, schema: dict, rel: str):
    path = tmp_path / "schemas" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(schema), encoding="utf-8")
    return lint.run_lint(tmp_path / "schemas")


def _allow_server_text(monkeypatch, loc: str) -> None:
    monkeypatch.setattr(lint, "SERVER_TEXT_LOCATIONS", frozenset({loc}))


def test_server_text_requires_max_length_and_a_source_note(tmp_path: Path, monkeypatch) -> None:
    _allow_server_text(monkeypatch, "optimization/t_schema.json#/properties/a")
    assert _bad(tmp_path, {"type": "string", "x-content-class": "server_text"})
    assert _bad(tmp_path, {"type": "string", "maxLength": 400, "x-content-class": "server_text"})
    assert _bad(
        tmp_path,
        {"type": "string", "maxLength": 400, "x-content-note": " ", "x-content-class": "server_text"},
    )
    assert _bad(
        tmp_path,
        {"type": "integer", "maxLength": 400, "x-content-note": "n", "x-content-class": "server_text"},
    )
    _ok(tmp_path, SERVER_TEXT)


def test_server_text_is_accepted_at_the_allow_listed_location_only(
    tmp_path: Path, monkeypatch
) -> None:
    schema = {"type": "object", "properties": {"a": SERVER_TEXT, "b": SERVER_TEXT}}
    _allow_server_text(monkeypatch, "optimization/t_schema.json#/properties/a")
    result = _mini(tmp_path, schema)
    assert [m for m in result.invalid if "#/properties/b" in m], result.invalid
    assert not [m for m in result.invalid if "#/properties/a:" in m], result.invalid


def test_server_text_is_rejected_in_a_request_field(tmp_path: Path) -> None:
    # nothing allow-listed here: a request field labelled server_text fails
    rel = "optimization/session_submit_results_request_schema.json"
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"customer_text": SERVER_TEXT},
    }
    result = _mini_at(tmp_path, schema, rel)
    assert any("allow-listed" in m for m in result.invalid), result.invalid


def _real_audit_lint(mutate) -> list[str]:
    """Lint the real tree with one audit document mutated in memory; return its invalid list."""
    linter = lint.Linter()
    request_rel = "audit_evaluate/audit_evaluate_request_schema.json"
    response_rel = "audit_evaluate/audit_evaluate_response_schema.json"
    endpoints_rel = "audit_evaluate/audit_evaluate_endpoints.json"
    docs = {r: linter.load(r) for r in (request_rel, response_rel, endpoints_rel)}
    if mutate.__code__.co_argcount == 3:
        mutate(docs[request_rel], docs[response_rel], docs[endpoints_rel])
    else:
        mutate(docs[request_rel], docs[response_rel])
    return linter.run().invalid


def test_the_real_tree_has_one_allow_listed_server_text_field_and_it_passes() -> None:
    assert _real_audit_lint(lambda req, resp: None) == []


def test_a_request_field_labelled_server_text_fails_in_the_real_request() -> None:
    def mutate(req, resp):
        req["properties"]["customer_text"] = dict(SERVER_TEXT)

    invalid = _real_audit_lint(mutate)
    assert any("customer_text" in m and "allow-listed" in m for m in invalid), invalid


def test_a_second_response_field_labelled_server_text_fails() -> None:
    def mutate(req, resp):
        item = resp["definitions"]["Result"]["properties"]["instructions"]["items"]
        item["properties"]["extra_text"] = dict(SERVER_TEXT)

    invalid = _real_audit_lint(mutate)
    assert any("extra_text" in m and "allow-listed" in m for m in invalid), invalid


_RESP = "./audit_evaluate_response_schema.json#/definitions/Result"
_ABS = "https://schemas.traigent.ai/audit_evaluate/audit_evaluate_response_schema.json#"


def _ref_cases():
    text = next(iter(lint.SERVER_TEXT_LOCATIONS)).split("#", 1)[1]
    return {
        "field": "./audit_evaluate_response_schema.json#" + text,
        "item": _RESP + "/properties/instructions/items",
        "array": _RESP + "/properties/instructions",
        "object": _RESP,
        "absolute_url": _ABS + "/definitions/Result",
    }


@pytest.mark.parametrize("name", ["field", "item", "array", "object", "absolute_url"])
def test_a_ref_from_a_request_property_to_the_field_or_any_enclosing_node_fails(name) -> None:
    ref = _ref_cases()[name]

    def mutate(req, resp, ep):
        req["properties"]["reused"] = {"$ref": ref}

    invalid = _real_audit_lint(mutate)
    assert any("allow-listed" in m for m in invalid), (name, invalid)


@pytest.mark.parametrize("wrap", ["allOf", "anyOf", "patternProperties", "items", "chain"])
def test_a_wrapped_ref_to_an_enclosing_object_fails(wrap) -> None:
    ref = {"$ref": _RESP}

    def mutate(req, resp, ep):
        props = req["properties"]
        if wrap == "allOf":
            props["reused"] = {"allOf": [ref]}
        elif wrap == "anyOf":
            props["reused"] = {"anyOf": [ref, {"type": "null"}]}
        elif wrap == "patternProperties":
            props["reused"] = {
                "type": "object",
                "patternProperties": {"^k$": ref},
                "x-content-key-class": "closed_enum",
            }
        elif wrap == "items":
            props["reused"] = {"type": "array", "maxItems": 1, "items": ref}
        else:  # through an intermediate definition of the request document
            req["definitions"]["Hop"] = ref
            props["reused"] = {"$ref": "#/definitions/Hop"}

    invalid = _real_audit_lint(mutate)
    assert any("allow-listed" in m for m in invalid), (wrap, invalid)


def test_a_path_parameter_ref_to_an_enclosing_node_fails() -> None:
    def mutate(req, resp, ep):
        param = ep["paths"][next(iter(ep["paths"]))]["post"]["parameters"][0]
        param["schema"] = {"$ref": _RESP + "/properties/instructions/items"}

    invalid = _real_audit_lint(mutate)
    assert any("allow-listed" in m for m in invalid), invalid


def test_a_request_body_of_another_endpoints_document_cannot_reach_it() -> None:
    def mutate(req, resp, ep):
        post = ep["paths"][next(iter(ep["paths"]))]["post"]
        post["requestBody"]["content"]["application/json"]["schema"] = {"$ref": _RESP}

    invalid = _real_audit_lint(mutate)
    assert any("allow-listed" in m for m in invalid), invalid


def test_server_text_is_rejected_in_a_parameter_and_as_a_map_key(
    tmp_path: Path, monkeypatch
) -> None:
    _allow_server_text(monkeypatch, "optimization/t_schema.json#/nowhere")
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/x/{p}": {
                "get": {
                    "parameters": [{"name": "p", "in": "path", "required": True, "schema": SERVER_TEXT}],
                    "responses": {},
                }
            }
        },
    }
    result = _mini_at(tmp_path, doc, "optimization/t_endpoints.json")
    assert any("allow-listed" in m for m in result.invalid), result.invalid
    keyed = {
        "type": "object",
        "additionalProperties": {"type": "integer", "minimum": 0, "x-content-class": "number"},
        "x-content-key-class": "server_text",
        "x-content-note": "n",
    }
    result = _mini(tmp_path, {"type": "object", "properties": {"m": keyed}}, "t2_schema.json")
    assert any("allow-listed" in m for m in result.invalid), result.invalid


def test_server_text_reached_through_a_ref_from_elsewhere_fails(tmp_path: Path, monkeypatch) -> None:
    allowed = "optimization/t_defs_schema.json#/definitions/Text"
    _allow_server_text(monkeypatch, allowed)
    root = tmp_path / "schemas" / "optimization"
    root.mkdir(parents=True)
    (root / "t_defs_schema.json").write_text(
        json.dumps({"definitions": {"Text": SERVER_TEXT}}), encoding="utf-8"
    )
    (root / "t_use_schema.json").write_text(
        json.dumps(
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {"a": {"$ref": "./t_defs_schema.json#/definitions/Text"}},
            }
        ),
        encoding="utf-8",
    )
    result = lint.run_lint(tmp_path / "schemas")
    assert any("t_use_schema.json#/properties/a" in m and "allow-listed" in m for m in result.invalid)


def test_server_text_is_not_a_key_class_in_the_meta_schema() -> None:
    props = json.loads(META.read_text(encoding="utf-8"))["properties"]
    assert "server_text" in props["x-content-class"]["enum"]
    assert "server_text" not in props["x-content-key-class"]["enum"]


def test_a_bare_32_hex_problem_id_is_an_opaque_ref_but_free_text_is_not(tmp_path: Path) -> None:
    _ok(
        tmp_path,
        {"type": "string", "pattern": "^[0-9a-f]{32}(?![\\s\\S])", "x-content-class": "opaque_ref"},
    )
    assert _bad(tmp_path, {"type": "string", "pattern": "^[0-9a-f]{32}$", "x-content-class": "opaque_ref"})
    assert _bad(
        tmp_path, {"type": "string", "pattern": "^[0-9a-f]{1,32}$", "x-content-class": "opaque_ref"}
    )
    assert _bad(tmp_path, {"type": "string", "maxLength": 64, "x-content-class": "opaque_ref"})


def test_closed_enum_requires_enum_or_const(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "closed_enum"})
    assert _bad(
        tmp_path,
        {"type": "string", "pattern": "^[a-z]{1,64}$", "x-content-class": "closed_enum"},
    )
    _ok(tmp_path, {"type": "string", "enum": ["a", "b"], "x-content-class": "closed_enum"})
    _ok(tmp_path, {"const": 1, "x-content-class": "closed_enum"})
    _ok(tmp_path, {"type": "boolean", "x-content-class": "closed_enum"})


def test_number_requires_a_numeric_type_and_sane_bounds(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "number"})
    assert _bad(tmp_path, {"type": "boolean", "x-content-class": "number"})
    assert _bad(tmp_path, {"x-content-class": "number", "type": ["number", "string"]})
    assert _bad(tmp_path, {"type": "integer", "minimum": "0", "x-content-class": "number"})
    assert _bad(
        tmp_path, {"type": "integer", "minimum": 5, "maximum": 1, "x-content-class": "number"}
    )
    _ok(tmp_path, {"type": ["integer", "null"], "minimum": 0, "x-content-class": "number"})


def test_digest_requires_an_approved_hash_pattern(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "digest"})
    assert _bad(tmp_path, {"type": "string", "pattern": ".*", "x-content-class": "digest"})
    assert _bad(tmp_path, {"type": "string", "pattern": B64, "x-content-class": "digest"})
    _ok(
        tmp_path,
        {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$", "x-content-class": "digest"},
    )


def test_timestamp_requires_format_or_pattern(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "timestamp"})
    assert _bad(tmp_path, {"type": "string", "pattern": ".*", "x-content-class": "timestamp"})
    _ok(tmp_path, {"type": "string", "format": "date-time", "x-content-class": "timestamp"})


def _tree(tmp_path: Path, files: dict[str, dict]):
    """Write a schema tree (relative path -> schema) and lint it; only optimization/ roots walk."""
    root = tmp_path / "schemas"
    for rel, schema in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(schema), encoding="utf-8")
    return lint.run_lint(root)


def _closed(props: dict) -> dict:
    return {"type": "object", "additionalProperties": False, "properties": props}


CHANNEL_MSG = lint.CHANNEL_FORBIDDEN_MESSAGE
STRING_128_ID = {"type": "string", "maxLength": 128, "x-content-class": "customer_identifier"}
NUMBER_VALUES = {"type": "integer", "minimum": 0, "maximum": 5, "x-content-class": "number"}


def test_customer_content_size_rule_holds_for_a_future_non_channel_walk() -> None:
    # The size rule is not reachable through an optimization walk any more (the channel rule
    # rejects the class there); it is tested on the rule itself for the non-channel case.
    assert lint.semantic_problem("customer_content", {"type": "string"})
    assert lint.semantic_problem("customer_content", {"type": "string", "maxLength": 200}) is None
    assert lint.semantic_problem("customer_content", {"type": "array", "maxItems": 20}) is None
    assert lint.semantic_problem("customer_content", {"type": "object", "maxProperties": 5}) is None
    assert lint.semantic_problem("customer_content", {"type": "integer", "maximum": 5})


def test_customer_identifier_size_rule_holds_for_a_future_non_channel_walk() -> None:
    assert lint.semantic_problem("customer_identifier", {"type": "string"})
    assert lint.semantic_problem("customer_identifier", {"type": "integer", "maxLength": 9})
    ok_id = {"type": "string", "maxLength": 128}
    assert lint.semantic_problem("customer_identifier", ok_id) is None


def test_customer_content_is_rejected_on_an_optimization_document(tmp_path: Path) -> None:
    content = {"type": "string", "maxLength": 200, "x-content-class": "customer_content"}
    result = _tree(tmp_path, {"optimization/doc.json": _closed({"q": content})})
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_customer_identifier_is_rejected_on_an_optimization_document(tmp_path: Path) -> None:
    result = _tree(tmp_path, {"optimization/doc.json": _closed({"agent": STRING_128_ID})})
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_customer_class_is_rejected_through_a_ref_in_the_same_document(tmp_path: Path) -> None:
    schema = _closed({"agent": {"$ref": "#/definitions/Id"}})
    schema["definitions"] = {"Id": STRING_128_ID}
    result = _tree(tmp_path, {"optimization/doc.json": schema})
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_customer_class_is_rejected_through_a_ref_into_another_directory(tmp_path: Path) -> None:
    other = {"definitions": {"Id": STRING_128_ID}}
    doc = _closed({"agent": {"$ref": "../execution/ids.json#/definitions/Id"}})
    result = _tree(
        tmp_path,
        {"execution/ids.json": other, "optimization/doc.json": doc},
    )
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_customer_class_is_rejected_as_a_map_key_on_an_optimization_document(
    tmp_path: Path,
) -> None:
    key_form = _closed(
        {
            "m": {
                "type": "object",
                "additionalProperties": NUMBER_VALUES,
                "x-content-key-class": "customer_identifier",
            }
        }
    )
    names_form = _closed(
        {
            "m": {
                "type": "object",
                "propertyNames": {
                    "type": "string",
                    "maxLength": 64,
                    "x-content-class": "customer_content",
                },
                "additionalProperties": NUMBER_VALUES,
            }
        }
    )
    for n, schema in enumerate((key_form, names_form)):
        result = _tree(tmp_path / str(n), {"optimization/doc.json": schema})
        assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_a_document_the_lint_does_not_walk_may_carry_the_customer_classes(
    tmp_path: Path,
) -> None:
    content = {"type": "string", "maxLength": 200, "x-content-class": "customer_content"}
    ident = {"type": "string", "x-content-class": "customer_identifier"}
    other = _closed({"q": content, "a": ident})
    result = _tree(
        tmp_path,
        {
            "optimization/doc.json": _closed({"n": NUMBER_VALUES}),
            "execution/eg.json": other,
        },
    )
    assert result.invalid == [], result.invalid
    assert result.missing == [], result.missing
    assert "execution/eg.json" not in result.documents


def test_a_permitted_propertynames_class_does_not_hide_a_forbidden_key_class(
    tmp_path: Path,
) -> None:
    # review case (a): _record_keys returned at the permitted propertyNames class before it read the
    # forbidden x-content-key-class on the same map.
    names = {"type": "string", "pattern": lint.UUID_PATTERN, "x-content-class": "opaque_ref"}
    mixed = {
        "type": "object",
        "propertyNames": names,
        "additionalProperties": NUMBER_VALUES,
        "x-content-key-class": "customer_identifier",
    }
    result = _tree(tmp_path, {"optimization/doc.json": _closed({"m": mixed})})
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_a_ref_from_a_redeclared_conditional_property_into_an_unwalked_file_is_rejected(
    tmp_path: Path,
) -> None:
    # review case (b): the then-branch redeclares "n" without its own class, so the walker skips it
    # before recursion; its $ref leads into execution/ids.json, which no root walks.
    doc = _closed({"n": NUMBER_VALUES})
    doc["if"] = {"properties": {"n": {"const": 1}}}
    doc["then"] = {"properties": {"n": {"$ref": "../execution/ids.json#/definitions/Q"}}}
    ids = {
        "definitions": {
            "Q": {"type": "string", "maxLength": 200, "x-content-class": "customer_content"}
        }
    }
    result = _tree(tmp_path, {"execution/ids.json": ids, "optimization/doc.json": doc})
    assert "execution/ids.json" not in result.documents
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_a_second_path_level_parameter_with_a_customer_identifier_is_rejected(
    tmp_path: Path,
) -> None:
    # review case (c): path-level parameters share one pointer, so the second inline schema was
    # skipped as already seen after the first.
    ops = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {
            "/api/v1/things/{a}/{b}": {
                "parameters": [
                    {
                        "name": "a",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "pattern": lint.UUID_PATTERN,
                                   "x-content-class": "opaque_ref"},
                    },
                    {
                        "name": "b",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "maxLength": 128,
                                   "x-content-class": "customer_identifier"},
                    },
                ],
                "get": {"responses": {"200": {"description": "ok"}}},
            }
        },
    }
    result = _tree(tmp_path, {"optimization/ops.json": ops})
    assert any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_a_file_that_is_neither_walked_nor_reachable_may_carry_both_classes(
    tmp_path: Path,
) -> None:
    both = _closed(
        {
            "q": {"type": "string", "maxLength": 200, "x-content-class": "customer_content"},
            "a": {"type": "string", "maxLength": 9, "x-content-class": "customer_identifier"},
        }
    )
    result = _tree(
        tmp_path,
        {"optimization/doc.json": _closed({"n": NUMBER_VALUES}), "execution/unreached.json": both},
    )
    assert "execution/unreached.json" not in result.documents
    assert not any(CHANNEL_MSG in w for w in result.invalid), result.invalid


def test_opaque_ref_requires_the_ref_pattern(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "opaque_ref"})
    assert _bad(
        tmp_path,
        {"type": "string", "pattern": "^[A-Za-z0-9._-]{1,128}$", "x-content-class": "opaque_ref"},
    )
    _ok(tmp_path, {"type": "string", "pattern": UUID, "x-content-class": "opaque_ref"})
    _ok(
        tmp_path,
        {"type": "string", "pattern": "^knobref_[0-9a-f]{32}$", "x-content-class": "opaque_ref"},
    )


def test_code_identifier_requires_an_identifier_pattern(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "code_identifier"})
    assert _bad(tmp_path, {"type": "string", "pattern": ".*", "x-content-class": "code_identifier"})
    _ok(
        tmp_path,
        {
            "type": "string",
            "pattern": (
                "^[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)*:[A-Za-z_][A-Za-z0-9_]*$"
            ),
            "x-content-class": "code_identifier",
        },
    )


def test_key_material_requires_bounded_base64url(tmp_path: Path) -> None:
    assert _bad(tmp_path, {"type": "string", "x-content-class": "key_material"})
    assert _bad(
        tmp_path,
        {"type": "string", "pattern": ".*", "maxLength": 43, "x-content-class": "key_material"},
    )
    assert _bad(tmp_path, {"type": "string", "pattern": B64, "x-content-class": "key_material"})
    _ok(
        tmp_path,
        {"type": "string", "pattern": B64, "maxLength": 43, "x-content-class": "key_material"},
    )


def test_encrypted_blob_must_come_from_the_label_envelope(tmp_path: Path) -> None:
    # outside labels/ an inline encrypted_blob is refused: it must $ref the label contract
    assert _bad(
        tmp_path,
        {"type": "string", "pattern": B64, "maxLength": 300, "x-content-class": "encrypted_blob"},
    )
    assert lint.run_lint().counts["encrypted_blob"] >= 1
    tmp_path = tmp_path / "labels_case"
    root = tmp_path / "schemas"
    (root / "labels").mkdir(parents=True)
    (root / "optimization").mkdir()
    node = {"type": "string", "pattern": B64, "maxLength": 300, "x-content-class": "encrypted_blob"}
    (root / "labels" / "x_schema.json").write_text(
        json.dumps({"type": "object", "additionalProperties": False, "properties": {"c": node}}),
        encoding="utf-8",
    )
    assert lint.run_lint(root).ok
    del node["maxLength"]
    (root / "labels" / "x_schema.json").write_text(
        json.dumps({"type": "object", "properties": {"c": node}}), encoding="utf-8"
    )
    assert lint.run_lint(root).invalid


def test_map_key_classes_are_checked_against_property_names(tmp_path: Path) -> None:
    schema = {
        "type": "object",
        "properties": {
            "m": {
                "type": "object",
                "x-content-key-class": "closed_enum",
                "additionalProperties": {"type": "number", "x-content-class": "number"},
            }
        },
    }
    assert _mini(tmp_path, schema).invalid
    pn = {"type": "string", "x-content-class": "closed_enum"}
    schema["properties"]["m"]["propertyNames"] = pn
    assert _mini(tmp_path, schema).invalid  # propertyNames classed without an enum
    pn["enum"] = ["a", "b"]
    assert _mini(tmp_path, schema).ok


# --- conditional branches ------------------------------------------------------------------


def _conditional(extra: dict, slot: str = "then") -> dict:
    return {
        "type": "object",
        "properties": {"kind": {"type": "string", "enum": ["a"], "x-content-class": "closed_enum"}},
        slot: extra,
    }


def test_conditional_branch_cannot_introduce_an_unclassified_property(tmp_path: Path) -> None:
    for slot in ("then", "else"):
        result = _mini(
            tmp_path,
            _conditional({"properties": {"customer_label": {"type": "string"}}}, slot),
        )
        assert any(f"/{slot}/properties/customer_label" in m for m in result.missing), (
            result.missing
        )
    schema = _conditional({"properties": {"customer_label": {"type": "string"}}})
    schema["if"] = {"properties": {"kind": {"const": "a"}}}
    assert _mini(tmp_path, schema).missing  # the if-branch kind is fine, then-branch is not
    nested = {"allOf": [_conditional({"properties": {"x": {"type": "string"}}})]}
    assert _mini(tmp_path, nested).missing
    negated = _conditional({"properties": {"y": {"type": "string"}}}, "not")
    assert _mini(tmp_path, negated).missing


def test_conditional_branch_may_constrain_a_classified_property(tmp_path: Path) -> None:
    schema = _conditional({"properties": {"kind": {"const": "a"}}})
    schema["if"] = {"properties": {"kind": {"const": "a"}}}
    assert _mini(tmp_path, schema).ok
    schema = _conditional(
        {
            "properties": {
                "extra": {"type": "string", "enum": ["x"], "x-content-class": "closed_enum"}
            }
        }
    )
    assert _mini(tmp_path, schema).ok  # a branch property that carries its own class is fine


# --- review follow-up: composition branches and open roots ---------------------------


def test_closed_enum_on_a_union_that_accepts_text_is_invalid(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "v": {
                    "x-content-class": "closed_enum",
                    "anyOf": [
                        {"type": "string", "maxLength": 64, "pattern": "^[A-Za-z0-9_.:/-]+$"},
                        {"type": "boolean"},
                    ],
                }
            },
        },
    )
    assert any("anyOf/0" in line and "closed_enum needs" in line for line in result.invalid)
    assert not any("anyOf/1" in line for line in result.invalid)


def test_closed_enum_union_of_enums_is_accepted(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "v": {
                    "x-content-class": "closed_enum",
                    "oneOf": [{"enum": ["a", "b"]}, {"type": "boolean"}],
                }
            },
        },
    )
    assert result.ok


def test_open_payload_root_must_classify_extra_properties(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "additionalProperties": True,
            "properties": {"has_next": {"x-content-class": "closed_enum", "type": "boolean"}},
        },
    )
    assert any("open payload root" in m for m in result.missing)


def test_closed_or_classified_root_passes(tmp_path: Path) -> None:
    closed = _mini(
        tmp_path,
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"a": {"x-content-class": "closed_enum", "type": "boolean"}},
        },
    )
    assert closed.ok
    classified = _mini(
        tmp_path / "c",
        {
            "type": "object",
            "additionalProperties": True,
            "x-content-class": "legacy_content",
            "x-content-key-class": "legacy_content",
            "x-content-note": "INV-GAP test",
            "properties": {"a": {"x-content-class": "closed_enum", "type": "boolean"}},
        },
    )
    assert classified.ok
    assert any(f.loc.endswith("[keys]") and f.cls == "legacy_content" for f in classified.findings)


def test_open_root_cannot_claim_a_content_free_key_class(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "additionalProperties": True,
            "x-content-class": "closed_enum",
            "x-content-key-class": "closed_enum",
            "properties": {},
        },
    )
    assert any("content-free key class" in m for m in result.invalid)


def test_legacy_in_a_nullable_union_branch_reaches_the_manifest(tmp_path: Path) -> None:
    result = _mini(
        tmp_path,
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "note": {
                    "oneOf": [
                        {
                            "x-content-class": "legacy_content",
                            "x-content-note": "INV-GAP test",
                            "type": "string",
                        },
                        {"type": "null"},
                    ]
                }
            },
        },
    )
    legacy = [f.loc for f in result.legacy]
    assert legacy == ["optimization/t_schema.json#/properties/note/oneOf/0"]
    live = {f.loc: f.cls for f in result.findings if f.cls}
    assert live["optimization/t_schema.json#/properties/note/oneOf/0"] == "legacy_content"
    # a legacy branch with no note is invalid, like any other legacy location
    bad = _mini(
        tmp_path / "b",
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "note": {"anyOf": [{"x-content-class": "legacy_content", "type": "string"}]}
            },
        },
    )
    assert any("needs x-content-note" in line for line in bad.invalid)


def test_tenant_and_project_ids_are_approved_opaque_refs() -> None:
    for pat in ("^tenant_[0-9a-f]{32}$", "^project_[0-9a-f]{32}$"):
        assert lint.semantic_problem("opaque_ref", {"type": "string", "pattern": pat}) is None
    assert lint.semantic_problem("opaque_ref", {"type": "string", "pattern": "^tenant_.+$"})


def test_object_without_additional_properties_is_open(tmp_path: Path) -> None:
    # The reviewer's reproduction: no additionalProperties, so {"patient_note": ...} validates.
    schema = {
        "type": "object",
        "properties": {"has_next": {"x-content-class": "closed_enum", "type": "boolean"}},
    }
    result = _mini(tmp_path, schema, close=False)
    assert any("open payload root" in m for m in result.missing)
    nested = _mini(
        tmp_path / "n",
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {"inner": {"type": "object", "properties": {"a": {"type": "boolean"}}}},
        },
        close=False,
    )
    assert any("/properties/inner" in m and "open payload root" in m for m in nested.missing)
    try:
        import jsonschema

        jsonschema.validate({"has_next": True, "patient_note": "Alice has diabetes"}, schema)
    except ImportError:  # pragma: no cover
        pass


def test_explicitly_closed_and_classified_objects_pass(tmp_path: Path) -> None:
    base = {
        "type": "object",
        "properties": {"a": {"x-content-class": "closed_enum", "type": "boolean"}},
    }
    assert _mini(tmp_path / "a", {**base, "additionalProperties": False}, close=False).ok
    modern = {**base, "unevaluatedProperties": False}
    draft2019 = {"$schema": "https://json-schema.org/draft/2019-09/schema", **modern}
    assert _mini(tmp_path / "b", draft2019, close=False).ok
    # Draft-7 (or no $schema) validators ignore unevaluatedProperties: still open
    draft7 = {"$schema": "http://json-schema.org/draft-07/schema#", **modern}
    assert any("open payload root" in m for m in _mini(tmp_path / "d", draft7, close=False).missing)
    assert any("open payload root" in m for m in _mini(tmp_path / "e", modern, close=False).missing)
    legacy = {
        **base,
        "x-content-class": "legacy_content",
        "x-content-key-class": "legacy_content",
        "x-content-note": "INV-GAP test",
    }
    assert _mini(tmp_path / "c", legacy, close=False).ok


# --- ratchet anchored on origin/develop ------------------------------------------------


def _git_repo(tmp_path: Path, files: dict[str, str] | None) -> Path:
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> None:
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                *args,
            ],
            check=True,
            capture_output=True,
        )

    git("init", "-q")
    (repo / "keep.txt").write_text("x\n")
    for rel, text in (files or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    git("update-ref", "refs/remotes/origin/develop", "HEAD")
    return repo


def test_the_working_tree_satisfies_the_anchored_ratchet() -> None:
    mod = _manifest_module()
    a_manifest, a_disp = mod.load_anchor()  # raises (fails the test) when git/ref is unavailable
    live = {f.loc: f.cls for f in lint.run_lint().findings if f.cls}
    problems = mod.ratchet_problems(
        live,
        json.loads(MANIFEST.read_text(encoding="utf-8"))["classes"],
        json.loads(DISPOSITIONS.read_text(encoding="utf-8")),
        a_manifest,
        a_disp,
    )
    assert problems == []


def test_anchor_text_absent_present_and_unavailable(tmp_path: Path) -> None:
    import pytest

    mod = _manifest_module()
    repo = _git_repo(tmp_path, {"docs/m.json": "{}"})
    assert mod.anchor_text("docs/m.json", repo) == "{}"
    assert mod.anchor_text("docs/missing.json", repo) is None  # first introduction
    with pytest.raises(mod.RatchetError):
        mod.anchor_text("docs/m.json", tmp_path / "not_a_repo")
    with pytest.raises(mod.RatchetError):
        mod.anchor_text("docs/m.json", repo, ref="origin/nope")


def test_first_introduction_requires_the_manifest_to_equal_live() -> None:
    mod = _manifest_module()
    live = {"a.json#/x": "closed_enum"}
    assert mod.ratchet_problems(live, dict(live), {}, None, None) == []
    hidden = {**live, "b.json#/y": "legacy_content"}
    assert mod.ratchet_problems(live, hidden, {}, None, None)


def test_edited_manifest_cannot_hide_a_new_legacy_location() -> None:
    mod = _manifest_module()
    anchor = {"a.json#/x": "closed_enum"}
    live = {"a.json#/x": "closed_enum", "b.json#/y": "legacy_content"}
    tree_manifest = dict(live)  # the manifest was edited to match
    tree_disp = {"legacy_register": ["b.json#/y"], "dispositions": []}  # and so was the register
    problems = mod.ratchet_problems(
        live, tree_manifest, tree_disp, anchor, {"legacy_register": [], "dispositions": []}
    )
    assert any("new legacy_content" in p and "b.json#/y" in p for p in problems)
    # relabelling an anchored closed_enum as legacy is also an addition
    live2 = {"a.json#/x": "legacy_content"}
    assert any(
        "new legacy_content" in p
        for p in mod.ratchet_problems(
            live2, dict(live2), {"legacy_register": ["a.json#/x"]}, anchor, None
        )
    )


def test_relabelling_legacy_to_content_free_needs_a_verifiable_disposition() -> None:
    mod = _manifest_module()
    loc = "a.json#/x"
    anchor = {loc: "legacy_content"}
    a_disp = {"legacy_register": [loc], "dispositions": []}
    live = {loc: "opaque_ref"}
    base = {"location": loc, "from": "legacy_content", "to": "opaque_ref", "reason": "x" * 30}

    def run(disp: list[dict]) -> list[str]:
        tree = {"legacy_register": [loc], "dispositions": disp}
        return mod.ratchet_problems(live, dict(live), tree, anchor, a_disp)

    assert any("no disposition" in p for p in run([]))
    assert any("not file:line" in p for p in run([{**base, "reference": "see the PR"}]))
    assert any("unknown inventory row" in p for p in run([{**base, "reference": "INV Z99-1"}]))
    for fake in ("INV S5-999999", "INV S5-0", "INV S5-36", "INV H5-1"):
        assert any("unknown inventory row" in p for p in run([{**base, "reference": fake}])), fake
    assert any("names a route" in p for p in run([{**base, "reference": "INV S5"}]))
    assert any("no line" in p for p in run([{**base, "reference": "docs/labels-v0.md:99999"}]))
    assert any("not a file" in p for p in run([{**base, "reference": "nope/missing.py:1"}]))
    assert any(
        "unknown design section" in p for p in run([{**base, "reference": "DESIGN-v2.2 §9.9"}])
    )
    for good in ("INV S5-5", "INV H2-1", "DESIGN-v2.2 §3.6", "docs/labels-v0.md:1"):
        assert run([{**base, "reference": good}]) == [], good
    wrong_to = {**base, "to": "digest", "reference": "INV S5-5"}
    assert any("disposition says digest" in p for p in run([wrong_to]))


def test_anchored_dispositions_and_register_cannot_be_edited_away() -> None:
    mod = _manifest_module()
    loc = "a.json#/x"
    disp = {
        "location": loc,
        "from": "legacy_content",
        "to": "digest",
        "reason": "x" * 30,
        "reference": "INV S5-5",
    }
    a_disp = {"legacy_register": [loc], "dispositions": [disp]}
    live = {loc: "digest"}
    tree = {"legacy_register": [], "dispositions": [{**disp, "reference": "INV S1-1"}]}
    problems = mod.ratchet_problems(live, dict(live), tree, live, a_disp)
    assert any("lost anchored entries" in p for p in problems)
    assert any("edited or removed" in p for p in problems)


def _probe(tmp_path: Path, prop: dict):
    return _mini(
        tmp_path, {"type": "object", "additionalProperties": False, "properties": {"v": prop}}
    )


def test_semantics_cover_allof_and_unconstrained_alternatives(tmp_path: Path) -> None:
    bad_allof = _probe(tmp_path / "a", {"x-content-class": "number", "allOf": [{"type": "string"}]})
    assert bad_allof.invalid
    bad_any = _probe(
        tmp_path / "b", {"x-content-class": "closed_enum", "anyOf": [{}, {"enum": ["safe"]}]}
    )
    assert any("unconstrained alternative" in line for line in bad_any.invalid)
    bad_true = _probe(
        tmp_path / "c", {"x-content-class": "closed_enum", "oneOf": [True, {"enum": ["safe"]}]}
    )
    assert bad_true.invalid
    bad_ref = _probe(
        tmp_path / "d",
        {"x-content-class": "closed_enum", "anyOf": [{"$ref": "#/definitions/T"}, {"enum": ["a"]}]},
    )
    assert bad_ref.invalid or bad_ref.unresolved
    ok = _probe(
        tmp_path / "e",
        {"x-content-class": "closed_enum", "anyOf": [{"enum": ["a"]}, {"type": "boolean"}]},
    )
    assert ok.ok
    ok_allof = _probe(
        tmp_path / "f", {"x-content-class": "number", "allOf": [{"type": "integer", "minimum": 0}]}
    )
    assert ok_allof.ok


def test_open_object_inside_a_composition_branch_is_flagged(tmp_path: Path) -> None:
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "strategy": {
                "oneOf": [
                    {"x-content-class": "closed_enum", "type": "string", "enum": ["auto"]},
                    {
                        "type": "object",
                        "required": ["algorithm"],
                        "properties": {
                            "algorithm": {"x-content-class": "closed_enum", "enum": ["auto"]}
                        },
                    },
                ]
            }
        },
    }
    result = _mini(tmp_path, schema)
    assert any("/properties/strategy/oneOf/1" in m for m in result.missing)
    schema["properties"]["strategy"]["oneOf"][1].update(
        {
            "x-content-class": "legacy_content",
            "x-content-key-class": "legacy_content",
            "x-content-note": "INV-GAP test",
        }
    )
    fixed = _mini(tmp_path / "fixed", schema)
    assert fixed.ok
    locs = {f.loc for f in fixed.legacy}
    assert "optimization/t_schema.json#/properties/strategy/oneOf/1" in locs
    assert "optimization/t_schema.json#/properties/strategy/oneOf/1 [keys]" in locs
    closed = {**schema["properties"]["strategy"]["oneOf"][1]}
    for k in ("x-content-class", "x-content-key-class", "x-content-note"):
        closed.pop(k)
    closed["additionalProperties"] = False
    schema["properties"]["strategy"]["oneOf"][1] = closed
    assert _mini(tmp_path / "closed", schema).ok


# --- review round 3: conditional-only objects, $ref siblings, branch class compatibility ---


def test_conditional_only_root_with_an_open_then_object_is_flagged(tmp_path: Path) -> None:
    schema = {
        "if": {},
        "then": {
            "type": "object",
            "properties": {"flag": {"type": "boolean", "x-content-class": "closed_enum"}},
        },
    }
    result = _mini(tmp_path, schema, close=False)
    assert any("/then" in m and "open payload root" in m for m in result.missing)
    # classified honestly, it passes and the extra keys reach the manifest
    schema["then"].update(
        {
            "x-content-class": "legacy_content",
            "x-content-key-class": "legacy_content",
            "x-content-note": "INV-GAP test",
        }
    )
    fixed = _mini(tmp_path / "fixed", schema, close=False)
    assert fixed.ok
    assert "optimization/t_schema.json#/then [keys]" in {f.loc for f in fixed.legacy}
    # closed branches and unconditionally closed parents need nothing
    schema["then"] = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"flag": {"type": "boolean", "x-content-class": "closed_enum"}},
    }
    assert _mini(tmp_path / "closed", schema, close=False).ok
    parent_closed = {
        "type": "object",
        "additionalProperties": False,
        "if": {},
        "then": {"type": "object", "properties": {}},
    }
    assert _mini(tmp_path / "pc", parent_closed, close=False).ok


def test_draft7_ref_siblings_are_ignored_by_the_semantics(tmp_path: Path) -> None:
    schema = {
        "type": "object",
        "additionalProperties": False,
        "definitions": {
            "Text": {
                "x-content-class": "legacy_content",
                "x-content-note": "INV-GAP test",
                "type": "string",
            }
        },
        "properties": {
            "v": {"x-content-class": "number", "type": "number", "$ref": "#/definitions/Text"}
        },
    }
    result = _mini(tmp_path, schema)
    assert any("/properties/v" in line for line in result.invalid)
    # in 2019-09 the siblings do apply, so the type restricts the value to numbers
    modern = {**schema, "$schema": "https://json-schema.org/draft/2019-09/schema"}
    assert not any("/properties/v:" in line for line in _mini(tmp_path / "m", modern).invalid)


def test_a_branch_class_does_not_prove_the_parents_class(tmp_path: Path) -> None:
    bad = _probe(
        tmp_path,
        {
            "x-content-class": "number",
            "allOf": [{"x-content-class": "closed_enum", "type": "string", "enum": ["safe"]}],
        },
    )
    assert bad.invalid
    ok = _probe(
        tmp_path / "ok",
        {
            "x-content-class": "closed_enum",
            "allOf": [{"x-content-class": "closed_enum", "type": "string", "enum": ["safe"]}],
        },
    )
    assert ok.ok


def test_old_dialect_ref_target_alone_decides_whatever_the_siblings_say(tmp_path: Path) -> None:
    text = {
        "x-content-class": "legacy_content",
        "x-content-note": "INV-GAP test",
        "type": "string",
    }
    siblings = [
        {"type": "null"},
        {"type": "number"},
        {"type": "integer", "minimum": 0},
        {"enum": ["a"]},
        {"const": 1},
        {"anyOf": [{"type": "null"}]},
        {"allOf": [{"type": "number"}]},
        {"x-content-class": "closed_enum", "enum": ["a"]},
    ]
    for i, sib in enumerate(siblings):
        for j, cls in enumerate(("number", "closed_enum")):
            schema = {
                "type": "object",
                "additionalProperties": False,
                "definitions": {"Text": text},
                "properties": {"v": {"$ref": "#/definitions/Text", "x-content-class": cls, **sib}},
            }
            # Draft-7 (and no $schema): the legacy string target is accepted whatever sits beside it
            for k, dialect in enumerate(
                ({}, {"$schema": "http://json-schema.org/draft-07/schema#"})
            ):
                res = _mini(tmp_path / f"{i}{j}{k}", {**schema, **dialect})
                assert any("/properties/v" in line for line in res.invalid), (sib, cls, dialect)


def test_old_dialect_sibling_definitions_next_to_a_ref_are_not_a_resolution_scope(
    tmp_path: Path,
) -> None:
    text = {
        "x-content-class": "legacy_content",
        "x-content-note": "INV-GAP test",
        "type": "string",
    }
    number = {"type": "number", "x-content-class": "number"}
    for i, (key, dialect) in enumerate(
        (
            ("definitions", {}),
            ("definitions", {"$schema": "http://json-schema.org/draft-07/schema#"}),
            ("$defs", {}),
            ("$defs", {"$schema": "http://json-schema.org/draft-07/schema#"}),
        )
    ):
        schema = {
            "type": "object",
            "additionalProperties": False,
            "definitions": {"Text": text},
            "properties": {
                "v": {
                    "$ref": f"#/{key}/Text" if key == "$defs" else "#/definitions/Text",
                    "x-content-class": "number",
                    key: {"Text": number},
                }
            },
            **dialect,
        }
        if key == "$defs":
            schema["$defs"] = {"Text": text}
        res = _mini(tmp_path / str(i), schema)
        assert any("/properties/v" in line for line in res.invalid), (key, dialect, res.invalid)


def test_old_dialect_refuses_nested_ids_and_non_root_definitions(tmp_path: Path) -> None:
    text = {
        "x-content-class": "legacy_content",
        "x-content-note": "INV-GAP test",
        "type": "string",
    }
    number = {"type": "number", "x-content-class": "number"}
    for i, key in enumerate(("definitions", "$defs")):
        for j, dialect in enumerate(({}, {"$schema": "http://json-schema.org/draft-07/schema#"})):
            box = {
                "type": "object",
                "additionalProperties": False,
                "x-content-class": "closed_enum",
                key: {"Text": number},
                "properties": {"v": {"$ref": f"#/{key}/Text", "x-content-class": "number"}},
            }
            schema = {
                "type": "object",
                "additionalProperties": False,
                key: {"Text": text},
                "properties": {"box": box},
                **dialect,
            }
            res = _mini(tmp_path / f"{i}{j}", schema)
            assert any(lint.OLD_DIALECT_BASE_ERROR in line for line in res.invalid), (key, dialect)
            # the ref still resolves against the document root: the legacy string, not the number
            assert any("/box/properties/v" in line for line in res.invalid), (key, dialect)
            # a nested id/$id (either keyword, even empty) is refused the same way
            for idkey in ("id", "$id"):
                nested = {**schema, "properties": {"box": {**box, idkey: ""}}}
                nested["properties"]["box"].pop(key)
                nested["properties"]["box"]["properties"] = {
                    "v": {"x-content-class": "number", "type": "number"}
                }
                res = _mini(tmp_path / f"id{i}{j}{idkey}", nested)
                assert any(lint.OLD_DIALECT_BASE_ERROR in line for line in res.invalid), idkey
            # 2019-09 keeps the nested scope
            modern = {**schema, "$schema": "https://json-schema.org/draft/2019-09/schema"}
            ok = _mini(tmp_path / f"m{i}{j}", modern)
            assert not any(lint.OLD_DIALECT_BASE_ERROR in line for line in ok.invalid)


# --- Fleet Observe signed pagination cursor: approved only at its own definition ------------


def _cursor_node(**over) -> dict:
    node = {
        "type": "string",
        "maxLength": 512,
        "pattern": lint.CURSOR_PATTERN,
        "x-content-class": "opaque_ref",
    }
    node.update(over)
    return node


def test_cursor_pattern_is_rejected_outside_its_allowed_locations(tmp_path: Path) -> None:
    # same node at an arbitrary location: the semantic check passes, the location check refuses
    assert lint.semantic_problem("opaque_ref", _cursor_node()) is None
    result = _mini_at(
        tmp_path,
        {"type": "object", "additionalProperties": False, "properties": {"a": _cursor_node()}},
        "optimization/t_schema.json",
    )
    assert any("signed-cursor pattern is approved only" in line for line in result.invalid)


def test_cursor_pattern_is_accepted_at_an_allowed_location_with_a_length_bound(
    tmp_path: Path, monkeypatch
) -> None:
    loc = "optimization/t_schema.json#/properties/a"
    monkeypatch.setattr(lint, "CURSOR_LOCATIONS", frozenset({loc}))
    schema = {"type": "object", "additionalProperties": False, "properties": {"a": _cursor_node()}}
    assert not _mini_at(tmp_path / "ok", schema, "optimization/t_schema.json").invalid
    unbounded = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"a": {k: v for k, v in _cursor_node().items() if k != "maxLength"}},
    }
    result = _mini_at(tmp_path / "unb", unbounded, "optimization/t_schema.json")
    assert any("needs maxLength" in line for line in result.invalid)
    oversize = {**schema, "properties": {"a": _cursor_node(maxLength=4096)}}
    result = _mini_at(tmp_path / "big", oversize, "optimization/t_schema.json")
    assert any("needs maxLength" in line for line in result.invalid)


def test_the_real_cursor_definition_is_the_only_cursor_location() -> None:
    assert lint.CURSOR_LOCATIONS == {
        "fleet_observe/fleet_observe_responses_schema.json#/definitions/Cursor"
    }
    assert lint.run_lint().invalid == []


def _agent_id_node(**over) -> dict:
    node = {
        "x-content-class": "opaque_ref",
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "description": "Agent ref.",
    }
    node.update(over)
    return node


def test_agent_id_shape_is_accepted_only_at_an_approved_location(
    tmp_path: Path, monkeypatch
) -> None:
    doc = _agent_openapi()
    # not approved: the same path parameter has no approved ref pattern and is refused
    result = _mini_at(tmp_path / "unapproved", doc, "optimization/t_endpoints.json")
    assert any(
        line.startswith(_EXEMPT_PARAM_LOC + ":") and "opaque_ref needs an approved ref pattern" in line
        for line in result.invalid
    ), result.invalid
    monkeypatch.setattr(lint, "AGENT_ID_LOCATIONS", frozenset({_EXEMPT_PARAM_LOC}))
    # approved location, exact agents-family shape, in: path, name agent_ref: accepted
    assert not _mini_at(tmp_path / "ok", doc, "optimization/t_endpoints.json").invalid


def test_agent_id_approval_refuses_any_other_shape_at_the_approved_location(
    tmp_path: Path, monkeypatch
) -> None:
    # the approved location is a real in: path parameter named agent_ref; only its shape varies
    shapes = {
        "no maxLength": {k: v for k, v in _agent_id_node().items() if k != "maxLength"},
        "maxLength 256": _agent_id_node(maxLength=256),
        "extra pattern": _agent_id_node(pattern="^.*$"),
        "extra format": _agent_id_node(format="uuid"),
        "extra enum": _agent_id_node(enum=["a"]),
        "free text type": _agent_id_node(type="string", minLength=0),
    }
    for name, node in shapes.items():
        result = _reference_tree_with_param_schema(tmp_path / name.replace(" ", "_"), node, monkeypatch)
        assert _param_refused(result), name


def test_the_real_agent_id_locations_are_the_production_reactive_agent_ref_params() -> None:
    doc = json.loads(
        (ROOT / "traigent_schema" / "schemas" / "optimization" / "tvl_reactive_endpoints.json")
        .read_text(encoding="utf-8")
    )
    expected = set()
    for path, item in doc["paths"].items():
        for method, op in item.items():
            if not isinstance(op, dict):
                continue
            for i, p in enumerate(op.get("parameters", [])):
                if p.get("name") == "agent_ref":
                    esc = path.replace("~", "~0").replace("/", "~1")
                    expected.add(
                        f"optimization/tvl_reactive_endpoints.json#/paths/{esc}/{method}/parameters/{i}/schema"
                    )
    assert len(expected) == 14
    assert lint.AGENT_ID_LOCATIONS == expected
    assert lint.run_lint().invalid == []


def test_a_response_property_that_refs_an_approved_agent_id_node_fails(
    tmp_path: Path, monkeypatch
) -> None:
    param_loc = "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/parameters/0/schema"
    monkeypatch.setattr(lint, "AGENT_ID_LOCATIONS", frozenset({param_loc}))
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/x/{agent_ref}": {
                "get": {
                    "parameters": [
                        {"name": "agent_ref", "in": "path", "required": True, "schema": _agent_id_node()}
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "properties": {
                                            "agent": {
                                                "$ref": "#/paths/~1x~1{agent_ref}/get/parameters/0/schema"
                                            }
                                        },
                                    }
                                }
                            },
                        }
                    },
                }
            }
        },
    }
    result = _mini_at(tmp_path, doc, "optimization/t_endpoints.json")
    # the approved parameter itself stays accepted; the referring response property does not
    assert not any("parameters/0/schema" in line for line in result.invalid), result.invalid
    assert any(
        "/properties/agent" in line and "opaque_ref needs an approved ref pattern" in line
        for line in result.invalid
    ), result.invalid


def test_agent_id_bounds_must_be_real_integers(tmp_path: Path, monkeypatch) -> None:
    shapes = {
        "minLength true": _agent_id_node(minLength=True),
        "maxLength 128.0": _agent_id_node(maxLength=128.0),
    }
    for name, node in shapes.items():
        result = _reference_tree_with_param_schema(tmp_path / name.replace(" ", "_"), node, monkeypatch)
        assert _param_refused(result), name


_AGENT_REF_PARAM = "#/paths/~1x~1{agent_ref}/get/parameters/0/schema"


@pytest.mark.parametrize(
    "body_schema",
    [
        {"$ref": _AGENT_REF_PARAM},
        {"anyOf": [{"$ref": _AGENT_REF_PARAM}]},
        {"oneOf": [{"$ref": _AGENT_REF_PARAM}]},
        {"allOf": [{"$ref": _AGENT_REF_PARAM}]},
    ],
    ids=["direct_ref", "anyOf", "oneOf", "allOf"],
)
def test_an_unannotated_response_body_cannot_reuse_the_agent_id_exemption(
    tmp_path: Path, monkeypatch, body_schema: dict
) -> None:
    param_loc = "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/parameters/0/schema"
    monkeypatch.setattr(lint, "AGENT_ID_LOCATIONS", frozenset({param_loc}))
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/x/{agent_ref}": {
                "get": {
                    "parameters": [
                        {"name": "agent_ref", "in": "path", "required": True, "schema": _agent_id_node()}
                    ],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {"application/json": {"schema": body_schema}},
                        }
                    },
                }
            }
        },
    }
    result = _mini_at(tmp_path, doc, "optimization/t_endpoints.json")
    # the approved parameter itself stays accepted; the body root that reuses it does not
    assert not any("parameters/0/schema" in line for line in result.invalid), result.invalid
    assert any(
        "/content/application~1json/schema" in line
        and "opaque_ref needs an approved ref pattern" in line
        for line in result.invalid
    ), result.invalid


_EXEMPT_PARAM_LOC = "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/parameters/0/schema"
_EXEMPT_PARAM_REF = "#/paths/~1x~1{agent_ref}/get/parameters/0/schema"


def _reference_tree(tmp_path: Path, files: dict, monkeypatch) -> "lint.LintResult":
    monkeypatch.setattr(lint, "AGENT_ID_LOCATIONS", frozenset({_EXEMPT_PARAM_LOC}))
    root = tmp_path / "schemas"
    for rel, doc in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")
    return lint.run_lint(root)


def _agent_openapi(*, responses=None, request_body=None, components=None) -> dict:
    get = {
        "parameters": [
            {"name": "agent_ref", "in": "path", "required": True, "schema": _agent_id_node()}
        ],
        "responses": responses or {"200": {"description": "ok"}},
    }
    if request_body is not None:
        get["requestBody"] = request_body
    doc = {"openapi": "3.0.0", "paths": {"/x/{agent_ref}": {"get": get}}}
    if components is not None:
        doc["components"] = components
    return doc


def _refused_at(result, loc: str) -> bool:
    return any(line.startswith(loc + ":") and "must not be referenced" in line for line in result.invalid)


def _approved_param_still_passes(result) -> bool:
    return not any(line.startswith(_EXEMPT_PARAM_LOC + ":") for line in result.invalid)


def test_a_response_ref_to_a_component_body_that_refs_the_exempt_pointer_fails(
    tmp_path: Path, monkeypatch
) -> None:
    components = {
        "responses": {
            "Body": {
                "description": "ok",
                "content": {"application/json": {"schema": {"$ref": _EXEMPT_PARAM_REF}}},
            }
        }
    }
    doc = _agent_openapi(
        responses={"200": {"$ref": "#/components/responses/Body"}}, components=components
    )
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(
        result,
        "optimization/t_endpoints.json#/components/responses/Body/content/application~1json/schema",
    ), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_a_request_body_ref_to_a_component_body_that_refs_the_exempt_pointer_fails(
    tmp_path: Path, monkeypatch
) -> None:
    components = {
        "requestBodies": {
            "Body": {"content": {"application/json": {"schema": {"$ref": _EXEMPT_PARAM_REF}}}}
        }
    }
    doc = _agent_openapi(
        request_body={"$ref": "#/components/requestBodies/Body"}, components=components
    )
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(
        result,
        "optimization/t_endpoints.json#/components/requestBodies/Body/content/application~1json/schema",
    ), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_a_then_properties_overlay_that_refs_the_exempt_pointer_fails(
    tmp_path: Path, monkeypatch
) -> None:
    overlay = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"kind": {"type": "string", "x-content-class": "closed_enum", "enum": ["a"]}},
        "if": {"properties": {"kind": {"const": "a"}}},
        "then": {"properties": {"agent": {"$ref": _EXEMPT_PARAM_REF}}},
    }
    doc = _agent_openapi(components={"schemas": {"Overlay": overlay}})
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(
        result, "optimization/t_endpoints.json#/components/schemas/Overlay/then/properties/agent"
    ), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_an_intermediate_null_annotation_that_refs_the_exempt_pointer_fails_from_a_body(
    tmp_path: Path, monkeypatch
) -> None:
    components = {
        "schemas": {"Mid": {"x-content-class": None, "$ref": _EXEMPT_PARAM_REF}}
    }
    doc = _agent_openapi(
        responses={
            "200": {
                "description": "ok",
                "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Mid"}}},
            }
        },
        components=components,
    )
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(result, "optimization/t_endpoints.json#/components/schemas/Mid"), result.invalid
    assert _refused_at(
        result,
        "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/responses/200/content/application~1json/schema",
    ), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_a_direct_ref_from_another_file_to_the_exempt_pointer_fails(
    tmp_path: Path, monkeypatch
) -> None:
    other = {
        "type": "object",
        "additionalProperties": False,
        "properties": {"agent": {"$ref": "t_endpoints.json" + _EXEMPT_PARAM_REF}},
    }
    result = _reference_tree(
        tmp_path,
        {"optimization/t_endpoints.json": _agent_openapi(), "optimization/t_other.json": other},
        monkeypatch,
    )
    assert _refused_at(result, "optimization/t_other.json#/properties/agent"), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def _param_at(doc: dict) -> dict:
    return doc["paths"]["/x/{agent_ref}"]["get"]["parameters"][0]


def test_another_operation_that_refs_the_whole_parameter_object_fails(
    tmp_path: Path, monkeypatch
) -> None:
    doc = _agent_openapi()
    doc["paths"]["/y/{agent_ref}"] = {
        "get": {
            "parameters": [{"$ref": "#/paths/~1x~1{agent_ref}/get/parameters/0"}],
            "responses": {"200": {"description": "ok"}},
        }
    }
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(result, "optimization/t_endpoints.json#/paths/~1y~1{agent_ref}/get/parameters/0"), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_a_percent_encoded_ref_to_the_exempt_schema_fails(tmp_path: Path, monkeypatch) -> None:
    doc = _agent_openapi(
        responses={
            "200": {
                "description": "ok",
                "content": {
                    "application/json": {
                        "schema": {"$ref": "#/paths/~1x~1%7Bagent_ref%7D/get/parameters/0/schema"}
                    }
                },
            }
        }
    )
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(
        result,
        "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/responses/200/content/application~1json/schema",
    ), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_a_dynamic_ref_to_the_exempt_schema_fails(tmp_path: Path, monkeypatch) -> None:
    doc = _agent_openapi(
        responses={
            "200": {
                "description": "ok",
                "content": {
                    "application/json": {
                        "schema": {"$dynamicRef": _EXEMPT_PARAM_REF}
                    }
                },
            }
        }
    )
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(
        result,
        "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/responses/200/content/application~1json/schema",
    ), result.invalid
    assert _approved_param_still_passes(result), result.invalid


def test_the_exempt_shape_on_a_query_parameter_named_agent_ref_fails(
    tmp_path: Path, monkeypatch
) -> None:
    doc = _agent_openapi()
    _param_at(doc)["in"] = "query"
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert any(
        line.startswith(_EXEMPT_PARAM_LOC + ":") and "opaque_ref needs an approved ref pattern" in line
        for line in result.invalid
    ), result.invalid


def test_the_exempt_shape_under_a_path_parameter_with_another_name_fails(
    tmp_path: Path, monkeypatch
) -> None:
    doc = _agent_openapi()
    _param_at(doc)["name"] = "other"
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert any(
        line.startswith(_EXEMPT_PARAM_LOC + ":") and "opaque_ref needs an approved ref pattern" in line
        for line in result.invalid
    ), result.invalid


def _reference_tree_with_param_schema(tmp_path: Path, node: dict, monkeypatch):
    doc = _agent_openapi()
    _param_at(doc)["schema"] = node
    return _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)


def _param_refused(result) -> bool:
    return any(
        line.startswith(_EXEMPT_PARAM_LOC + ":") and "opaque_ref needs an approved ref pattern" in line
        for line in result.invalid
    )


_BODY_LOC = (
    "optimization/t_endpoints.json#/paths/~1x~1{agent_ref}/get/responses/200/content/application~1json/schema"
)


def _body_ref_doc(ref: str) -> dict:
    return _agent_openapi(
        responses={
            "200": {
                "description": "ok",
                "content": {"application/json": {"schema": {"$ref": ref}}},
            }
        }
    )


def test_a_ref_beneath_the_exempt_parameter_schema_fails(tmp_path: Path, monkeypatch) -> None:
    doc = _body_ref_doc(_EXEMPT_PARAM_REF + "/type")
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": doc}, monkeypatch)
    assert _refused_at(result, _BODY_LOC), result.invalid


def test_a_leading_zero_array_index_does_not_reach_the_exempt_schema(tmp_path: Path, monkeypatch) -> None:
    ref = "#/paths/~1x~1{agent_ref}/get/parameters/00/schema"
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": _body_ref_doc(ref)}, monkeypatch)
    assert any(line.startswith(_BODY_LOC + ":") for line in result.unresolved), result.unresolved


def test_a_negative_array_index_does_not_reach_the_exempt_schema(tmp_path: Path, monkeypatch) -> None:
    ref = "#/paths/~1x~1{agent_ref}/get/parameters/-1/schema"
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": _body_ref_doc(ref)}, monkeypatch)
    assert any(line.startswith(_BODY_LOC + ":") for line in result.unresolved), result.unresolved


def test_an_id_base_reference_with_a_dot_segment_is_refused(tmp_path: Path, monkeypatch) -> None:
    ref = "https://schemas.traigent.ai/./optimization/t_endpoints.json" + _EXEMPT_PARAM_REF
    result = _reference_tree(tmp_path, {"optimization/t_endpoints.json": _body_ref_doc(ref)}, monkeypatch)
    assert _refused_at(result, _BODY_LOC), result.invalid
    assert _approved_param_still_passes(result), result.invalid


@pytest.mark.parametrize("referring_dir", ["legend", "other"])
@pytest.mark.parametrize("index", ["00", "+0", "-1", "0"])
def test_a_reference_into_the_exempt_file_from_an_unwalked_document_is_refused(
    tmp_path: Path, monkeypatch, referring_dir: str, index: str
) -> None:
    # legend/ is excluded from the walk and other/ is outside ROOT_DIRS: the walker never visits
    # these documents, so the whole-tree rule must refuse them, unresolvable aliases included
    ref = f"../optimization/t_endpoints.json#/paths/~1x~1{{agent_ref}}/get/parameters/{index}/schema"
    referrer = {"type": "object", "properties": {"a": {"$ref": ref}}}
    result = _reference_tree(
        tmp_path,
        {"optimization/t_endpoints.json": _agent_openapi(), f"{referring_dir}/x.json": referrer},
        monkeypatch,
    )
    assert _refused_at(result, f"{referring_dir}/x.json#/properties/a"), result.invalid


# -- customer-surface audit (default-deny coverage of customer-text documents) ---------------------

SURFACE_DOC = "execution/surface_schema.json"


def _surface(tmp_path: Path, monkeypatch, schema: dict, server: dict | None = None):
    monkeypatch.setitem(lint.CUSTOMER_SURFACE_SERVER_FIELDS, SURFACE_DOC, server or {})
    return _tree(tmp_path, {SURFACE_DOC: schema})


def test_surface_untagged_free_string_fails(tmp_path: Path, monkeypatch) -> None:
    schema = {"type": "object", "properties": {"agent_name": {"type": "string", "maxLength": 9}}}
    result = _surface(tmp_path, monkeypatch, schema)
    assert any("untagged customer text" in w and "agent_name" in w for w in result.invalid)
    assert not result.ok


def test_surface_untagged_free_form_object_fails(tmp_path: Path, monkeypatch) -> None:
    schema = {"definitions": {"Cfg": {"type": "object", "additionalProperties": True}}}
    result = _surface(tmp_path, monkeypatch, schema)
    assert any("untagged customer text" in w and "Cfg" in w for w in result.invalid)


def test_surface_tagged_fields_pass_and_enter_the_findings(tmp_path: Path, monkeypatch) -> None:
    schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "agent_name": {"type": "string", "maxLength": 9, "x-content-class": "customer_content"},
            "agent_id": {
                "type": ["string", "null"],
                "maxLength": 9,
                "x-content-class": "customer_identifier",
            },
            "state": {"type": "string", "enum": ["a", "b"]},
            "at": {"type": "string", "format": "date-time"},
        },
    }
    result = _surface(tmp_path, monkeypatch, schema)
    assert result.ok, result.invalid
    classes = {f.loc: f.cls for f in result.findings}
    assert classes[f"{SURFACE_DOC}#/properties/agent_name"] == "customer_content"
    assert classes[f"{SURFACE_DOC}#/properties/agent_id"] == "customer_identifier"


def test_surface_tagged_field_still_needs_its_bound(tmp_path: Path, monkeypatch) -> None:
    schema = {"properties": {"q": {"type": "string", "x-content-class": "customer_content"}}}
    result = _surface(tmp_path, monkeypatch, schema)
    assert any("customer_content needs a bounded type" in w for w in result.invalid)


def test_surface_server_field_entry_passes_and_stale_entry_fails(
    tmp_path: Path, monkeypatch
) -> None:
    schema = {"properties": {"ref": {"type": "string"}, "n": {"type": "integer"}}}
    ok = _surface(tmp_path, monkeypatch, schema, {"/properties/ref": "server id"})
    assert ok.ok, ok.invalid
    stale = _surface(tmp_path, monkeypatch, schema, {"/properties/n": "not a free field"})
    assert any("stale CUSTOMER_SURFACE_SERVER_FIELDS" in w for w in stale.invalid)


def test_surface_untagged_email_or_uri_string_fails(tmp_path: Path, monkeypatch) -> None:
    for fmt in ("email", "uri", "hostname"):
        schema = {"properties": {"contact": {"type": "string", "format": fmt}}}
        result = _surface(tmp_path, monkeypatch, schema)
        assert any("untagged customer text" in w and "contact" in w for w in result.invalid), fmt


def test_surface_structural_formats_pass_untagged(tmp_path: Path, monkeypatch) -> None:
    for fmt in ("date-time", "date", "uuid"):
        schema = {"properties": {"at": {"type": "string", "format": fmt}}}
        assert _surface(tmp_path, monkeypatch, schema).ok, fmt


def test_surface_open_object_with_declared_properties_fails(tmp_path: Path, monkeypatch) -> None:
    declared = {"properties": {"a": {"type": "string", "enum": ["x"]}}}
    for extra in ({}, {"additionalProperties": True}):
        schema = {"definitions": {"Env": {"type": "object", **declared, **extra}}}
        result = _surface(tmp_path, monkeypatch, schema)
        assert any("untagged customer text" in w and "Env" in w for w in result.invalid), extra


def test_surface_closed_object_passes(tmp_path: Path, monkeypatch) -> None:
    schema = {
        "definitions": {
            "Closed": {
                "type": "object",
                "properties": {"a": {"type": "string", "enum": ["x"]}},
                "additionalProperties": False,
            }
        }
    }
    assert _surface(tmp_path, monkeypatch, schema).ok


def test_surface_unbounded_content_entry_passes_and_stale_entry_fails(
    tmp_path: Path, monkeypatch
) -> None:
    schema = {"properties": {"q": {"type": "string", "x-content-class": "customer_content"}}}
    monkeypatch.setitem(
        lint.CUSTOMER_SURFACE_UNBOUNDED_CONTENT, SURFACE_DOC, {"/properties/q": "r"}
    )
    ok = _surface(tmp_path, monkeypatch, schema)
    assert ok.ok, ok.invalid
    bounded = {
        "properties": {
            "q": {"type": "string", "maxLength": 5, "x-content-class": "customer_content"}
        }
    }
    stale = _surface(tmp_path, monkeypatch, bounded)
    assert any("UNBOUNDED_CONTENT" in w for w in stale.invalid)
    ident = {"properties": {"q": {"type": "string", "x-content-class": "customer_identifier"}}}
    assert not _surface(tmp_path, monkeypatch, ident).ok


def test_surface_rejects_a_non_customer_class(tmp_path: Path, monkeypatch) -> None:
    schema = {"properties": {"x": {"type": "string", "maxLength": 3, "x-content-class": "digest"}}}
    result = _surface(tmp_path, monkeypatch, schema)
    assert any("may carry only" in w for w in result.invalid)


def test_surface_conditional_restatements_are_not_audited(tmp_path: Path, monkeypatch) -> None:
    schema = {
        "properties": {
            "a": {"type": "string", "maxLength": 3, "x-content-class": "customer_identifier"}
        },
        "allOf": [{"if": {"properties": {"a": {"type": "string"}}}, "then": {"required": ["a"]}}],
    }
    assert _surface(tmp_path, monkeypatch, schema).ok


def test_customer_content_accepts_a_bounded_scalar_mix() -> None:
    mixed = {"type": ["string", "number", "boolean"], "maxLength": 255}
    assert lint.semantic_problem("customer_content", mixed) is None
    assert lint.semantic_problem("customer_content", {"type": ["string", "number"]})


def test_experiment_group_document_is_audited_and_fully_covered() -> None:
    result = lint.run_lint()
    rel = "execution/experiment_group_schema.json"
    assert rel in result.documents
    assert rel in lint.CUSTOMER_SURFACE_SERVER_FIELDS
    assert not [w for w in result.invalid if w.startswith(rel)], result.invalid
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))["classes"]
    base = f"{rel}#/definitions/ExperimentGroupOverview/properties"
    assert manifest[f"{base}/agent_name"] == "customer_content"
    assert manifest[f"{base}/dataset_label"] == "customer_content"
    assert manifest[f"{base}/agent_id"] == "customer_identifier"


def test_experiment_run_ids_are_tagged_not_server_fields() -> None:
    rel = "execution/experiment_group_schema.json"
    server = lint.CUSTOMER_SURFACE_SERVER_FIELDS[rel]
    assert not [p for p in server if "experiment_run" in p or p.endswith("/properties/run_id")]
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))["classes"]
    base = f"{rel}#/definitions"
    assert manifest[f"{base}/GroupedConfigurationRun/properties/experiment_run_id"] == (
        "customer_identifier"
    )
    assert manifest[f"{base}/ExperimentGroupOverview/properties/run_id"] == "customer_identifier"
