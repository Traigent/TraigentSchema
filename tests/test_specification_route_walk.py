"""Walk every specification operation to the schemas actually wired to its responses.

Each declared response is resolved through its ``$ref`` chain, file by file. Success bodies must be
the specification family's own closed documents; error bodies must be closed bodies whose property
set is exactly the declared one, with fixed values. Only two shared refusal bodies are allowed, each
pinned by exact path.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tests._schema_refs import load_json
from tests.test_specification_contract import (
    DOMAIN,
    ERROR_BODY_PROPERTIES,
    READ,
    S,
)

ENDPOINT_DOCS = ("specification_endpoints.json", READ)
SHARED_ERROR_BODIES = {
    # exact resolved location -> exact property set
    ("optimization/release_acceptance_schema.json", "ReleaseRefusal"): {
        "success", "error", "error_code", "message",
    },
    ("closed_request_error_schema.json", "PayloadTooLarge"): {"success", "error", "code"},
}
EXTRA_ERROR_PROPERTIES = {
    "SpecificationConflict": {"details"},
    "SpecificationRateLimited": {"retry_after_seconds"},
}
SUCCESS_STATUSES = {"200", "201"}


# Under draft-07 a ``$ref`` makes every sibling keyword ignored, so a node holding a ``$ref`` may carry
# nothing but annotations (plus ``x-*`` extensions); anything else would be checked here and not enforced.
REF_SIBLING_ANNOTATIONS = {"description", "title", "$comment", "examples"}


# Keys whose value is a map of NAMES to schemas (a name there is never a keyword), and keys whose value
# is data or an annotation, never a schema.
NAME_MAPS = {"properties", "patternProperties", "definitions", "$defs", "dependencies"}
DATA_KEYS = {"const", "enum", "default", "examples"}


def scan_ref_siblings(node: Any, base: Path, where: str, seen: set | None = None, location: str = "") -> None:
    """Property: in every schema subtree reached, a node holding ``$ref`` has no sibling but annotations.

    One generic scan: it descends into every dict and list value under any keyword (name maps are
    scanned by their values), skips data positions, and follows every ``$ref`` target into its own
    document, once.
    """
    seen = set() if seen is None else seen
    if isinstance(node, list):
        for i, item in enumerate(node):
            scan_ref_siblings(item, base, where, seen, f"{location}/{i}")
        return
    if not isinstance(node, dict):
        return
    if isinstance(node.get("$ref"), str):
        extra = sorted(
            k for k in node
            if k != "$ref" and k not in REF_SIBLING_ANNOTATIONS and not k.startswith("x-")
        )
        assert not extra, (where, location, "ref with sibling keywords", extra)
        path, pointer = _split(node["$ref"], base)
        if (path, pointer) not in seen:
            seen.add((path, pointer))
            scan_ref_siblings(_pointer(load_json(path), pointer), path, where, seen, f"{path.name}#{pointer}")
    for key, value in node.items():
        if key == "$ref" or key in DATA_KEYS or key.startswith("x-"):
            continue
        if key in NAME_MAPS and isinstance(value, dict):
            for name, sub in value.items():
                scan_ref_siblings(sub, base, where, seen, f"{location}/{key}/{name}")
        else:
            scan_ref_siblings(value, base, where, seen, f"{location}/{key}")


def _split(ref: str, base: Path) -> tuple[Path, str]:
    target, _, pointer = ref.partition("#")
    path = (base.parent / target).resolve() if target else base
    return path, pointer


def _pointer(doc: Any, pointer: str) -> Any:
    node = doc
    for part in [p for p in pointer.split("/") if p]:
        node = node[part]
    return node


def resolve(ref: str, base: Path) -> tuple[Path, str, Any]:
    """Follow a ``$ref`` chain to the schema that is not itself a bare ``$ref``."""
    seen = set()
    while True:
        path, pointer = _split(ref, base)
        assert (path, pointer) not in seen, "ref cycle"
        seen.add((path, pointer))
        node = _pointer(load_json(path), pointer)
        if isinstance(node, dict) and "$ref" in node:
            ref, base = node["$ref"], path
            continue
        return path, pointer, node


def reachable(node: Any, base: Path, seen: set | None = None):
    """Yield (location, node) for every schema node reachable from ``node``, following every ref."""
    seen = set() if seen is None else seen
    if isinstance(node, dict):
        yield base.name, node
        if isinstance(node.get("$ref"), str):
            path, pointer = _split(node["$ref"], base)
            if (path, pointer) not in seen:
                seen.add((path, pointer))
                yield from reachable(_pointer(load_json(path), pointer), path, seen)
        for key, value in node.items():
            if key != "$ref":
                yield from reachable(value, base, seen)
    elif isinstance(node, list):
        for value in node:
            yield from reachable(value, base, seen)


def operations():
    for doc in ENDPOINT_DOCS:
        path = DOMAIN / doc
        for route, item in load_json(path)["paths"].items():
            for method, op in item.items():
                yield path, route, method, op


def _alternatives(schema: dict, base: Path):
    """The error bodies a declared response can carry: the schema itself or each anyOf member."""
    if "anyOf" in schema:
        for member in schema["anyOf"]:
            yield resolve(member["$ref"], base)
    else:
        yield resolve(schema["$ref"], base)


def _relative(path: Path) -> str:
    return path.relative_to(S.resolve()).as_posix()


CONDITIONAL = ("if", "then", "else", "not")
COMBINATORS = ("allOf", "anyOf", "oneOf")
# Keys a refinement node may carry: it narrows a value defined elsewhere and defines nothing itself.
REFINEMENT_KEYS = {
    "properties", "required", "if", "then", "else", "not",
    "description", "title", "$comment", "x-content-class",
}


def _is_object_typed(node: Any) -> bool:
    types = node.get("type") if isinstance(node, dict) else None
    return types == "object" or types == ["object"]


def _resolves_to_object(node: Any, base: Path) -> bool:
    """Whether a node, followed through its ``$ref`` chain, is typed as exactly an object."""
    if not isinstance(node, dict):
        return False
    if "$ref" in node:
        path, pointer = _split(node["$ref"], base)
        return _resolves_to_object(_pointer(load_json(path), pointer), path)
    return _is_object_typed(node)


def _defines_a_value(node: dict) -> bool:
    return (
        "const" in node
        or "enum" in node
        or "type" in node
        or any(k in node for k in COMBINATORS)
    )


def _is_refinement(node: dict) -> bool:
    """Only properties, required and conditionals: it defines no value type of its own."""
    defined = _defines_a_value(node)
    return not defined and set(node) <= REFINEMENT_KEYS and (
        "properties" in node or bool(set(node) & set(CONDITIONAL))
    )


def check_node(
    node: Any,
    base: Path,
    where: str,
    location: str = "",
    seen: set | None = None,
    object_fixed: bool = False,
) -> int:
    """Prove a schema node is closed, following every ``$ref``. Returns the number of nodes checked.

    A node is closed when it is a const, an enum, a ``$ref`` to a closed node, a combinator whose
    branches are all closed, or has an explicit ``type`` where every listed type satisfies its rule.
    A refinement node (only properties, required and conditionals, no type) constrains nothing but
    an object, so it may pass only where the value's type is already fixed as object
    (``object_fixed``): an allOf branch of a node that itself has type object, or an allOf branch
    whose sibling branches all resolve to type object. Every anyOf/oneOf branch is closed on its
    own, never through its siblings or its parent's type. Anywhere else it is an unrestricted node.
    """
    seen = set() if seen is None else seen
    assert isinstance(node, dict), (where, location, "unrestricted node")
    count = 1
    if "$ref" in node:
        path, pointer = _split(node["$ref"], base)
        if (path, pointer, object_fixed) not in seen:
            seen.add((path, pointer, object_fixed))
            target = _pointer(load_json(path), pointer)
            count += check_node(target, path, where, f"{path.name}#{pointer}", seen, object_fixed)
        return count
    refinement = _is_refinement(node)
    defined = _defines_a_value(node)
    assert defined or (refinement and object_fixed), (where, location, "unrestricted node")
    for key in COMBINATORS:
        branches = node.get(key, [])
        typed = [b for b in branches if isinstance(b, dict) and not _is_refinement(b)]
        siblings_object = bool(typed) and all(_resolves_to_object(b, base) for b in typed)
        # only allOf may fix the type (parent or siblings); an anyOf/oneOf branch stands on its own
        branch_fixed = key == "allOf" and (_is_object_typed(node) or siblings_object)
        for i, branch in enumerate(branches):
            count += check_node(branch, base, where, f"{location}/{key}/{i}", seen, branch_fixed)
    for key in CONDITIONAL:
        if key in node:
            count += check_conditional(node[key], where, f"{location}/{key}")
    for name, prop in node.get("properties", {}).items():
        count += check_node(prop, base, where, f"{location}/properties/{name}", seen)
    if "const" in node or "enum" in node:
        return count
    types = node.get("type", [])
    types = [types] if isinstance(types, str) else types
    for kind in types:
        if kind == "object":
            assert node.get("additionalProperties") is False, (where, location, "open object")
        elif kind == "string":
            restricted = any(k in node for k in ("enum", "const", "pattern"))
            assert restricted, (where, location, "free string")
        elif kind in ("integer", "number"):
            assert "minimum" in node and "maximum" in node, (where, location, "unbounded number")
        elif kind == "array":
            assert "items" in node and "maxItems" in node, (where, location, "unbounded array")
            count += check_node(node["items"], base, where, f"{location}/items", seen)
        else:
            assert kind in ("boolean", "null"), (where, location, "unknown type")
    return count


def check_conditional(node: Any, where: str, location: str) -> int:
    """Inside if/then/else/not: a value condition, not a value definition.

    Walked, never required to be typed.
    """
    count = 1
    if not isinstance(node, dict):
        return count
    for name, prop in node.get("properties", {}).items():
        count += check_conditional(prop, where, f"{location}/properties/{name}")
    for key in CONDITIONAL + COMBINATORS:
        if key in node:
            sub = node[key] if isinstance(node[key], list) else [node[key]]
            for i, item in enumerate(sub):
                count += check_conditional(item, where, f"{location}/{key}/{i}")
    return count


def _check_success(where: str, ref: str, base: Path) -> None:
    path, _, schema = resolve(ref, base)
    assert path.parent == DOMAIN.resolve(), f"{where}: success body is not a specification document"
    assert check_node(schema, path, where, path.name) > 1


def _check_error(where: str, body_path: Path, name: str, body: dict) -> None:
    pointer_name = name.rpartition("/")[2]
    shared = (_relative(body_path), pointer_name)
    props = body["properties"]
    assert body["additionalProperties"] is False, where
    if shared in SHARED_ERROR_BODIES:
        assert set(props) == SHARED_ERROR_BODIES[shared], (where, sorted(props))
    else:
        assert body_path == (DOMAIN / "specification_error_schema.json").resolve(), (
            where, "error body is neither a specification refusal nor a pinned shared one",
            shared,
        )
        want = ERROR_BODY_PROPERTIES | EXTRA_ERROR_PROPERTIES.get(pointer_name, set())
        assert set(props) == want, (where, sorted(props))
    for prop, spec in props.items():
        if prop in EXTRA_ERROR_PROPERTIES.get(pointer_name, set()):
            continue
        assert "const" in spec or "enum" in spec, (where, prop)
    # Every node of the body, nested fields and the extra properties included, through every ref.
    check_node(body, body_path, where, name or body_path.name)


def test_every_route_response_resolves_to_a_closed_specification_schema():
    seen_ops = 0
    seen_success = 0
    seen_errors = 0
    for path, route, method, op in operations():
        seen_ops += 1
        statuses = set(op["responses"])
        assert statuses & SUCCESS_STATUSES, (method, route)
        for status, response in op["responses"].items():
            where = f"{method} {route} {status}"
            schema = response["content"]["application/json"]["schema"]
            scan_ref_siblings(schema, path, where)
            if status in SUCCESS_STATUSES:
                seen_success += 1
                _check_success(where, schema["$ref"], path)
                continue
            assert status.isdigit() and int(status) >= 400, where
            for body_path, pointer, body in _alternatives(schema, path):
                seen_errors += 1
                _check_error(where, body_path, pointer, body)
    assert seen_ops == 7
    assert seen_success >= 8 and seen_errors >= 50


def _walk(node: dict) -> None:
    scan_ref_siblings(node, DOMAIN / "specification_endpoints.json", "synthetic")
    check_node(node, DOMAIN / "specification_endpoints.json", "synthetic", "/node")


def test_a_refinement_node_passes_only_where_the_value_is_already_an_object() -> None:
    import pytest

    refinement = {"properties": {"a": {"const": "x"}}}
    closed_object = {"type": "object", "additionalProperties": False, "properties": {}}
    # under an object parent, or as an allOf sibling of a closed object
    _walk({**closed_object, "allOf": [refinement]})
    _walk({"allOf": [closed_object, refinement]})
    # a bare refinement, or one beside a non-object branch, leaves the value unrestricted
    for bad in (
        refinement,
        {"anyOf": [{"const": "fixed message"}, {"properties": {}}]},
        {"oneOf": [{"type": "null"}, refinement]},
        {"anyOf": [refinement]},
        {"if": {"properties": {}}, "then": {"properties": {}}},
    ):
        with pytest.raises(AssertionError, match="unrestricted node"):
            _walk(bad)


PROPS_ONLY = {"properties": {"a": {"const": "x"}}}
CLOSED_OBJECT = {"type": "object", "additionalProperties": False, "properties": {}}


def test_a_properties_only_branch_beside_a_closed_object_fails_in_anyof() -> None:
    import pytest

    with pytest.raises(AssertionError):
        _walk({"anyOf": [CLOSED_OBJECT, PROPS_ONLY]})


def test_a_properties_only_branch_beside_a_closed_object_fails_in_oneof() -> None:
    import pytest

    with pytest.raises(AssertionError):
        _walk({"oneOf": [CLOSED_OBJECT, PROPS_ONLY]})


def test_a_properties_only_branch_fails_in_either_order_in_anyof_and_oneof() -> None:
    import pytest

    for key in ("anyOf", "oneOf"):
        with pytest.raises(AssertionError):
            _walk({key: [PROPS_ONLY, CLOSED_OBJECT]})


def test_a_properties_only_allof_sibling_of_a_closed_object_still_passes() -> None:
    assert _walk({"allOf": [CLOSED_OBJECT, PROPS_ONLY]}) is None


def test_an_object_typed_parent_does_not_close_a_properties_only_anyof_or_oneof_branch() -> None:
    import pytest

    parent = {"type": "object", "additionalProperties": False, "properties": {}}
    for key in ("anyOf", "oneOf"):
        for branches in ([PROPS_ONLY], [PROPS_ONLY, CLOSED_OBJECT], [CLOSED_OBJECT, PROPS_ONLY]):
            with pytest.raises(AssertionError, match="unrestricted node"):
                _walk({**parent, key: branches})


def test_an_object_typed_parent_still_fixes_the_type_for_an_allof_branch() -> None:
    parent = {"type": "object", "additionalProperties": False, "properties": {}}
    assert _walk({**parent, "allOf": [PROPS_ONLY]}) is None
    assert _walk({**parent, "allOf": [CLOSED_OBJECT, PROPS_ONLY]}) is None


GENERIC_ENVELOPE_REF = "../error_envelope_schema.json"


def _walk_response(response_schema: dict) -> None:
    """Resolve a declared error response the way the route walk does, then walk every body."""
    base = DOMAIN / "specification_endpoints.json"
    scan_ref_siblings(response_schema, base, "synthetic")
    for body_path, pointer, body in _alternatives(response_schema, base):
        _check_error("synthetic", body_path, pointer, body)


def test_a_ref_beside_anyof_in_a_response_is_refused() -> None:
    import pytest

    closed = [{"$ref": "specification_error_schema.json#/definitions/SpecificationNotFound"}]
    for node in (
        {"$ref": GENERIC_ENVELOPE_REF, "anyOf": closed},
        {"anyOf": closed, "$ref": GENERIC_ENVELOPE_REF},
    ):
        with pytest.raises(AssertionError, match="ref with sibling"):
            _walk_response(node)


def test_a_ref_beside_a_schema_keyword_inside_a_body_is_refused() -> None:
    import pytest

    for sibling in ({"anyOf": [CLOSED_OBJECT]}, {"type": "string"}, {"properties": {}}):
        for node in ({"$ref": GENERIC_ENVELOPE_REF, **sibling}, {**sibling, "$ref": GENERIC_ENVELOPE_REF}):
            with pytest.raises(AssertionError, match="ref with sibling"):
                _walk(node)


def test_a_ref_with_only_annotation_siblings_is_still_accepted() -> None:
    assert _walk({"$ref": "specification_error_schema.json#/definitions/SpecificationNotFound",
                  "description": "annotation only"}) is None
    assert _walk({"description": "annotation only",
                  "$ref": "specification_error_schema.json#/definitions/SpecificationNotFound"}) is None
    assert REF_SIBLING_ANNOTATIONS == {"description", "title", "$comment", "examples"}


def _scan_doc(tmp_path: Path) -> Path:
    import json

    doc = tmp_path / "doc.json"
    doc.write_text(json.dumps({"definitions": {
        "C": {"type": "string", "pattern": "^x$"},
        "Holder": {"properties": {"p": {"$ref": "#/definitions/C", "anyOf": [{"const": "x"}]}}},
    }}))
    return doc


def _bad(sibling: str) -> dict:
    return {"$ref": "#/definitions/C", **({"required": ["flag"]} if sibling == "required"
                                          else {"anyOf": [{"const": "x"}]})}


REF_SIBLING_POSITIONS = {
    "if": lambda x: {"if": x},
    "then": lambda x: {"then": x},
    "else": lambda x: {"else": x},
    "not": lambda x: {"not": x},
    "items": lambda x: {"items": x},
    "additionalProperties": lambda x: {"additionalProperties": x},
    "property value": lambda x: {"properties": {"p": x}},
    "patternProperties value": lambda x: {"patternProperties": {"^a": x}},
    "allOf member": lambda x: {"allOf": [{"const": 1}, x]},
    "anyOf member": lambda x: {"anyOf": [x]},
    "oneOf member": lambda x: {"oneOf": [x]},
    "definitions entry": lambda x: {"definitions": {"D": x}},
    "nested in conditional in combinator": lambda x: {
        "allOf": [{"if": {"properties": {"a": {"then": {"properties": {"b": x}}}}}}]
    },
    "through a ref to a definition": lambda x: {"$ref": "#/definitions/Holder"},
}


import pytest  # noqa: E402


@pytest.mark.parametrize("sibling", ["required", "anyOf"])
@pytest.mark.parametrize("position", sorted(REF_SIBLING_POSITIONS))
def test_a_ref_with_a_schema_keyword_sibling_is_reported_at_every_position(tmp_path, position, sibling):
    node = REF_SIBLING_POSITIONS[position](_bad(sibling))
    with pytest.raises(AssertionError, match="ref with sibling"):
        scan_ref_siblings(node, _scan_doc(tmp_path), "synthetic")


@pytest.mark.parametrize("node", [
    {"properties": {"$ref": {"type": "string", "pattern": "^x$"}}},
    {"const": {"$ref": "#/definitions/C", "required": ["flag"]}},
    {"enum": [{"$ref": "#/definitions/C", "required": ["flag"]}]},
    {"default": {"$ref": "#/definitions/C", "required": ["flag"]}},
    {"examples": [{"$ref": "#/definitions/C", "required": ["flag"]}], "type": "object"},
    {"properties": {"p": {"$ref": "#/definitions/C", "description": "annotation only"}}},
    {"$ref": "#/definitions/C", "x-note": "extension", "title": "t", "$comment": "c"},
])
def test_ref_scan_accepts_property_names_data_positions_and_annotations(tmp_path, node):
    assert scan_ref_siblings(node, _scan_doc(tmp_path), "synthetic") is None
