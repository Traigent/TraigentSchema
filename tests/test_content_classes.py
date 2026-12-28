"""The public content-class rules (``traigent_schema.content_classes``)."""

from __future__ import annotations

import pytest

from traigent_schema.content_classes import (
    BASE64URL_PATTERN,
    CONTENT_CLASSES,
    UUID_PATTERN,
    semantic_problem,
    value_class_problem,
)

VERSION_PATTERN = "^[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}(?![\\s\\S])"
EXTRA_PATTERN = "^job_[0-9a-f]{32}$"
NOTE = "x-content-note"


def _node(cls: str, **keywords) -> dict:
    return {"x-content-class": cls, **keywords}


def _string(cls: str, **keywords) -> dict:
    return _node(cls, type="string", **keywords)


# class -> (accepted node, rejected node)
CASES = {
    "opaque_ref": (
        _string("opaque_ref", pattern=UUID_PATTERN),
        _string("opaque_ref", pattern="^.*$"),
    ),
    "closed_enum": (_string("closed_enum", enum=["a"]), _string("closed_enum")),
    "number": (_node("number", type="integer"), _string("number")),
    "digest": (
        _string("digest", pattern="^[0-9a-f]{64}$"),
        _string("digest", pattern="^.*$"),
    ),
    "key_material": (
        _string("key_material", pattern=BASE64URL_PATTERN, maxLength=64),
        _string("key_material", pattern=BASE64URL_PATTERN),
    ),
    "timestamp": (_string("timestamp", format="date-time"), _string("timestamp")),
    "code_identifier": (
        _string("code_identifier", pattern="^[a-z_.]+:[a-z_]+$"),
        _string("code_identifier", pattern="^.*$"),
    ),
    "encrypted_blob": (
        _string("encrypted_blob", pattern=BASE64URL_PATTERN, maxLength=64),
        _string("encrypted_blob", pattern=BASE64URL_PATTERN),
    ),
    # auth_header asks for a string type and nothing more
    "auth_header": (_string("auth_header"), _node("auth_header", type="integer")),
    "version": (
        _string("version", pattern=VERSION_PATTERN, maxLength=11),
        _string("version", pattern=VERSION_PATTERN),
    ),
    "server_text": (
        _string("server_text", maxLength=80, **{NOTE: "fixed templates"}),
        _string("server_text", maxLength=80),
    ),
    "legacy_content": (
        _string("legacy_content", **{NOTE: "scheduled for removal"}),
        _string("legacy_content"),
    ),
}


def test_every_class_has_a_case():
    assert set(CASES) == set(CONTENT_CLASSES)


@pytest.mark.parametrize("cls", sorted(CASES))
def test_each_class_accepts_and_rejects(cls):
    good, bad = CASES[cls]
    assert value_class_problem(good) is None
    assert value_class_problem(bad)


def test_missing_and_unknown_class():
    assert value_class_problem({"type": "string"}) == "missing x-content-class"
    assert value_class_problem(_string("free_text")) == "unknown class 'free_text'"


def test_legacy_content_needs_a_note():
    assert value_class_problem(_string("legacy_content")) == ("legacy_content needs x-content-note")
    # a noted legacy node is not judged by its other keywords
    assert value_class_problem(_node("legacy_content", type="object", **{NOTE: "n"})) is None


def test_extra_ref_pattern_is_accepted_only_exactly_and_only_for_opaque_ref():
    extra = frozenset({EXTRA_PATTERN})
    ref = _string("opaque_ref", pattern=EXTRA_PATTERN)
    assert value_class_problem(ref)
    assert value_class_problem(ref, extra_ref_patterns=extra) is None
    assert semantic_problem("opaque_ref", ref, extra_ref_patterns=extra) is None

    digest = _string("digest", pattern=EXTRA_PATTERN)
    assert value_class_problem(digest, extra_ref_patterns=extra)

    near = _string("opaque_ref", pattern=EXTRA_PATTERN.rstrip("$"))
    assert value_class_problem(near, extra_ref_patterns=extra)


@pytest.mark.parametrize("cls", [["closed_enum"], {"a": 1}, 3])
def test_a_non_string_class_is_unknown(cls):
    assert value_class_problem({"type": "string", "x-content-class": cls}).startswith(
        "unknown class"
    )


@pytest.mark.parametrize("note", ["   ", 1, ["n"]])
def test_a_blank_or_non_text_legacy_note_is_refused(note):
    node = {"type": "string", "x-content-class": "legacy_content", "x-content-note": note}
    assert value_class_problem(node) == "legacy_content needs x-content-note"
