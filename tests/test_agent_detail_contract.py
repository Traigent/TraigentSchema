"""Contract tests for the agent detail response `data` object (agent_detail_schema.json).

All payloads are synthetic. The validator uses a format checker that really checks
`date-time` (RFC 3339, offset required), so a naive timestamp must fail.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from typing import Any

import jsonschema
import pytest
from jsonschema import FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from traigent_schema.utils import get_schemas_dir

S = get_schemas_dir()
SCHEMA = json.loads((S / "agents" / "agent_detail_schema.json").read_text(encoding="utf-8"))
REF = "agentref_" + "0" * 32
TS = "2026-01-01T00:00:00+00:00"

_RFC3339 = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$"
)

_checker = FormatChecker()


@_checker.checks("date-time", raises=ValueError)
def _date_time(value: object) -> bool:
    """RFC 3339 date-time: the offset is mandatory. The stock checker is a no-op unless an
    optional package is installed, so this one is defined here and proven by a negative test."""
    if not isinstance(value, str):
        return True
    if not _RFC3339.match(value):
        raise ValueError(f"not an RFC 3339 date-time: {value!r}")
    datetime.fromisoformat(value.replace("Z", "+00:00").replace("z", "+00:00"))
    return True


def _registry() -> Registry:
    registry = Registry()
    for path in S.rglob("*.json"):
        doc = json.loads(path.read_text(encoding="utf-8"))
        uri = "https://schemas.traigent.ai/" + path.relative_to(S).as_posix()
        registry = registry.with_resource(
            uri, Resource.from_contents(doc, default_specification=DRAFT7)
        )
    return registry


VALIDATOR = jsonschema.Draft7Validator(SCHEMA, registry=_registry(), format_checker=_checker)


def _errors(body: dict[str, Any]) -> list[Any]:
    return list(VALIDATOR.iter_errors(body))


def minimal() -> dict[str, Any]:
    return {
        "id": "agent_1",
        "name": "Support bot",
        "agent_type_id": "chat",
        "agent_ref": REF,
        "model_parameters": [],
    }


def full() -> dict[str, Any]:
    body = minimal()
    body.update(
        {
            "description": "Answers questions",
            "agent_platform": "custom",
            "prompt_template": "Hello {name}",
            "reasoning": "direct",
            "style": "concise",
            "tone": "friendly",
            "format": "markdown",
            "persona": "assistant",
            "guidelines": ["be brief"],
            "response_validation": True,
            "chat_history": True,
            "chat_history_params": {"max_turns": 5},
            "custom_validations": ["no_pii"],
            "custom_tools": ["search"],
            "custom_responses": {"greeting": "hi"},
            "source": "ui",
            "created_at": TS,
            "updated_at": TS,
            "archived_at": None,
            "example_sets": [
                {
                    "id": "es_1",
                    "name": "Set",
                    "description": "A set",
                    "type": "input-output",
                    "selection_method": "random",
                    "num_examples": 2,
                    "similarity_threshold": 0.5,
                    "tags": ["a"],
                    "created_at": TS,
                    "updated_at": TS,
                    "examples": [
                        {
                            "example_id": "ex_1",
                            "input": "in",
                            "output": "out",
                            "explanation": "why",
                            "tags": ["t"],
                        }
                    ],
                }
            ],
            "retrieval_configs": [
                {
                    "retrieval_config_id": "rc_1",
                    "name": "Docs",
                    "vector_store": {"type": "pinecone", "apiKey": "********", "index": "i"},
                    "has_api_key": True,
                    "retrieval_k": 5,
                    "k": 3,
                    "chunk_size": 512,
                    "overlap": 50,
                    "reranking_strategy": "cross-encoder",
                    "uploaded_files": [
                        {
                            "uploaded_file_id": "uf_1",
                            "filename": "a.pdf",
                            "file_type": "application/pdf",
                            "file_size": 1024,
                            "uploaded_at": TS,
                        }
                    ],
                }
            ],
            "measures": [
                {
                    "id": "m_1",
                    "label": "Accuracy",
                    "description": "How accurate",
                    "category": "Response Quality",
                    "measure_type": "accuracy",
                    "evaluation_method": "llm_based",
                    "target_aspect": "response",
                    "agent_types": [
                        {"agent_type_id": "chat", "name": "Chat", "description": "Chat agent"}
                    ],
                    "domain": [0, 1e308],
                    "inverse": False,
                    "unit": "pct",
                    "is_custom": False,
                    "version": "1.0.0",
                    "criteria": ["c1"],
                    "python_packages": [{"name": "pkg", "url": "https://example.com/pkg"}],
                    "measure_parameters": {},
                    "value_type": "numeric",
                    "categories": [],
                    "target_types": [],
                    "allowed_score_sources": [],
                    "linked_evaluator_count": 2,
                    "created_at": TS,
                    "updated_at": TS,
                }
            ],
            "model_parameters": [
                {
                    "id": "mp_1",
                    "model_id": "model_1",
                    "temperature": 0.2,
                    "max_tokens": 4000,
                    "top_p": 0.2,
                    "frequency_penalty": 0.0,
                    "presence_penalty": 0.0,
                    "top_k": 50,
                    "repetition_penalty": 1.0,
                    "stop_sequences": ["END"],
                    "created_at": TS,
                    "updated_at": TS,
                }
            ],
        }
    )
    return body


def _nulled() -> dict[str, Any]:
    body = full()
    for key in (
        "description", "agent_platform", "prompt_template", "reasoning", "style", "tone",
        "format", "persona", "guidelines", "response_validation", "chat_history",
        "chat_history_params", "custom_validations", "custom_tools", "custom_responses",
        "source", "created_at", "updated_at", "archived_at",
    ):
        body[key] = None
    es = body["example_sets"][0]
    for key in (
        "description", "num_examples", "similarity_threshold", "tags", "created_at", "updated_at"
    ):
        es[key] = None
    ex = es["examples"][0]
    for key in ("output", "explanation", "tags"):
        ex[key] = None
    rc = body["retrieval_configs"][0]
    rc["reranking_strategy"] = None
    uf = rc["uploaded_files"][0]
    for key in ("file_type", "file_size", "uploaded_at"):
        uf[key] = None
    ms = body["measures"][0]
    for key in ("description", "inverse", "unit", "is_custom", "version", "criteria",
                "linked_evaluator_count", "created_at", "updated_at"):
        ms[key] = None
    ms["domain"] = [None, 1e308]
    ms["agent_types"][0]["description"] = None
    mp = body["model_parameters"][0]
    for key in ("top_k", "repetition_penalty", "stop_sequences", "created_at", "updated_at"):
        mp[key] = None
    return body


def _archived() -> dict[str, Any]:
    body = full()
    body["archived_at"] = "2026-02-01T10:00:00Z"
    return body


@pytest.mark.parametrize(
    "build", [full, minimal, _archived, _nulled], ids=["full", "minimal", "archived", "nulls"]
)
def test_valid_payloads(build):
    assert not _errors(build())


def test_empty_model_parameters_list_is_valid():
    body = full()
    body["model_parameters"] = []
    assert not _errors(body)


def _drop(key: str):
    def build() -> dict[str, Any]:
        body = full()
        del body[key]
        return body

    return build


def _with(**extra: Any):
    def build() -> dict[str, Any]:
        body = full()
        body.update(extra)
        return body

    return build


def _nested(path: list[Any], key: str, value: Any = "x"):
    def build() -> dict[str, Any]:
        body = full()
        node: Any = body
        for step in path:
            node = node[step]
        node[key] = value
        return body

    return build


def _set_at(path: list[Any], value: Any):
    def build() -> dict[str, Any]:
        body = full()
        node: Any = body
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = value
        return body

    return build


ES = ["example_sets", 0]
EX = ["example_sets", 0, "examples", 0]
RC = ["retrieval_configs", 0]
UF = ["retrieval_configs", 0, "uploaded_files", 0]
MS = ["measures", 0]
MP = ["model_parameters", 0]


def _missing_type_id() -> dict[str, Any]:
    body = full()
    del body["agent_type_id"]
    return body


NEGATIVE = {
    "missing_agent_type_id": _missing_type_id,
    "missing_agent_ref": _drop("agent_ref"),
    "missing_model_parameters": _drop("model_parameters"),
    "old_agent_type": _with(agent_type="chat"),
    "agent_id": _with(agent_id="agent_1"),
    "tenant_id": _with(tenant_id="t"),
    "project_id": _with(project_id="p"),
    "agent_key": _with(agent_key="k"),
    "bad_agent_ref": _with(agent_ref="agent_1"),
    "set_tenant_id": _nested(ES, "tenant_id"),
    "set_project_id": _nested(ES, "project_id"),
    "set_agent_id": _nested(ES, "agent_id"),
    "set_example_set_id": _nested(ES, "example_set_id"),
    "example_tenant_id": _nested(EX, "tenant_id"),
    "example_example_set_id": _nested(EX, "example_set_id"),
    "retrieval_tenant_id": _nested(RC, "tenant_id"),
    "retrieval_project_id": _nested(RC, "project_id"),
    "file_project_id": _nested(UF, "project_id"),
    "file_path": _nested(UF, "file_path"),
    "measure_tenant_id": _nested(MS, "tenant_id"),
    "measure_owner_user_id": _nested(MS, "owner_user_id"),
    "measure_project_id": _nested(MS, "project_id"),
    "model_parameters_id": _nested(MP, "model_parameters_id"),
    "naive_top_level_timestamp": _with(created_at="2026-01-01T00:00:00"),
    "naive_archived_at": _with(archived_at="2026-01-01T00:00:00"),
    "naive_set_timestamp": _set_at(ES + ["created_at"], "2026-01-01T00:00:00"),
    "naive_file_timestamp": _set_at(UF + ["uploaded_at"], "2026-01-01T00:00:00"),
    "naive_measure_timestamp": _set_at(MS + ["updated_at"], "2026-01-01T00:00:00"),
    "naive_model_parameters_timestamp": _set_at(MP + ["created_at"], "2026-01-01T00:00:00"),
}


def _messages(errors: list[Any]) -> str:
    out: list[str] = []
    for e in errors:
        out.append(e.message)
        out.append(_messages(list(e.context or [])))
    return "\n".join(out)


# The text each negative payload's failure must contain, so a case cannot pass for an
# unrelated reason (for example a different required field).
EXPECT = {
    "missing_agent_type_id": "'agent_type_id' is a required property",
    "missing_agent_ref": "'agent_ref' is a required property",
    "missing_model_parameters": "'model_parameters' is a required property",
    "old_agent_type": "'agent_type'",
    "agent_id": "'agent_id'",
    "tenant_id": "'tenant_id'",
    "project_id": "'project_id'",
    "agent_key": "'agent_key'",
    "bad_agent_ref": "does not match",
    "set_tenant_id": "'tenant_id'",
    "set_project_id": "'project_id'",
    "set_agent_id": "'agent_id'",
    "set_example_set_id": "'example_set_id'",
    "example_tenant_id": "'tenant_id'",
    "example_example_set_id": "'example_set_id'",
    "retrieval_tenant_id": "'tenant_id'",
    "retrieval_project_id": "'project_id'",
    "file_project_id": "'project_id'",
    "file_path": "'file_path'",
    "measure_tenant_id": "'tenant_id'",
    "measure_owner_user_id": "'owner_user_id'",
    "measure_project_id": "'project_id'",
    "model_parameters_id": "'model_parameters_id'",
}


@pytest.mark.parametrize("name", sorted(NEGATIVE))
def test_invalid_payloads(name):
    errors = _errors(NEGATIVE[name]())
    assert errors, name
    text = _messages(errors)
    if name.startswith("naive_"):
        assert "is not a 'date-time'" in text or "not an RFC 3339" in text, text
    else:
        assert EXPECT[name] in text, text


def test_naive_timestamp_failure_comes_from_the_date_time_check():
    errors = _errors(_with(created_at="2026-01-01T00:00:00")())
    assert errors
    assert any(
        sub.validator == "format" for e in errors for sub in (e, *(e.context or []))
    )
    assert not _errors(_with(created_at="2026-01-01T00:00:00Z")())


def test_scope_ids_are_absent_from_every_definition():
    forbidden = {"agent_id", "tenant_id", "project_id", "agent_key", "owner_user_id",
                 "example_set_id", "model_parameters_id", "file_path"}
    names = [SCHEMA["properties"]] + [d["properties"] for d in SCHEMA["definitions"].values()]
    for props in names:
        assert not forbidden & set(props)
    assert all(d["additionalProperties"] is False for d in SCHEMA["definitions"].values())
    assert SCHEMA["additionalProperties"] is False
    assert set(SCHEMA["required"]) == {
        "id", "name", "agent_type_id", "agent_ref", "model_parameters"
    }


def test_payload_builders_are_independent():
    a = full()
    b = copy.deepcopy(a)
    a["name"] = "changed"
    assert b["name"] == "Support bot"


def _measure_body(**fields: Any) -> dict[str, Any]:
    body = full()
    body["measures"][0].update(fields)
    return body


def test_measure_labels_are_free_strings_up_to_fifty_chars():
    assert not _errors(_measure_body(evaluation_method="manual", target_aspect="response"))
    assert _errors(_measure_body(evaluation_method="x" * 51))
    assert _errors(_measure_body(target_aspect="x" * 51))


# Detail-local definition -> (shared source file, pointer to the source properties).
PRIVACY_SOURCES = {
    "#top": ("agents/agent_schema.json", ["properties"]),
    "DetailExampleSet": ("datasets/example_set_schema.json", ["properties"]),
    "DetailExample": (
        "datasets/example_set_examples_list_response_schema.json",
        ["definitions", "SerializedExample", "properties"],
    ),
    "DetailRetrievalConfig": ("agents/retriever_schema.json", ["properties"]),
    "DetailMeasure": ("measures/measure_schema.json", ["properties"]),
    "DetailModelParameters": ("agents/model_parameters_schema.json", ["properties"]),
}
PRIVACY_KEYS = ("x-content", "x-privacy-classification", "x-secret")


@pytest.mark.parametrize("definition", sorted(PRIVACY_SOURCES))
def test_detail_keeps_shared_privacy_annotations(definition):
    rel, pointer = PRIVACY_SOURCES[definition]
    source: Any = json.loads((S / rel).read_text(encoding="utf-8"))
    for part in pointer:
        source = source[part]
    local = (
        SCHEMA["properties"]
        if definition == "#top"
        else SCHEMA["definitions"][definition]["properties"]
    )
    shared = sorted(set(source) & set(local))
    assert shared, f"{definition} shares no property name with its source"
    for name in shared:
        keys = PRIVACY_KEYS
        if definition == "DetailExample":
            keys += ("type", "format", "maxLength", "x-identifier")
        for key in keys:
            assert local[name].get(key) == source[name].get(key), (definition, name, key)


def _example_body(**fields: Any) -> dict[str, Any]:
    body = full()
    body["example_sets"][0]["examples"][0].update(fields)
    return body


def test_example_explanation_and_any_json_tags_validate():
    assert not _errors(_example_body(explanation="because the answer is cited"))
    assert not _errors(_example_body(tags={"source": "x"}))
    assert not _errors(_example_body(tags="solo"))
    assert not _errors(_example_body(tags=3))
    assert _errors(_example_body(explanation=5))


def test_example_input_and_output_are_marked_user_content():
    props = SCHEMA["definitions"]["DetailExample"]["properties"]
    for name in ("input", "output", "explanation"):
        assert props[name]["x-content"] is True
        assert props[name]["x-privacy-classification"] == "user_content"
