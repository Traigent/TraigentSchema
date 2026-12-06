#!/usr/bin/env python3
"""Content-class lint for the optimization channel contracts.

Every value an optimization channel carries between a customer machine and
Traigent servers must declare an ``x-content-class`` (see
``docs/content-classes.md``).  This lint walks every schema used by the
optimization routes, recursively through object properties, map keys
(``additionalProperties`` / ``patternProperties`` / ``propertyNames``), array
items, request/response bodies, parameters and response headers, following
``$ref`` into other schema files.  It fails on any value node that has no
class, prints a count per class, and lists every ``legacy_content`` location
(the P3 removal checklist).

Usage::

    python3 scripts/content_class_lint.py            # lint, exit 1 on gaps
    python3 scripts/content_class_lint.py --report   # + per-class counts
    python3 scripts/content_class_lint.py --legacy   # + legacy_content list
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "traigent_schema" / "schemas"
ID_BASE = "https://schemas.traigent.ai/"

CLASS_KEY = "x-content-class"
KEY_CLASS_KEY = "x-content-key-class"
NOTE_KEY = "x-content-note"

CONTENT_CLASSES = frozenset(
    {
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
        "customer_content",
        "customer_identifier",
        "legacy_content",
    }
)
LEGACY = "legacy_content"
# Customer-authored values. They are content, not content-free: they are never
# proven by keywords, so the only rule is that the node itself is bounded (see semantic_problem).
CUSTOMER_CONTENT = "customer_content"
CUSTOMER_IDENTIFIER = "customer_identifier"
# The optimization channel is a closed, content-free vocabulary: customer content and
# customer-chosen identifiers are never valid on a walked optimization-channel
# document, however the value is reached (own class, inherited through $ref, property or map key).
# Only a document the lint does not walk may carry them; semantic_problem's size rule is what a
# future walk of such a document would enforce.
CHANNEL_FORBIDDEN_CLASSES = frozenset({CUSTOMER_CONTENT, CUSTOMER_IDENTIFIER})
CHANNEL_FORBIDDEN_MESSAGE = (
    "customer content/identifier is not allowed on an optimization-channel document"
)
SERVER_TEXT = "server_text"
# ``server_text`` is an assertion by the contract owner, not something keywords can prove, so it is
# accepted ONLY at these exact (schema file, JSON pointer) locations, never in a request, a
# parameter or a map key, and never through a ``$ref`` from anywhere else.
# Usage context carried through every hop of a walk ($ref, allOf/anyOf/oneOf, items, properties,
# patternProperties, additionalProperties): CTX_RESPONSE when the walk started at a response body
# (or at a standalone document that holds an allow-listed location), CTX_OTHER for a request body,
# a parameter or any other document. server_text is accepted only under CTX_RESPONSE.
CTX_RESPONSE = "response"
CTX_OTHER = "other"
SERVER_TEXT_LOCATIONS = frozenset(
    {
        "audit_evaluate/audit_evaluate_response_schema.json"
        "#/definitions/Result/properties/instructions/items/properties/text",
    }
)

# --- class semantics ------------------------------------------------------------------
# A class name alone proves nothing: each content-free class must be backed by a schema
# constraint that actually limits what the value can carry.  ``semantic_problem`` checks
# that the node's own keywords satisfy the class; the approved forms are documented in
# docs/content-classes.md.
UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
# Old dialects (Draft 4-7, OpenAPI 3.0, no ``$schema``) resolve ``#/...`` against the document
# or an ``id`` base. The lint does not model bases: nested ``id``/``$id`` and non-root
# ``definitions``/``$defs`` are refused; a ``$ref`` resolves against the document root.
OLD_DIALECT_BASE_ERROR = (
    "old-dialect schemas may not declare a nested id/$id or a non-root definitions/$defs "
    "(a $ref resolves against the document root)"
)
# The two session id formats the Backend mints: a uuid4 and ``tv0_`` + uuid4 (typed sessions).
SESSION_ID_PATTERN = "^(tv0_)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
KEY_ID_PATTERN = "^[A-Za-z0-9_-]{22}$"
BASE64URL_PATTERN = "^[A-Za-z0-9_-]+$"
# ``<kind>ref_<32 lowercase hex>``, with one kind or a closed alternation of kinds.
_KINDED_REF = re.compile(r"^\^(?:[a-z]+|\((?:[a-z]+\|)*[a-z]+\))ref_\[0-9a-f\]\{32\}\$$")
# ``tenant_<32 hex>`` / ``project_<32 hex>``: the Backend's default tenant and project ids.
_PREFIXED_ID = re.compile(r"^\^(?:tenant|project)_\[0-9a-f\]\{32\}\$$")
# Fixed-format tokens that are derived (keyed HMAC output, hash prefix, hex counter) rather
# than chosen: they carry no customer text because the pattern admits none.
PROJECT_ID_PATTERN = (
    "^project_(default_[0-9a-f]{16}|personal_[0-9a-f]{32}|[0-9a-f]{32})(?![\\s\\S])"
)
# A pagination cursor is server-issued and signature-verified: a base64url body, a dot and a 32-hex
# HMAC bound to the tenant and project. The pattern alone admits arbitrary text before the dot, so
# it is NOT approved globally: the lint accepts it only at these exact (schema file, JSON pointer)
# definitions, bounded in length, never in a request body or any other location.
CURSOR_PATTERN = "^[A-Za-z0-9_-]+\\.[0-9a-f]{32}(?![\\s\\S])"
CURSOR_MAX_LENGTH = 512
CURSOR_LOCATIONS = frozenset(
    {"fleet_observe/fleet_observe_responses_schema.json#/definitions/Cursor"}
)
# An agent id is server-generated. The public contract declares the same agent_ref as a plain
# string with minLength 1 and maxLength 128 (traigent_schema/schemas/agents/agents_endpoints.json,
# ~lines 504-511). The production-reactive agent_ref path parameter therefore carries opaque_ref
# with that shape and no pattern, but ONLY at these exact (schema file, JSON pointer) locations
# and only with that shape (AGENT_ID_SHAPE, checked in _is_agent_id_site). Every other opaque_ref
# still needs an approved ref pattern.
AGENT_ID_SHAPE = {"type": "string", "minLength": 1, "maxLength": 128}
AGENT_ID_LOCATIONS = frozenset(
    {
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1evaluations~1{instant}~1stage/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1evaluations~1{instant}~1complete/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1grants/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1grants~1{grant_ref}/get/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts/get/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}/get/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}~1reservations/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}~1start/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}~1results/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}~1heartbeat/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}~1approval-context/get/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1attempts~1{attempt_ref}~1cancel/post/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1notifications/get/parameters/1/schema",
        "optimization/tvl_reactive_endpoints.json#/paths/~1api~1v1~1projects~1{project_id}~1agents~1{agent_ref}~1production-reactive~1notifications~1{notification_ref}/get/parameters/1/schema",
    }
)
_FIXED_REF_PATTERNS = frozenset(
    {
        UUID_PATTERN,
        SESSION_ID_PATTERN,
        KEY_ID_PATTERN,
        "^k[0-9a-f]{16}(?![\\s\\S])",  # content identity key id
        "^ex1:k[0-9a-f]{16}:[0-9a-f]{64}(?![\\s\\S])",  # keyed example id
        "^exv1:k[0-9a-f]{16}:[0-9a-f]{64}(?![\\s\\S])",  # keyed example version
        "^msr1:k[0-9a-f]{16}:[0-9a-f]{64}(?![\\s\\S])",  # multiset root
        "^ex_[a-f0-9]{8,12}_[0-9]+$",  # hex digest prefix + row index
        "^[0-9a-f]{12}$",  # key-version tag (hex)
        # deploy idempotency key: a server attempt ref and two 64-hex digests, nothing else
        "^deploy:attemptref_[0-9a-f]{32}:[0-9a-f]{64}:[0-9a-f]{64}$",
        # one-use execution reference a host-prompt decision issues on a YES (agent_decision)
        "^xr_[0-9a-f]{32}$",
        "^dr_[0-9a-f]{32}$",  # host-prompt decision id
        "^rn_[0-9a-f]{32}$",  # client retry nonce for one answer attempt
        "^[0-9a-f]{32}(?![\\s\\S])",  # per-request problem id (uuid4 hex) of a closed problem body
        # server-minted project id: random, tenant-derived default or personal-workspace form
        PROJECT_ID_PATTERN,
        "^release_candidate_[0-9a-f]{32}$",  # server-minted release-candidate ref (bounded to 50 by the schema)
        # Fleet Observe: the signed pagination cursor (see CURSOR_PATTERN: accepted only at
        # CURSOR_LOCATIONS, checked in _check_cursor_site) and the 16-hex id of the customer-held
        # digest key (derived by HMAC, so it carries no text).
        CURSOR_PATTERN,
        "^[0-9a-f]{16}(?![\\s\\S])",
    }
)


def _types(node: dict) -> set[str]:
    typ = node.get("type")
    return set(typ) if isinstance(typ, list) else ({typ} if isinstance(typ, str) else set())


def _compiled(pattern: Any) -> re.Pattern[str] | None:
    try:
        return re.compile(pattern) if isinstance(pattern, str) else None
    except re.error:
        return None


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def semantic_problem(cls: str, node: dict, doc: str = "") -> str | None:
    """Why ``node`` does not justify ``cls`` (None when it does)."""
    if node.get("type") == "null":
        return None  # the null branch of a nullable value carries nothing
    types = _types(node) - {"null"}
    pattern = node.get("pattern")
    rx = _compiled(pattern)
    if cls == "closed_enum":
        if "enum" in node or "const" in node or types == {"boolean"}:
            return None
        return "closed_enum needs enum, const or a boolean type"
    if cls == "number":
        if not types or not types <= {"integer", "number"}:
            return "number needs an integer/number type"
        for k in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"):
            if k in node and not _is_number(node[k]):
                return f"number bound {k} must be numeric"
        lo, hi = node.get("minimum"), node.get("maximum")
        if _is_number(lo) and _is_number(hi) and lo > hi:
            return "number minimum exceeds maximum"
        return None
    if cls == CUSTOMER_CONTENT:
        # Arbitrary customer data (strings, filter lists, structured values): the node must carry
        # its own size bound for its JSON type, so it cannot hold an unbounded payload.
        if types == {"string"} and isinstance(node.get("maxLength"), int):
            return None
        scalars = {"string", "number", "integer", "boolean"}
        if "string" in types and types <= scalars and isinstance(node.get("maxLength"), int):
            return None  # a scalar value (string, number or boolean): the string branch is bounded
        if types == {"array"} and isinstance(node.get("maxItems"), int):
            return None
        if types == {"object"} and isinstance(node.get("maxProperties"), int):
            return None
        return (
            "customer_content needs a bounded type: maxLength (string), maxItems (array) "
            "or maxProperties (object)"
        )
    if cls == CUSTOMER_IDENTIFIER:
        # A customer-chosen id is text; its only proof is a string type with a size bound.
        if types == {"string"} and isinstance(node.get("maxLength"), int):
            return None
        return "customer_identifier needs a string type with maxLength"
    if types and types != {"string"}:
        return f"{cls} needs a string type"
    if cls == "digest":
        if rx is None:
            return "digest needs an approved hash pattern"
        sha = "a" * 64
        if not (rx.search(sha) or rx.search("sha256:" + sha)):
            return "digest pattern does not accept a 64-hex digest"
        if any(rx.search(x) for x in ("a" * 63, "a" * 65, "Alice_has_diabetes", "sha256: " + sha)):
            return "digest pattern also accepts non-digest text"
        return None
    if cls == "timestamp":
        if node.get("format") in ("date-time", "date"):
            return None
        if rx and rx.search("2026-10-16T00:00:00Z") and not rx.search("Alice_has_diabetes"):
            return None
        return "timestamp needs format date-time/date or a timestamp pattern"
    if cls == "opaque_ref":
        if isinstance(pattern, str) and (
            pattern in _FIXED_REF_PATTERNS
            or _KINDED_REF.match(pattern)
            or _PREFIXED_ID.match(pattern)
        ):
            return None
        return (
            "opaque_ref needs an approved ref pattern "
            "(uuid, <kind>ref_<32 hex>, tenant_/project_<32 hex>, key id)"
        )
    if cls == "code_identifier":
        if rx and rx.search("pkg.module:func") or rx and rx.search("src/pkg/module.py"):
            if not any(rx.search(x) for x in ("Alice has diabetes", "hello, world", "")):
                return None
        return "code_identifier needs an identifier or repo-relative path pattern"
    if cls == "version":
        # A dotted numeric version: digit groups only, a bounded length, and nothing else.
        if rx is None or not isinstance(node.get("maxLength"), int):
            return "version needs a dotted-numeric pattern and maxLength"
        if not rx.search("1.2.3") or any(
            rx.search(x)
            for x in ("Alice_has_diabetes", "1.2.3-alice", "1.2.3 ", "1.2.3\n", "", "a.b.c")
        ):
            return "version pattern must accept 1.2.3 and reject free text"
        if not re.fullmatch(
            r"\^\[0-9\]\{\d+,\d+\}(\\\.\[0-9\]\{\d+,\d+\})+\(\?!\[\\s\\S\]\)", pattern
        ):
            return "version pattern must be anchored digit groups joined by dots"
        return None
    if cls == "server_text":
        # Not provable from keywords (English prose cannot be told from customer prose by a
        # pattern): the class is an assertion that the server composes the text from fixed
        # templates, so it must be bounded, noted, and is only for server-to-client bodies.
        if not isinstance(node.get("maxLength"), int):
            return "server_text needs maxLength"
        if not (isinstance(node.get(NOTE_KEY), str) and node[NOTE_KEY].strip()):
            return "server_text needs an x-content-note naming the fixed-template source"
        return None
    if cls == "key_material":
        if pattern != BASE64URL_PATTERN:
            return "key_material needs the base64url pattern " + BASE64URL_PATTERN
        if not isinstance(node.get("maxLength"), int):
            return "key_material needs maxLength"
        return None
    if cls == "encrypted_blob":
        if doc and not doc.startswith("labels/"):
            return "encrypted_blob outside labels/ must $ref the label envelope"
        if pattern != BASE64URL_PATTERN or not isinstance(node.get("maxLength"), int):
            return "encrypted_blob needs the base64url pattern and maxLength"
        return None
    return None


# Full-document roots: every schema document under optimization/ (endpoint
# inventories are walked as OpenAPI), plus the guidance and run-measure
# documents the optimization routes reference.  Other referenced documents
# are walked only at the fragment that is referenced.
ROOT_DIRS = ("optimization", "labels")
EXTRA_ROOT_FILES = (
    "guidance/guidance_plan_request_schema.json",
    "guidance/guidance_plan_schema.json",
    "guidance/guidance_plan_item_schema.json",
    "guidance/guidance_action_schema.json",
    "guidance/guidance_result_submission_schema.json",
    # Phase 0c: the best-config endpoints and their publish / rollback request bodies carry
    # customer-chosen values (config_id, function_ref, free-form metadata).
    "execution/best_config_endpoints.json",
    "execution/best_config_publish_request_schema.json",
    "execution/best_config_rollback_request_schema.json",
    # TRAIG-101 S1: the deploy publish-result / finalize / idempotency-key contracts are closed.
    "execution/best_config_deploy_schema.json",
    "execution/best_config_deploy_endpoints.json",
    # TRAIG-109: host-prompt decision contracts are closed (fixed text, enums, ids, digests).
    "agent_decision/agent_decision_schema.json",
    "agent_decision/agent_decision_ensure_request_schema.json",
    "agent_decision/agent_decision_answer_request_schema.json",
    "agent_decision/agent_decision_ensure_response_schema.json",
    "agent_decision/agent_decision_answer_response_schema.json",
    "agent_decision/agent_decision_latest_response_schema.json",
    "agent_decision/agent_decision_error_schema.json",
    "agent_decision/agent_decision_rate_limited_error_schema.json",
    # TRAIG-179: fleet Observe v1 contracts are closed (enums, server refs, digests, counts, timestamps).
    "fleet_observe/fleet_observe_common_schema.json",
    "fleet_observe/identity_cluster_schema.json",
    "fleet_observe/agent_observation_record_schema.json",
    "fleet_observe/evidence_record_schema.json",
    "fleet_observe/source_evidence_class_map_schema.json",
    "fleet_observe/spawn_tree_schema.json",
    "fleet_observe/import_event_schema.json",
    "fleet_observe/coverage_ratio_schema.json",
    "fleet_observe/finding_schema.json",
    # Increment 1 S1: endpoints, import request, responses and bundle are closed as well.
    "fleet_observe/fleet_observe_endpoints.json",
    "fleet_observe/import_request_schema.json",
    "fleet_observe/fleet_observe_responses_schema.json",
    "fleet_observe/import_bundle_schema.json",
    # Audit evaluate: closed project audit summary in, closed findings and next step out.
    "audit_evaluate/audit_evaluate_endpoints.json",
    "audit_evaluate/audit_evaluate_request_schema.json",
    "audit_evaluate/audit_evaluate_response_schema.json",
    "audit_evaluate/audit_evaluate_error_schema.json",
    "audit_evaluate/audit_evaluate_problem_schema.json",
)
# NOTE: agent_decision_endpoints.json is deliberately NOT a lint root: its {agent_id} path parameter
# is the customer's own agent id (free text, request path only, never echoed), like every agent
# endpoint; the ratchet admits no new legacy_content and no content-free class fits it.
# Documents that carry CUSTOMER CONTENT by design and are deliberately NOT lint roots.  This is an
# explicit allow-list (pinned by tests/test_tvl_reactive_contracts.py), not a silent skip: the pinned
# agent-head config read returns the stored best-config spec (TRAIG-101 plan 8.4), is outside the
# closed reactive contract and the Director bridge guarantee, and must never be reached from a root.
EXPLICIT_CONTENT_EXCEPTIONS = (
    "execution/best_config_agent_head_config_schema.json",
    "execution/best_config_agent_head_config_endpoints.json",
)
# Customer-surface documents: contracts that carry customer-chosen text and ids by design and are
# NOT optimization-channel documents (the channel rule above does not apply to them, and nothing
# in the closed channel may reach them through a $ref).  They are audited by default-deny: every
# free-text string and every free-form object must carry customer_content or customer_identifier,
# or be listed here with the reason it holds no customer text (a server-issued id, a sealed cursor,
# a server-composed message).  A new untagged field therefore fails the lint instead of passing
# silently; a listed pointer that stops naming a free field fails it too (stale entry).
_EG = "execution/experiment_group_schema.json"
_SERVER_ID = "server-issued id the client only echoes back"
_EXPERIMENT_ID = (
    "experiment ids are server-generated "
    "(evaluation/experiment_create_request_schema.json:5: 'id is server-generated')"
)
_CONFIGURATION_RUN_ID = (
    "configuration-run ids are server-generated "
    "(evaluation/configuration_run_create_request_schema.json:5: 'the backend generates the id "
    "server-side')"
)
# Experiment-run ids are NOT server fields: the backend accepts a client-supplied run id
# (TraigentBackend src/dal/experiment_run_dal.py _build_experiment_run: data.get("id", uuid4())),
# so every experiment-run id here is tagged customer_identifier instead.
_ENVELOPE = (
    "server-built response envelope: the top-level keys are the declared ones and every value is "
    "typed by the declared properties; additionalProperties:true is the repo envelope convention"
)
_CURSOR = "server-sealed pagination cursor (opaque blob)"
_MESSAGE = "server-composed response message, no customer text"
CUSTOMER_SURFACE_SERVER_FIELDS: dict[str, dict[str, str]] = {
    _EG: {
        "/definitions/OpaqueExperimentGroupId": "server-issued opaque group lookup token",
        "/definitions/OpaqueCursor": _CURSOR,
        "/definitions/ExperimentGroupSourceExperiment/properties/experiment_id": _EXPERIMENT_ID,
        "/definitions/GroupedConfigurationRunErrorState/properties/error_code": (
            "bounded machine-readable error classification chosen by the server"
        ),
        "/definitions/GroupedConfigurationRun/properties/configuration_run_id": _CONFIGURATION_RUN_ID,
        "/definitions/GroupedConfigurationRun/properties/experiment_id": _EXPERIMENT_ID,
        "/definitions/ExperimentGroupListResponse/properties/message": _MESSAGE,
        "/definitions/GroupedConfigurationRunListResponse/properties/message": _MESSAGE,
        "/definitions/GroupedConfigurationRunQueryResponse/properties/message": _MESSAGE,
        "/definitions/ExperimentGroupsPageEnvelope/properties/message": _MESSAGE,
        "/definitions/ExperimentGroupDetailEnvelope/properties/message": _MESSAGE,
        "/definitions/GroupConfigurationRunsPageEnvelope/properties/message": _MESSAGE,
        "/definitions/GroupExperimentsPageEnvelope/properties/message": _MESSAGE,
        "/definitions/GroupedConfigurationRunQueryRequest/properties/source_experiment_ids/items": _EXPERIMENT_ID,
        "/definitions/GroupConfigurationRunQuery/properties/source_experiment_ids/items": _EXPERIMENT_ID,
        "/definitions/ExperimentGroupSearchRequest/properties/cursor": _CURSOR,
        "/definitions/GroupConfigurationRunQuery/properties/cursor": _CURSOR,
        "/definitions/GroupPageBlock/properties/next_cursor": _CURSOR,
        "/definitions/ExperimentGroupsPageEnvelope": _ENVELOPE,
        "/definitions/ExperimentGroupDetailEnvelope": _ENVELOPE,
        "/definitions/GroupConfigurationRunsPageEnvelope": _ENVELOPE,
        "/definitions/GroupExperimentsPageEnvelope": _ENVELOPE,
        "/definitions/GroupedConfigurationRunBrowseRow/allOf/1": (
            "required-only overlay on the allOf branch that declares the fields; adds no field"
        ),
    }
}
# customer_content fields in a customer-surface document that may carry no size bound, because the
# producing contract states none either (a bound here would be stricter than the producer and make
# a valid stored value fail response validation).  Same shape as CUSTOMER_SURFACE_SERVER_FIELDS;
# a stale entry (the node is untagged, or has a bound after all) fails the lint.
CUSTOMER_SURFACE_UNBOUNDED_CONTENT: dict[str, dict[str, str]] = {
    _EG: {
        "/definitions/GroupedConfigurationRun/properties/run_label": (
            "run_label is read from the run's run_metadata/experiment_data bags "
            "(TraigentBackend experiment_group_service._run_label); no schema bounds it"
        ),
        "/definitions/GroupedConfigurationRun/properties/configuration": (
            "echoes the stored configuration; the producing request "
            "(evaluation/configuration_run_create_request_schema.json experiment_parameters) "
            "states no property bound"
        ),
        "/definitions/GroupedConfigurationRun/properties/parameters": (
            "echoes the stored display parameters; the producing request "
            "(evaluation/configuration_run_create_request_schema.json experiment_parameters) "
            "states no property bound"
        ),
    }
}
CUSTOMER_SURFACE_CLASSES = frozenset({CUSTOMER_CONTENT, CUSTOMER_IDENTIFIER})
# String formats that are exempt from tagging in a customer-surface document, because a value of
# that format is a machine-structured token a customer cannot fill with free text: an RFC 3339
# timestamp, an RFC 3339 full-date, a UUID.  Every other format (email, uri, hostname, ...) can
# carry customer-chosen text, so it needs a tag or a CUSTOMER_SURFACE_SERVER_FIELDS entry.
SERVER_STRING_FORMATS = frozenset({"date-time", "date", "uuid"})
# Keywords whose subtree restates or negates a schema already declared elsewhere in the same
# document (conditional branches); the declaring site is the one that carries the class.
_SURFACE_SKIP_SLOTS = frozenset({"if", "then", "else", "not"})

# Closed by design (privacy bridge), not field-audited here.
EXCLUDED_PREFIXES = ("legend/",)

_SCHEMA_LIST_SLOTS = ("allOf", "anyOf", "oneOf")
_SCHEMA_MAP_SLOTS = ("definitions", "$defs", "dependencies")
_HTTP_METHODS = {"get", "put", "post", "delete", "patch", "head", "options"}


@dataclass
class Finding:
    loc: str
    kind: str  # value | key
    cls: str | None
    note: str | None = None


@dataclass
class LintResult:
    findings: list[Finding] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    invalid: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    documents: list[str] = field(default_factory=list)

    @property
    def counts(self) -> Counter[str]:
        return Counter(f.cls for f in self.findings if f.cls)

    @property
    def legacy(self) -> list[Finding]:
        return [f for f in self.findings if f.cls == LEGACY]

    @property
    def ok(self) -> bool:
        return not (self.missing or self.invalid or self.unresolved)


_MISSING = object()


# Every keyword that takes a reference value; all of them are scanned by the whole-tree rule.
REF_KEYS = ("$ref", "$dynamicRef", "$recursiveRef")


def _normalise_ref(ref: str) -> str:
    """Percent-decode a reference before it is matched (URI escapes are not JSON Pointer syntax)."""
    path, sep, frag = ref.partition("#")
    return unquote(path) + (sep + unquote(frag) if sep else "")


# A JSON Pointer array token is a canonical non-negative index: no sign, no leading zero.
_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]*")


def _normalise_segments(segments: list[str]) -> str:
    """Join path segments, dropping ``.`` and resolving ``..`` (the same rule for every path)."""
    parts: list[str] = []
    for seg in segments:
        if seg == "..":
            if parts:
                parts.pop()
        elif seg not in ("", "."):
            parts.append(seg)
    return "/".join(parts)


def _ref_target_file(doc: str, path: str) -> str:
    """The schema document a reference path names, relative to the referring document."""
    if path.startswith(ID_BASE):
        return _normalise_segments(path[len(ID_BASE) :].split("/"))
    return _normalise_segments((Path(doc).parent / path).as_posix().split("/"))


def _canon_ptr(ptr: str) -> str:
    """Canonical JSON Pointer: split on raw ``/`` first, then unescape ~1/~0 and re-escape."""
    if not ptr:
        return ""
    return "/" + "/".join(_esc(_unesc(tok)) for tok in ptr[1:].split("/"))


def _esc(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _unesc(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


class Linter:
    def __init__(self, schemas_dir: Path = SCHEMAS_DIR) -> None:
        self.dir = schemas_dir
        self.docs: dict[str, Any] = {}
        # Keyed by (document, pointer, usage context): a node first reached from a response is
        # walked again when it is reached from a request or a parameter.
        self.seen: set[tuple[str, str, str]] = set()
        self._ctx = CTX_OTHER
        self.result = LintResult()

    # -- documents -----------------------------------------------------
    def load(self, rel: str) -> Any:
        if rel not in self.docs:
            self.docs[rel] = json.loads((self.dir / rel).read_text(encoding="utf-8"))
            self.result.documents.append(rel)
        return self.docs[rel]

    def roots(self) -> list[str]:
        out: list[str] = []
        for d in ROOT_DIRS:
            out += sorted(
                p.relative_to(self.dir).as_posix() for p in (self.dir / d).rglob("*.json")
            )
        out += [f for f in EXTRA_ROOT_FILES if (self.dir / f).exists()]
        return out

    def _targets_exempt_file(self, doc: str, ref: str) -> bool:
        """True when the reference points into a document that holds an agent-id exemption
        location. Used for references the lint cannot resolve: those are refused, fail-closed."""
        path = ref.partition("#")[0]
        target = _ref_target_file(doc, path) if path else doc
        return target in {loc.partition("#")[0] for loc in AGENT_ID_LOCATIONS}

    def _resolve(self, doc: str, scope: list[tuple[str, Any, str]], ref: str):
        """Return (doc, absolute pointer, node, new_scope) or None."""
        path, _, frag = ref.partition("#")
        if frag and not frag.startswith("/"):
            return None
        if path:
            target = _ref_target_file(doc, path)
        else:
            target = ""
        if target:
            if not (self.dir / target).exists():
                return None
            root = self.load(target)
            cur_doc, base, base_ptr = target, root, ""
            new_scope = [(target, root, "")]
        else:
            cur_doc = doc
            new_scope = scope
            base, base_ptr = (scope[-1][1], scope[-1][2]) if scope else (self.load(doc), "")
        node = self._pointer(base, frag)
        if node is _MISSING:
            return None
        return cur_doc, base_ptr + frag, node, new_scope

    @staticmethod
    def _pointer(base: Any, frag: str) -> Any:
        node = base
        if frag:
            try:
                for tok in frag[1:].split("/"):
                    if isinstance(node, dict):
                        node = node[_unesc(tok)]
                    elif isinstance(node, list) and _ARRAY_INDEX.fullmatch(tok):
                        node = node[int(tok)]
                    else:  # "00", "+0", "-1" and other non-canonical indexes do not resolve
                        return _MISSING
            except (KeyError, IndexError, ValueError, TypeError):
                return _MISSING
        return node

    # -- classification helpers ---------------------------------------
    def effective_class(self, doc: str, scope, node: Any, depth: int = 0) -> str | None:
        if not isinstance(node, dict) or depth > 12:
            return None
        if CLASS_KEY in node:
            return node[CLASS_KEY]
        ref = node.get("$ref")
        if isinstance(ref, str):
            res = self._resolve(doc, scope, ref)
            if res:
                return self.effective_class(res[0], res[3], res[2], depth + 1)
            return None
        for slot in _SCHEMA_LIST_SLOTS:
            branches = node.get(slot)
            if isinstance(branches, list):
                classes = {
                    self.effective_class(doc, scope, b, depth + 1)
                    for b in branches
                    if self._is_value_branch(b)
                }
                classes.discard(None)
                if len(classes) == 1 and all(
                    self.effective_class(doc, scope, b, depth + 1) or not self._is_value_branch(b)
                    for b in branches
                ):
                    return next(iter(classes))
        return None

    @staticmethod
    def _is_value_branch(node: Any) -> bool:
        """A branch that declares a value (not a constraint overlay or null)."""
        if not isinstance(node, dict):
            return False
        if node.get("type") == "null" or ("const" in node and node["const"] is None):
            return False
        if "$ref" in node or CLASS_KEY in node:
            return True
        if any(
            k in node
            for k in (
                "enum",
                "const",
                "format",
                "pattern",
                "properties",
                "items",
                "additionalProperties",
                "patternProperties",
            )
        ):
            return True
        typ = node.get("type")
        types = set(typ) if isinstance(typ, list) else {typ}
        if types & {"string", "number", "integer", "boolean"}:
            return True
        return any(k in node for k in _SCHEMA_LIST_SLOTS)

    def _children(self, node: dict) -> bool:
        """True when the node's content is described by child schemas."""
        return (
            any(
                isinstance(node.get(k), dict) and node.get(k) not in ({}, True)
                for k in ("properties", "patternProperties")
            )
            or isinstance(node.get("items"), (dict, list))
            or isinstance(node.get("additionalProperties"), dict)
            and node["additionalProperties"] != {}
        )

    def _modern_dialect(self, doc: str) -> bool:
        """2019-09+ / OpenAPI 3.1: ``unevaluatedProperties`` exists and ``$ref`` has siblings."""
        return self._honours_unevaluated(doc)

    def _honours_unevaluated(self, doc: str) -> bool:
        """``unevaluatedProperties`` exists only in 2019-09+ (and OpenAPI 3.1) documents."""
        data = self.docs.get(doc)
        if not isinstance(data, dict):
            return False
        dialect = data.get("$schema")
        if isinstance(dialect, str):
            return bool(re.search(r"2019-09|2020-12", dialect))
        version = data.get("openapi")
        return isinstance(version, str) and version.startswith("3.1")

    def _open_extras(self, node: dict, doc: str = "") -> bool:
        """True when the object accepts properties it does not declare.

        In JSON Schema an object that omits ``additionalProperties`` accepts extras, so
        omission is open.  ``unevaluatedProperties: false`` closes it only in dialects that
        define the keyword (a Draft-7 validator ignores it).  Nodes that only compose or
        reference other schemas are judged where the object is declared.
        """
        ap = node.get("additionalProperties", _MISSING)
        if ap is True or ap == {}:
            return True
        if ap is not _MISSING:
            return False
        if node.get("unevaluatedProperties") is False and self._honours_unevaluated(doc):
            return False
        if self._is_ref_or_composition_only(node):
            return False
        typ = node.get("type")
        types = set(typ) if isinstance(typ, list) else {typ}
        return "object" in types or "properties" in node

    def _closes(self, node: Any, doc: str, scope=None, depth: int = 0) -> bool:
        """True when ``node`` (or a $ref it points at) explicitly forbids undeclared properties."""
        if not isinstance(node, dict) or depth > 6:
            return False
        if node.get("additionalProperties") is False:
            return True
        if node.get("unevaluatedProperties") is False and self._honours_unevaluated(doc):
            return True
        ref = node.get("$ref")
        if isinstance(ref, str):
            res = self._resolve(doc, scope or [], ref)
            if res:
                return self._closes(res[2], res[0], res[3], depth + 1)
        return False

    def _is_container(self, doc, scope, node: dict) -> bool:
        """Object/array whose content is covered by (separately checked) children."""
        if "enum" in node or "const" in node:
            return False
        typ = node.get("type")
        types = typ if isinstance(typ, list) else [typ]
        if "string" in types or "number" in types or "integer" in types or "boolean" in types:
            return False
        if "properties" in node or "items" in node or "patternProperties" in node:
            return True
        if (
            isinstance(node.get("additionalProperties"), dict)
            and node["additionalProperties"] != {}
        ):
            return True
        for slot in _SCHEMA_LIST_SLOTS:
            branches = node.get(slot)
            if isinstance(branches, list) and branches:
                structural = [b for b in branches if self._is_value_branch(b)]
                if structural and all(
                    self.effective_class(doc, scope, b) or self._is_branch_structural(doc, scope, b)
                    for b in structural
                ):
                    return True
        ref = node.get("$ref")
        if isinstance(ref, str):
            res = self._resolve(doc, scope, ref)
            if res and isinstance(res[2], dict):
                return self.effective_class(
                    res[0], res[3], res[2]
                ) is not None or self._is_container(res[0], res[3], res[2])
        return False

    def _is_branch_structural(self, doc, scope, b: Any) -> bool:
        return isinstance(b, dict) and self._is_container(doc, scope, b)

    # -- recording ----------------------------------------------------
    def _check_server_text_site(self, loc: str, cls: str | None, kind: str = "value") -> None:
        if cls == SERVER_TEXT and (
            kind != "value" or loc not in SERVER_TEXT_LOCATIONS or self._ctx != CTX_RESPONSE
        ):
            self.result.invalid.append(
                f"{loc}: server_text is accepted only at an allow-listed response location "
                "(never a request, parameter, map key or $ref from elsewhere)"
            )

    def _check_cursor_site(self, loc: str, node: dict) -> None:
        if node.get("pattern") != CURSOR_PATTERN:
            return
        max_length = node.get("maxLength")
        if loc not in CURSOR_LOCATIONS:
            self.result.invalid.append(
                f"{loc}: the signed-cursor pattern is approved only at its server-issued "
                "definitions (CURSOR_LOCATIONS), never elsewhere"
            )
        elif not isinstance(max_length, int) or max_length > CURSOR_MAX_LENGTH:
            self.result.invalid.append(f"{loc}: a cursor needs maxLength <= {CURSOR_MAX_LENGTH}")

    def _check_channel_class(self, loc: str, cls: str | None) -> None:
        """Reject a customer class on a walked optimization-channel document (every walked site)."""
        if cls in CHANNEL_FORBIDDEN_CLASSES:
            self.result.invalid.append(f"{loc}: {CHANNEL_FORBIDDEN_MESSAGE}")

    def _record_value(self, loc: str, node: dict, doc, scope, kind: str = "value") -> None:
        self._check_cursor_site(loc, node)
        own = node.get(CLASS_KEY)
        if own is not None:
            if own not in CONTENT_CLASSES:
                self.result.invalid.append(f"{loc}: unknown class {own!r}")
                return
            self._check_channel_class(loc, own)
            self.result.findings.append(Finding(loc, kind, own, node.get(NOTE_KEY)))
            self._check_server_text_site(loc, own, kind)
            if own == LEGACY and not node.get(NOTE_KEY):
                self.result.invalid.append(f"{loc}: legacy_content needs x-content-note")
            if own != LEGACY:
                self._check_semantics(loc, own, node, doc, scope)
            return
        eff = self.effective_class(doc, scope, node)
        if eff is not None:
            self._check_channel_class(loc, eff)
            self._check_server_text_site(loc, eff)
            if eff == "opaque_ref":
                # The referring site is checked as well: the agent-id exemption is decided on this
                # node at this location and is never inherited through $ref or composition.
                self._check_semantics(loc, eff, node, doc, scope)
            return  # inherited from a classed definition
        if self._is_container(doc, scope, node) and not self._open_extras(node, doc):
            return
        self.result.missing.append(loc)

    def _is_agent_ref_path_parameter(self, loc: str) -> bool:
        """True when the approved schema pointer is the schema of the enclosing OpenAPI Parameter
        Object, and that object is the path parameter named ``agent_ref`` (``in: path``)."""
        doc, _, ptr = loc.partition("#")
        if not ptr.endswith("/schema") or not (self.dir / doc).exists():
            return False
        param = self._pointer(self.load(doc), ptr[: -len("/schema")])
        return isinstance(param, dict) and param.get("name") == "agent_ref" and param.get("in") == "path"

    def _is_agent_id_site(self, loc: str, cls: str, node: dict) -> bool:
        """True only for this node, at an approved location, with exactly the agent-id shape.

        The check reads the node itself, never a ``$ref`` target or composition branch: a node
        that reaches an approved node through a reference gets no exemption. Bounds must be real
        integers (``True == 1`` and ``128.0 == 128`` in Python are not accepted).
        """
        if cls != "opaque_ref" or loc not in AGENT_ID_LOCATIONS:
            return False
        if not self._is_agent_ref_path_parameter(loc):
            return False
        # Documentation keys do not change what the value can carry.
        shape = {k: v for k, v in node.items() if k not in (CLASS_KEY, NOTE_KEY, "description")}
        if set(shape) != set(AGENT_ID_SHAPE):
            return False
        if type(shape["type"]) is not str or shape["type"] != AGENT_ID_SHAPE["type"]:
            return False
        return all(
            type(shape[k]) is int and shape[k] == AGENT_ID_SHAPE[k]
            for k in ("minLength", "maxLength")
        )

    def _check_semantics(self, loc: str, cls: str, node: dict, doc, scope) -> None:
        """Validate that ``cls`` holds for every value the node can accept.

        A class is a claim about all accepted values: ``allOf`` members intersect (one
        satisfying conjunct is enough, a conjunct that accepts text is not), while every
        ``anyOf``/``oneOf`` alternative must satisfy it, including unconstrained ``{}`` / ``true``
        alternatives and ``$ref`` targets.
        """
        if self._is_agent_id_site(loc, cls, node):
            return
        for why in self._class_problems(cls, node, doc, scope, root=True):
            self.result.invalid.append(f"{loc}: {why}")

    _VALUE_KEYS = ("type", "enum", "const", "pattern", "format")

    def _class_problems(
        self, cls: str, node: Any, doc: str, scope, *, root: bool = False, depth: int = 0
    ) -> list[str]:
        """Reasons the claim ``cls`` does not hold for ``node`` ([] when it holds)."""
        if (
            isinstance(node, dict)
            and isinstance(node.get("$ref"), str)
            and not self._modern_dialect(doc)
        ):
            # Draft-4/6/7 and OpenAPI 3.0 ignore every keyword beside $ref (including
            # ``type: null``): the target alone determines the accepted values.
            res = self._resolve(doc, scope, node["$ref"])
            if res is None or not isinstance(res[2], dict):
                return [f"unresolvable $ref {node['$ref']}"]
            if depth > 12:
                return ["composition too deep to verify"]
            if not root and node.get(CLASS_KEY) == LEGACY:
                return ["a branch is legacy_content"]
            return self._class_problems(cls, res[2], res[0], res[3], depth=depth + 1)
        if node is False or (isinstance(node, dict) and node.get("type") == "null"):
            return []  # accepts nothing / only null
        if node is True or not isinstance(node, dict):
            return ["an unconstrained alternative accepts any value"]
        if depth > 12:
            return ["composition too deep to verify"]
        if not root and node.get(CLASS_KEY) == LEGACY:
            return ["a branch is legacy_content"]
        # A branch's own (different) class proves nothing about the parent's claim: the
        # parent's class is checked against the branch's constraints below.
        conjuncts: list[list[str]] = []
        ref = node.get("$ref")
        if isinstance(ref, str):
            res = self._resolve(doc, scope, ref)
            if res is None or not isinstance(res[2], dict):
                conjuncts.append([f"unresolvable $ref {ref}"])
            else:
                conjuncts.append(self._class_problems(cls, res[2], res[0], res[3], depth=depth + 1))
            if not self._modern_dialect(doc):
                # Draft-4/6/7 and OpenAPI 3.0 ignore every keyword beside $ref: the target
                # alone determines the accepted values.
                return conjuncts[0]
        if any(k in node for k in self._VALUE_KEYS):
            why = semantic_problem(cls, node, doc)
            conjuncts.append([why] if why else [])
        for slot in ("anyOf", "oneOf"):
            branches = node.get(slot)
            if isinstance(branches, list):
                problems: list[str] = []
                for i, b in enumerate(branches):
                    problems += [
                        f"{slot}/{i}: {w}"
                        for w in self._class_problems(cls, b, doc, scope, depth=depth + 1)
                    ]
                conjuncts.append(problems)
        members = node.get("allOf")
        if isinstance(members, list):
            for i, b in enumerate(members):
                conjuncts.append(
                    [
                        f"allOf/{i}: {w}"
                        for w in self._class_problems(cls, b, doc, scope, depth=depth + 1)
                    ]
                )
        if not conjuncts:
            return ["an unconstrained alternative accepts any value"]
        if any(not c for c in conjuncts):
            return []  # at least one conjunct restricts the value to the claimed class
        return [w for c in conjuncts for w in c]

    def _record_annotation(self, loc: str, node: dict, doc, scope) -> None:
        """Record a class declared on a composition branch / overlay (not a parent slot)."""
        own = node.get(CLASS_KEY)
        if own is None:
            # A body root, branch or overlay that inherits opaque_ref (directly through $ref or
            # through a composition) is checked at its own location. The agent-id exemption is
            # never inherited, so such a site must carry an approved ref pattern itself.
            eff = self.effective_class(doc, scope, node)
            self._check_channel_class(loc, eff)
            if eff == "opaque_ref":
                self._check_semantics(loc, eff, node, doc, scope)
            return
        if own not in CONTENT_CLASSES:
            self.result.invalid.append(f"{loc}: unknown class {own!r}")
            return
        self._check_channel_class(loc, own)
        self.result.findings.append(Finding(loc, "value", own, node.get(NOTE_KEY)))
        self._check_server_text_site(loc, own)
        if own == LEGACY:
            if not node.get(NOTE_KEY):
                self.result.invalid.append(f"{loc}: legacy_content needs x-content-note")
        else:
            self._check_semantics(loc, own, node, doc, scope)

    def _check_open_root(self, loc: str, node: dict, doc, scope) -> None:
        """A document/body root that accepts extra properties must classify them."""
        if self._is_ref_or_composition_only(node):
            return
        typ = node.get("type")
        types = set(typ) if isinstance(typ, list) else {typ}
        if "object" not in types and "properties" not in node:
            return
        if not self._open_extras(node, doc):
            return
        key_cls = node.get(KEY_CLASS_KEY)
        if node.get(CLASS_KEY) is None or key_cls is None:
            self.result.missing.append(
                f"{loc} (open payload root: declare {CLASS_KEY} and {KEY_CLASS_KEY} "
                "for the extra properties it accepts, or close it with additionalProperties:false)"
            )
            return
        if key_cls not in CONTENT_CLASSES:
            self.result.invalid.append(f"{loc}: unknown key class {key_cls!r}")
            return
        self._check_channel_class(loc + " [keys]", key_cls)
        self.result.findings.append(Finding(loc + " [keys]", "key", key_cls, node.get(NOTE_KEY)))
        self._check_server_text_site(loc + " [keys]", key_cls, "key")
        if key_cls == LEGACY and not node.get(NOTE_KEY):
            self.result.invalid.append(f"{loc} [keys]: legacy_content needs x-content-note")
        elif key_cls != LEGACY:
            self.result.invalid.append(
                f"{loc} [keys]: an open root cannot claim a content-free key class "
                "(its extra property names are unconstrained)"
            )

    def _is_object_node(self, node: dict) -> bool:
        typ = node.get("type")
        types = set(typ) if isinstance(typ, list) else {typ}
        return ("object" in types or "properties" in node) and not self._is_ref_or_composition_only(
            node
        )

    @staticmethod
    def _is_ref_or_composition_only(node: dict) -> bool:
        return "properties" not in node and (
            "$ref" in node or any(k in node for k in _SCHEMA_LIST_SLOTS)
        )

    def _record_keys(self, loc: str, node: dict, doc, scope) -> None:
        pn = node.get("propertyNames")
        pn_cls = self.effective_class(doc, scope, pn) if isinstance(pn, dict) else None
        if pn_cls:
            self._check_channel_class(loc + " [keys]", pn_cls)
            return
        key_cls = node.get(KEY_CLASS_KEY)
        if key_cls is None:
            self.result.missing.append(
                f"{loc} (map keys: add propertyNames x-content-class or {KEY_CLASS_KEY})"
            )
            return
        if key_cls not in CONTENT_CLASSES:
            self.result.invalid.append(f"{loc}: unknown key class {key_cls!r}")
            return
        self._check_channel_class(loc + " [keys]", key_cls)
        self.result.findings.append(Finding(loc + " [keys]", "key", key_cls, node.get(NOTE_KEY)))
        self._check_server_text_site(loc + " [keys]", key_cls, "key")
        if key_cls != LEGACY:
            why = semantic_problem(key_cls, pn if isinstance(pn, dict) else {}, doc)
            if why:
                self.result.invalid.append(f"{loc} [keys]: {why} (on propertyNames)")
        if key_cls == LEGACY and not node.get(NOTE_KEY):
            self.result.invalid.append(f"{loc} [keys]: legacy_content needs x-content-note")

    # -- schema walk ----------------------------------------------------
    def declared_names(self, doc: str, scope, node: Any, depth: int = 0) -> set[str]:
        """Property names the primary declaration of ``node`` introduces (own, allOf, $ref)."""
        names: set[str] = set()
        if not isinstance(node, dict) or depth > 6:
            return names
        props = node.get("properties")
        if isinstance(props, dict):
            names |= {n for n, c in props.items() if c != {}}
        for slot in _SCHEMA_LIST_SLOTS:
            for b in node.get(slot) or []:
                names |= self.declared_names(doc, scope, b, depth + 1)
        ref = node.get("$ref")
        if isinstance(ref, str):
            res = self._resolve(doc, scope, ref)
            if res:
                names |= self.declared_names(res[0], res[3], res[2], depth + 1)
        return names

    def _opens_scope(self, doc: str, node: dict, ptr: str, loc: str) -> bool:
        """Whether sibling ``definitions``/``$defs`` of ``node`` can resolve a ``#/...`` ref.

        Draft 4-7 (and OpenAPI 3.0, and a document without ``$schema``) resolve ``#/...``
        against the document, or against an ``id``/``$id`` base. The lint does not model base
        URIs, so for those dialects it refuses a nested ``id``/``$id`` and any ``definitions``
        or ``$defs`` outside the document root. A ``$ref`` always resolves against the document
        root (or the file it names).
        """
        if self._modern_dialect(doc):
            return True
        if ptr and any(isinstance(node.get(k), str) for k in ("id", "$id")):
            self.result.invalid.append(f"{loc}: {OLD_DIALECT_BASE_ERROR}")
        if not (node.get("definitions") or node.get("$defs")):
            return False
        if ptr == "":
            return True
        self.result.invalid.append(f"{loc}: {OLD_DIALECT_BASE_ERROR}")
        return False

    def walk_schema(
        self,
        doc: str,
        scope,
        node: Any,
        ptr: str,
        *,
        value: bool,
        depth: int = 0,
        overlay: frozenset[str] | None = None,
        primary: frozenset[str] = frozenset(),
        root: bool = False,
        branch: bool = False,
        closed: bool = False,
        covered: bool = False,
    ) -> None:
        if not isinstance(node, dict) or depth > 60:
            return
        key = (doc, ptr, self._ctx)
        if key in self.seen:
            return
        self.seen.add(key)
        loc = f"{doc}#{ptr}" if ptr else doc
        if self._opens_scope(doc, node, ptr, loc) and (
            node.get("definitions") or node.get("$defs")
        ):
            scope = scope + [(doc, node, ptr)]

        if value:
            self._record_value(loc, node, doc, scope)
        else:
            self._record_annotation(loc, node, doc, scope)
        if value or root or ptr == "":
            self._check_open_root(loc, node, doc, scope)
        elif branch and not closed:
            self._check_open_root(loc, node, doc, scope)  # open object inside a composition

        for k in ("properties", "patternProperties"):
            sub = node.get(k)
            if isinstance(sub, dict):
                composed = any(c in node for c in _SCHEMA_LIST_SLOTS) or "$ref" in node
                for name, child in sub.items():
                    if (
                        overlay is not None
                        and k == "properties"
                        and name in overlay
                        and CLASS_KEY not in child
                    ):
                        # constrains a property whose primary declaration (already
                        # classified) lives in the enclosing schema
                        continue
                    if child == {} and composed:
                        # placeholder redeclaration (keeps additionalProperties:false
                        # valid); the real declaration lives in the composed branch.
                        continue
                    self.walk_schema(
                        doc, scope, child, f"{ptr}/{k}/{_esc(name)}", value=True, depth=depth + 1
                    )
        ap = node.get("additionalProperties")
        if isinstance(ap, dict) and ap != {}:
            self.walk_schema(
                doc, scope, ap, f"{ptr}/additionalProperties", value=True, depth=depth + 1
            )
        if isinstance(ap, dict) and ap != {} or isinstance(node.get("patternProperties"), dict):
            self._record_keys(loc, node, doc, scope)
        pn = node.get("propertyNames")
        if isinstance(pn, dict):
            self.walk_schema(doc, scope, pn, f"{ptr}/propertyNames", value=True, depth=depth + 1)
        items = node.get("items")
        if isinstance(items, dict):
            self.walk_schema(doc, scope, items, f"{ptr}/items", value=True, depth=depth + 1)
        elif isinstance(items, list):
            for i, child in enumerate(items):
                self.walk_schema(doc, scope, child, f"{ptr}/items/{i}", value=True, depth=depth + 1)
        # if/then/else/not branches may only re-constrain a property whose primary
        # declaration is classified in the enclosing schema; any other property they
        # introduce is a new value and must carry its own class.
        own_names = frozenset(self.declared_names(doc, scope, node))
        branch_overlay = primary | own_names
        # An object closed by this node (or inherited) cannot be re-opened by a branch: all
        # conjuncts must accept an extra property for it to be accepted.  if/then/else/not only
        # restrict what the unconditional keywords accept, so they are never open-checked.
        node_closed = closed or self._closes(node, doc, scope)
        # ``covered``: an enclosing object node is itself open-checked, so a conditional
        # branch adds nothing to what is already classified there.
        node_covered = covered or self._is_object_node(node)
        for k in ("if", "then", "else", "not"):
            if isinstance(node.get(k), dict):
                self.walk_schema(
                    doc,
                    scope,
                    node[k],
                    f"{ptr}/{k}",
                    value=False,
                    depth=depth + 1,
                    overlay=branch_overlay,
                    primary=primary,
                    branch=k in ("then", "else") and not node_covered,
                    closed=node_closed,
                    covered=node_covered,
                )
        for k in _SCHEMA_LIST_SLOTS:
            if isinstance(node.get(k), list):
                sibling_closed = k == "allOf" and any(self._closes(b, doc, scope) for b in node[k])
                for i, child in enumerate(node[k]):
                    self.walk_schema(
                        doc,
                        scope,
                        child,
                        f"{ptr}/{k}/{i}",
                        value=False,
                        depth=depth + 1,
                        overlay=overlay,
                        primary=primary | own_names,
                        branch=True,
                        closed=node_closed or sibling_closed,
                        covered=node_covered,
                    )
        for k in _SCHEMA_MAP_SLOTS:
            if isinstance(node.get(k), dict):
                for name, child in node[k].items():
                    if isinstance(child, dict):
                        self.walk_schema(
                            doc,
                            scope,
                            child,
                            f"{ptr}/{k}/{_esc(name)}",
                            value=(k != "dependencies"),
                            depth=depth + 1,
                        )
        ref = node.get("$ref")
        if isinstance(ref, str):
            res = self._resolve(doc, scope, ref)
            if res is None:
                self.result.unresolved.append(f"{loc}: {ref}")
            else:
                rdoc, rptr, rnode, rscope = res
                if any(rdoc.startswith(p) for p in EXCLUDED_PREFIXES):
                    return
                # follow without re-asserting the target as a value (its own
                # parent slot does that); definitions are walked as values.
                self.walk_schema(rdoc, rscope, rnode, rptr, value=bool(rptr), depth=depth + 1)

    # -- openapi walk -------------------------------------------------
    def walk_openapi(self, doc: str, data: dict) -> None:
        self._ctx = CTX_OTHER  # parameters and request bodies; responses switch it per body
        for path, item in (data.get("paths") or {}).items():
            if not isinstance(item, dict):
                continue
            for p in item.get("parameters", []) or []:
                self._param(doc, [], p, f"/paths/{_esc(path)}/parameters")
            for method, op in item.items():
                if method not in _HTTP_METHODS or not isinstance(op, dict):
                    continue
                base = f"/paths/{_esc(path)}/{method}"
                for i, p in enumerate(op.get("parameters", []) or []):
                    self._param(doc, [], p, f"{base}/parameters/{i}")
                rb = op.get("requestBody")
                if isinstance(rb, dict):
                    self._content(doc, rb.get("content"), f"{base}/requestBody/content")
                for status, resp in (op.get("responses") or {}).items():
                    if not isinstance(resp, dict):
                        continue
                    self._ctx = CTX_RESPONSE
                    self._content(doc, resp.get("content"), f"{base}/responses/{status}/content")
                    for hname, h in (resp.get("headers") or {}).items():
                        if isinstance(h, dict) and isinstance(h.get("schema"), dict):
                            self.walk_schema(
                                doc,
                                [],
                                h["schema"],
                                f"{base}/responses/{status}/headers/{_esc(hname)}/schema",
                                value=True,
                            )
                    self._ctx = CTX_OTHER

    def _param(self, doc, scope, p: Any, ptr: str) -> None:
        if isinstance(p, dict) and isinstance(p.get("schema"), dict):
            self.walk_schema(doc, scope, p["schema"], f"{ptr}/schema", value=True)

    def _content(self, doc, content: Any, ptr: str) -> None:
        for media, body in (content or {}).items():
            if isinstance(body, dict) and isinstance(body.get("schema"), dict):
                self.walk_schema(
                    doc,
                    [],
                    body["schema"],
                    f"{ptr}/{_esc(media)}/schema",
                    value=False,
                    root=True,
                )

    # -- whole-tree reference rule ---------------------------------------
    def _exempt_hit(self, doc: str, ptr: str) -> bool:
        """True when ``doc#ptr`` is a forbidden target: an agent-id exemption schema location, the
        enclosing Parameter Object, or anything beneath either. Compared on canonical pointers."""
        target = _canon_ptr(ptr)
        for loc in AGENT_ID_LOCATIONS:
            exempt_doc, _, exempt_ptr = loc.partition("#")
            if doc != exempt_doc:
                continue
            forbidden = {_canon_ptr(exempt_ptr), _canon_ptr(exempt_ptr[: -len("/schema")])}
            for base in forbidden:
                if target == base or target.startswith(base + "/"):
                    return True
        return False

    def _ref_targets(self, doc: str, node: Any, depth: int = 0) -> list[tuple[str, str, Any]]:
        """Resolved ``$ref`` targets of ``node`` itself and of its composition branches."""
        out: list[tuple[str, str, Any]] = []
        if not isinstance(node, dict) or depth > 12:
            return out
        for key in REF_KEYS:
            ref = node.get(key)
            if isinstance(ref, str):
                res = self._resolve(doc, [], _normalise_ref(ref))
                if res is not None:
                    out.append((res[0], res[1], res[2]))
        for slot in _SCHEMA_LIST_SLOTS:
            for branch in node.get(slot) or []:
                out += self._ref_targets(doc, branch, depth + 1)
        return out

    def _reaches_exempt(self, doc: str, ptr: str, node: Any) -> bool:
        """True when following ``$ref`` and composition edges from this node arrives at an
        agent-id exemption location (cycle-safe)."""
        seen: set[tuple[str, str]] = set()
        stack = [(doc, ptr, node)]
        while stack:
            cur_doc, cur_ptr, cur_node = stack.pop()
            if (cur_doc, cur_ptr) in seen:
                continue
            seen.add((cur_doc, cur_ptr))
            if self._exempt_hit(cur_doc, cur_ptr):
                return True
            stack += self._ref_targets(cur_doc, cur_node)
        return False

    @staticmethod
    def _iter_refs(node: Any, ptr: str):
        """Every (pointer, value) of a reference keyword anywhere in a document."""
        if isinstance(node, dict):
            for key in REF_KEYS:
                ref = node.get(key)
                if isinstance(ref, str):
                    yield ptr, ref
            for key, value in node.items():
                yield from Linter._iter_refs(value, f"{ptr}/{_esc(key)}")
        elif isinstance(node, list):
            for i, value in enumerate(node):
                yield from Linter._iter_refs(value, f"{ptr}/{i}")

    def _check_agent_id_references(self) -> None:
        """Whole-tree rule, independent of the walker and run over every JSON document under the
        schemas directory: no ``$ref`` may reach an agent-id exemption location, directly or
        through a chain of references and composition branches. The exemption is decided only at
        the location itself, by _is_agent_id_site, whose exact key set excludes ``$ref``."""
        walked = len(self.result.documents)  # scanning must not change the walked-document list
        for rel in sorted(p.relative_to(self.dir).as_posix() for p in self.dir.rglob("*.json")):
            doc = self.load(rel)  # excluded prefixes are covered too: this rule ignores the walk
            for ptr, ref in self._iter_refs(doc, ""):
                loc = f"{rel}#{ptr}" if ptr else rel
                res = self._resolve(rel, [], _normalise_ref(ref))
                if res is None:
                    # Reported by the walker only when the walker reaches this document. A reference
                    # into the exempt file that cannot be resolved is refused here instead.
                    if self._targets_exempt_file(rel, _normalise_ref(ref)):
                        self.result.invalid.append(
                            f"{loc}: the agent-id exemption location must not be referenced "
                            "(directly or through a reference chain)"
                        )
                    continue
                if self._exempt_hit(res[0], res[1]) or self._reaches_exempt(res[0], res[1], res[2]):
                    self.result.invalid.append(
                        f"{loc}: the agent-id exemption location must not be referenced "
                        "(directly or through a reference chain)"
                    )
        del self.result.documents[walked:]

    # -- customer-surface audit ------------------------------------------
    def _surface_walk(
        self,
        rel: str,
        node: Any,
        ptr: str,
        server: dict[str, str],
        used: set[str],
        unbounded: dict[str, str],
    ) -> None:
        """Default-deny walk of one customer-surface document (raw, no $ref following)."""
        if not isinstance(node, dict):
            return
        loc = f"{rel}#{ptr}" if ptr else rel
        cls = node.get(CLASS_KEY)
        types = _types(node) - {"null"}
        free_string = "string" in types and "enum" not in node and "const" not in node
        free_string = free_string and node.get("format") not in SERVER_STRING_FORMATS
        # An object is exempt only when it is closed (additionalProperties false); omitted or true
        # (open) means a client can put keys and values in it, even if it declares properties.
        free_object = "object" in types and node.get("additionalProperties") is not False
        if cls is not None:
            if cls not in CUSTOMER_SURFACE_CLASSES:
                self.result.invalid.append(
                    f"{loc}: a customer-surface document may carry only "
                    f"{sorted(CUSTOMER_SURFACE_CLASSES)}, not {cls!r}"
                )
            else:
                self.result.findings.append(Finding(loc, "value", cls, node.get(NOTE_KEY)))
                problem = semantic_problem(cls, node, rel)
                if ptr in unbounded:
                    if cls != CUSTOMER_CONTENT or not (problem or "").startswith(
                        "customer_content needs a bounded type"
                    ):
                        self.result.invalid.append(
                            f"{loc}: listed in CUSTOMER_SURFACE_UNBOUNDED_CONTENT but not an "
                            "unbounded customer_content node (stale entry)"
                        )
                    else:
                        problem = None
                        used.add(ptr)
                if problem:
                    self.result.invalid.append(f"{loc}: {problem}")
            if ptr in server:
                self.result.invalid.append(f"{loc}: tagged and also listed as a server field")
        elif free_string or free_object:
            if ptr in server:
                used.add(ptr)
            else:
                self.result.invalid.append(
                    f"{loc}: untagged customer text: a free string or free-form object in a "
                    "customer-surface document needs x-content-class customer_content or "
                    "customer_identifier (or an entry in CUSTOMER_SURFACE_SERVER_FIELDS)"
                )
        for slot in ("properties", "definitions", "$defs", "patternProperties", "dependencies"):
            group = node.get(slot)
            if isinstance(group, dict):
                for key, child in group.items():
                    self._surface_walk(
                        rel, child, f"{ptr}/{slot}/{_esc(str(key))}", server, used, unbounded
                    )
        for slot in ("allOf", "anyOf", "oneOf"):
            group = node.get(slot)
            if isinstance(group, list):
                for i, child in enumerate(group):
                    self._surface_walk(rel, child, f"{ptr}/{slot}/{i}", server, used, unbounded)
        items = node.get("items")
        if isinstance(items, list):
            for i, child in enumerate(items):
                self._surface_walk(rel, child, f"{ptr}/items/{i}", server, used, unbounded)
        else:
            self._surface_walk(rel, items, f"{ptr}/items", server, used, unbounded)
        for slot in ("additionalProperties", "propertyNames", "contains"):
            self._surface_walk(rel, node.get(slot), f"{ptr}/{slot}", server, used, unbounded)

    def _customer_surface_audit(self) -> None:
        for rel, server in CUSTOMER_SURFACE_SERVER_FIELDS.items():
            if not (self.dir / rel).is_file():
                continue
            used: set[str] = set()
            unbounded = CUSTOMER_SURFACE_UNBOUNDED_CONTENT.get(rel, {})
            unbounded = CUSTOMER_SURFACE_UNBOUNDED_CONTENT.get(rel, {})
            self.result.documents.append(rel)
            self._surface_walk(rel, self.load(rel), "", server, used, unbounded)
            for ptr in sorted(set(unbounded) - used):
                self.result.invalid.append(
                    f"{rel}#{ptr}: stale CUSTOMER_SURFACE_UNBOUNDED_CONTENT entry "
                    "(not an unbounded customer_content node any more)"
                )
            for ptr in sorted(set(server) - used):
                self.result.invalid.append(
                    f"{rel}#{ptr}: stale CUSTOMER_SURFACE_SERVER_FIELDS entry "
                    "(not an untagged free field any more)"
                )

    # -- channel closure guard ------------------------------------------
    def _channel_closure(self) -> list[str]:
        """Every walked root plus every file reachable from one through a ``$ref`` (the whole
        referenced file counts, whatever its fragment). Read raw: the walker is not consulted."""
        queue = [r for r in self.roots() if not any(r.startswith(p) for p in EXCLUDED_PREFIXES)]
        closure: set[str] = set()
        raw: dict[str, Any] = {}
        while queue:
            rel = queue.pop()
            if rel in closure:
                continue
            closure.add(rel)
            if rel not in raw:
                raw[rel] = json.loads((self.dir / rel).read_text(encoding="utf-8"))
            for _, ref in self._iter_refs(raw[rel], ""):
                path = _normalise_ref(ref).partition("#")[0]
                if not path:
                    continue  # a same-document reference adds no file
                target = _ref_target_file(rel, path)
                if (self.dir / target).is_file():
                    queue.append(target)
        return sorted(closure)

    @staticmethod
    def _channel_hits(node: Any, doc: str, ptr: str, out: list[str]) -> None:
        """Every dict and list of a raw document, whatever its keyword: a forbidden class hits."""
        if isinstance(node, dict):
            for key, value in node.items():
                if key in (CLASS_KEY, KEY_CLASS_KEY) and isinstance(value, str):
                    if value in CHANNEL_FORBIDDEN_CLASSES:
                        out.append(f"{doc}#{ptr}: {CHANNEL_FORBIDDEN_MESSAGE}")
                Linter._channel_hits(value, doc, f"{ptr}/{_esc(str(key))}", out)
        elif isinstance(node, list):
            for i, value in enumerate(node):
                Linter._channel_hits(value, doc, f"{ptr}/{i}", out)

    def _channel_closure_problems(self) -> list[str]:
        """Walker-independent: no customer class anywhere in a file that is walked or reachable."""
        out: list[str] = []
        for rel in self._channel_closure():
            data = json.loads((self.dir / rel).read_text(encoding="utf-8"))
            self._channel_hits(data, rel, "", out)
        return out

    # -- driver ---------------------------------------------------------
    def run(self) -> LintResult:
        for rel in self.roots():
            if any(rel.startswith(p) for p in EXCLUDED_PREFIXES):
                continue
            data = self.load(rel)
            if isinstance(data, dict) and "paths" in data and "openapi" in data:
                self.walk_openapi(rel, data)
            elif isinstance(data, dict):
                allowed_docs = {loc.split("#", 1)[0] for loc in SERVER_TEXT_LOCATIONS}
                self._ctx = CTX_RESPONSE if rel in allowed_docs else CTX_OTHER
                self.walk_schema(rel, [], data, "", value=False)
        self._ctx = CTX_OTHER
        self._check_agent_id_references()
        self._customer_surface_audit()
        # Always runs, whatever the walker visited: main() reaches it through run_lint().
        self.result.invalid += self._channel_closure_problems()
        # the same node can be recorded once per usage context: report it once
        seen_findings: set[tuple] = set()
        unique = []
        for f in self.result.findings:
            k = (f.loc, f.kind, f.cls, f.note)
            if k not in seen_findings:
                seen_findings.add(k)
                unique.append(f)
        self.result.findings = unique
        self.result.invalid = list(dict.fromkeys(self.result.invalid))
        self.result.unresolved = list(dict.fromkeys(self.result.unresolved))
        self.result.missing = sorted(set(self.result.missing))
        return self.result


def run_lint(schemas_dir: Path = SCHEMAS_DIR) -> LintResult:
    return Linter(schemas_dir).run()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--report", action="store_true", help="print per-class counts")
    ap.add_argument("--legacy", action="store_true", help="list every legacy_content location")
    args = ap.parse_args(argv)
    res = run_lint()
    for line in res.invalid:
        print(f"INVALID  {line}")
    for line in res.unresolved:
        print(f"UNRESOLVED  {line}")
    for line in res.missing:
        print(f"MISSING  {line}")
    if args.report or args.legacy or res.ok:
        print("class counts:")
        for cls in sorted(CONTENT_CLASSES):
            print(f"  {cls:16} {res.counts.get(cls, 0)}")
        print(f"documents walked: {len(res.documents)}")
    if args.legacy:
        print("legacy_content locations:")
        for f in sorted(res.legacy, key=lambda f: f.loc):
            print(f"  {f.loc}  -- {f.note}")
    if not res.ok:
        print(
            f"FAIL: {len(res.missing)} missing, {len(res.invalid)} invalid, "
            f"{len(res.unresolved)} unresolved"
        )
        return 1
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
