"""The content-class rules: which schema keywords prove each ``x-content-class``.

One source of these rules for any contract test. The class vocabulary and the required keywords are
documented in ``docs/content-classes.md``. A repository that keeps its own contract walks its own
schemas and calls ``value_class_problem`` on each value node.

The rules judge one node's own keywords. They do not follow ``$ref`` or composition, and they apply
no location allow-list: where a class or a pattern may appear at all (``server_text``, the signed
cursor pattern) is for the caller to decide.
"""

from __future__ import annotations

import re
from typing import Any, TypeGuard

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
        "legacy_content",
    }
)
LEGACY = "legacy_content"
SERVER_TEXT = "server_text"

# --- class semantics ------------------------------------------------------------------
# A class name alone proves nothing: each content-free class must be backed by a schema
# constraint that actually limits what the value can carry.  ``semantic_problem`` checks
# that the node's own keywords satisfy the class; the approved forms are documented in
# docs/content-classes.md.
UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
# The two session id formats the server mints: a uuid4 and ``tv0_`` + uuid4 (typed sessions).
SESSION_ID_PATTERN = "^(tv0_)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
KEY_ID_PATTERN = "^[A-Za-z0-9_-]{22}$"
BASE64URL_PATTERN = "^[A-Za-z0-9_-]+$"
# ``<kind>ref_<32 lowercase hex>``, with one kind or a closed alternation of kinds.
_KINDED_REF = re.compile(r"^\^(?:[a-z]+|\((?:[a-z]+\|)*[a-z]+\))ref_\[0-9a-f\]\{32\}\$$")
# ``tenant_<32 hex>`` / ``project_<32 hex>``: the server's default tenant and project ids.
_PREFIXED_ID = re.compile(r"^\^(?:tenant|project)_\[0-9a-f\]\{32\}\$$")
# Fixed-format tokens that are derived (keyed HMAC output, hash prefix, hex counter) rather
# than chosen: they carry no customer text because the pattern admits none.
PROJECT_ID_PATTERN = (
    "^project_(default_[0-9a-f]{16}|personal_[0-9a-f]{32}|[0-9a-f]{32})(?![\\s\\S])"
)
# A pagination cursor is server-issued and signature-verified: a base64url body, a dot and a
# 32-hex HMAC bound to the tenant and project. The pattern alone admits arbitrary text before
# the dot, so a contract should use it only for a server-issued cursor, bounded in length.
CURSOR_PATTERN = "^[A-Za-z0-9_-]+\\.[0-9a-f]{32}(?![\\s\\S])"
# The specification projection's own ref patterns. They are approved ONLY at the
# definitions of the specification family's common document (SPEC_REF_DOC#/definitions/...), never
# globally in _FIXED_REF_PATTERNS, so no other schema may declare an opaque_ref with them. A node
# that references one of those definitions inherits the class of its target, as everywhere else.
SPEC_REF_DOC = "specification/specification_common_schema.json"
SPEC_REF_PATTERNS = frozenset(
    {
        "^spr_[0-9a-f]{32}(?![\\s\\S])",  # specification revision id (server-minted)
        "^req_[0-9a-f]{32}(?![\\s\\S])",  # Requirement id (server-minted)
        "^rlz_[0-9a-f]{32}(?![\\s\\S])",  # Realization id (server-minted)
        # local refs: minted by the local tool, digits-only, cannot carry text
        "^R[1-9][0-9]{0,5}(?![\\s\\S])",  # Requirement ref
        "^Z[1-9][0-9]{0,5}(?![\\s\\S])",  # Realization ref
        "^P[1-9][0-9]{0,5}(?![\\s\\S])",  # promotion monitor ref
        "^T[1-9][0-9]{0,5}(?![\\s\\S])",  # Tuned variable ref (the name is never sent)
        # evaluator version id (uuid), absolute-end form
        "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\\s\\S])",
        # decimal string: digits, one sign, one point; bounded (maxLength 32 required)
        "^-?(0|[1-9][0-9]{0,17})(\\.[0-9]{1,6})?(?![\\s\\S])",
    }
)
SPEC_REF_MAX_LENGTH = 40
# hosted customer checker token (TVL hosted form): literal prefix plus 64 lowercase hex, approved
# only in SPEC_REF_DOC and bounded to its exact length.
SPEC_CHECKER_PATTERN = "^customer:[0-9a-f]{64}(?![\\s\\S])"
SPEC_CHECKER_MAX_LENGTH = 73
# configuration run reference: only an issued configuration_run_ref, exactly a minted reference
# (configuration_run_ plus 32 lowercase hex) or a trial id (trial_ plus 16 lowercase hex). Closed
# alternation, so it cannot carry free text, spaces, a slash, a dot or a control character.
# Approved only as this exact string in SPEC_REF_DOC, bounded to 50 characters.
SPEC_RUN_REF_PATTERN = "^(?:configuration_run_[0-9a-f]{32}|trial_[0-9a-f]{16})(?![\\s\\S])"
SPEC_RUN_REF_MAX_LENGTH = 50
# aggregate sum evidence: TVL's own decimal grammar (digits, at most one point, no sign or
# exponent), up to TVL's 256-character numeric limit; approved only as this exact string in
# SPEC_REF_DOC. It carries no text because the pattern admits only digits and one point.
SPEC_SUM_PATTERN = "^(0|[1-9][0-9]*)(\\.[0-9]+)?(?![\\s\\S])"
SPEC_SUM_MAX_LENGTH = 256
# content fingerprint (fp1 kind is always source here): approved only as this exact string in
# SPEC_REF_DOC, bounded to its exact length; any other pattern needs the ordinary digest rules.
SPEC_FP1_PATTERN = "^fp1:[0-9a-f]{64}(?![\\s\\S])"
SPEC_FP1_MAX_LENGTH = 68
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
        # the same, or the SDK's ordinary row-index id: a fixed literal and digits, no text
        "^(ex_[a-f0-9]{8,12}|example)_[0-9]+$",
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
        # server-minted release-candidate ref (bounded to 50 by the schema)
        "^release_candidate_[0-9a-f]{32}$",
        # server-minted experiment run ref (bounded to 47 by the schema)
        "^experiment_run_[0-9a-f]{32}$",
        # Fleet Observe: the signed pagination cursor (see CURSOR_PATTERN: accepted only at
        # the lint's cursor locations) and the 16-hex id of the customer-held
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


def _is_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def semantic_problem(
    cls: str, node: dict, doc: str = "", *, extra_ref_patterns: frozenset[str] = frozenset()
) -> str | None:
    """Why ``node`` does not justify ``cls`` (None when it does).

    ``extra_ref_patterns`` are accepted for ``opaque_ref`` only, and only as exact strings.
    """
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
    if types and types != {"string"}:
        return f"{cls} needs a string type"
    if cls == "digest":
        if rx is None:
            return "digest needs an approved hash pattern"
        sha = "a" * 64
        if (
            doc == SPEC_REF_DOC
            and pattern == SPEC_FP1_PATTERN
            and node.get("type") == "string"
            and type(node.get("maxLength")) is int
            and node["maxLength"] <= SPEC_FP1_MAX_LENGTH
        ):
            return None  # the one approved content fingerprint pattern, exact string only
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
        if (
            doc == SPEC_REF_DOC
            and pattern in SPEC_REF_PATTERNS
            and node.get("type") == "string"
            and type(node.get("maxLength")) is int
            and node["maxLength"] <= SPEC_REF_MAX_LENGTH
        ):
            return None  # approved only in the specification common document
        if (
            doc == SPEC_REF_DOC
            and pattern == SPEC_CHECKER_PATTERN
            and node.get("type") == "string"
            and type(node.get("maxLength")) is int
            and node["maxLength"] <= SPEC_CHECKER_MAX_LENGTH
        ):
            return None
        if (
            doc == SPEC_REF_DOC
            and pattern == SPEC_RUN_REF_PATTERN
            and node.get("type") == "string"
            and type(node.get("maxLength")) is int
            and node["maxLength"] <= SPEC_RUN_REF_MAX_LENGTH
        ):
            return None
        if (
            doc == SPEC_REF_DOC
            and pattern == SPEC_SUM_PATTERN
            and node.get("type") == "string"
            and type(node.get("maxLength")) is int
            and node["maxLength"] <= SPEC_SUM_MAX_LENGTH
        ):
            return None
        if isinstance(pattern, str) and (
            pattern in _FIXED_REF_PATTERNS
            or pattern in extra_ref_patterns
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
            r"\^\[0-9\]\{\d+,\d+\}(\\\.\[0-9\]\{\d+,\d+\})+\(\?!\[\\s\\S\]\)", rx.pattern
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


def value_class_problem(
    node: dict, *, doc: str = "", extra_ref_patterns: frozenset[str] = frozenset()
) -> str | None:
    """Why the value node ``node`` fails its own ``x-content-class`` (None when it holds).

    ``doc`` is the schema file the node comes from, relative to the schemas root; a few
    patterns are approved only in one document. ``extra_ref_patterns`` are the caller's own
    ``opaque_ref`` patterns, matched exactly.
    """
    cls = node.get(CLASS_KEY)
    if cls is None:
        return f"missing {CLASS_KEY}"
    if not isinstance(cls, str) or cls not in CONTENT_CLASSES:
        return f"unknown class {cls!r}"
    if cls == LEGACY:
        note = node.get(NOTE_KEY)
        ok = isinstance(note, str) and note.strip()
        return None if ok else "legacy_content needs x-content-note"
    return semantic_problem(cls, node, doc, extra_ref_patterns=extra_ref_patterns)
