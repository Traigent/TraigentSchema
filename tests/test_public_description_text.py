"""Public schema text must not point at server internals.

Every ``description``, ``title`` and ``$comment`` string in the shipped JSON
(schemas and package data) is scanned for source paths, internal ticket ids,
internal document paths, server repository, module and class names, and
internal process words. The schema semantics (keys, patterns, enums, required
lists) are not inspected here; only the human-readable text.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

PACKAGE_DIR = Path(__file__).resolve().parent.parent / "traigent_schema"
TEXT_KEYS = ("description", "title", "$comment")

FORBIDDEN = {
    "server source path": re.compile(r"\bsrc/"),
    "python source file": re.compile(r"[\w/-]*\w\.py\b"),
    "internal ticket id": re.compile(r"\b(?:TRAIG|ALR)-\d+"),
    "internal register id": re.compile(r"\bGNFR-"),
    "internal document path": re.compile(r"\bdocs/[\w/.-]+\.md\b"),
    "internal document name": re.compile(r"PART1_CONTRACT|OWNER_DECISION"),
    "backend repository name": re.compile(r"TraigentBackend|Traigent Backend"),
    "route module name": re.compile(r"\b\w+_routes\b"),
    "service class or module name": re.compile(
        r"\b\w+[a-z]Service\b|\b\w+_service\b|\b\w+_dal\b|\b\w+[a-z]DAL\b"
    ),
    "server response helper name": re.compile(r"\bresponse_handler\b"),
    "cross-repo issue reference": re.compile(r"\b(?:Traigent\w*(?:/\w+)?|BE|FE)#\d+\b"),
    "test or script path": re.compile(r"\b(?:tests|scripts)/"),
    "internal phase marker": re.compile(r"\b[Pp]hase[- ]?\d+\b"),
    "internal rfc number": re.compile(r"\bRFC[- ]?0\d{3}\b"),
    "reviewer or committee name": re.compile(
        r"\b(?:committee|sol|astra|Fable|[Tt]erra)\b(?! review)|[Tt]erra review"
    ),
}

# TODO(chore/spec-cursor-verdict, worktree spec-cursor-verdict): these files carry
# descriptions that are being reworded on that branch. Remove this allow-list once
# that branch has merged; this test then covers them too.
OWNED_BY_OTHER_BRANCH = frozenset(
    {
        "fleet_observe_common_schema.json",
        "fleet_observe_responses_schema.json",
        "label_common_schema.json",
        "specification_common_schema.json",
        "verdict_vectors.json",
    }
)


# Byte-pinned files, exempt until each family is re-pinned (owner ruling "3 A", 2026-12-13).
# Rewording their text changes pinned bytes, so each family needs its own re-pin change that
# consumers adopt; that re-pinning is a follow-up, after which this list is removed.
BYTE_PINNED = frozenset(
    {
        # Frozen v0 certification contracts: test_frozen_v0_files_are_byte_identical_to_the
        # _merge_base plus the disclosed-exception pins (tests/_frozen_signatures_exception.py).
        "agent_certificate_v0_schema.json",  # frozen v0 byte-identity pin
        "certificate_claim_payloads_v0_schema.json",  # frozen v0 + disclosed-exception pin
        "certificate_claims_v0_schema.json",  # frozen v0 byte-identity pin
        "certificate_client_evidence_manifest_v0_schema.json",  # frozen v0 byte-identity pin
        "certificate_registry_agent_revision_v0_schema.json",  # frozen v0 byte-identity pin
        "certificate_registry_measurement_contract_v0_schema.json",  # frozen v0 byte-identity pin
        "certificate_signatures_v0_schema.json",  # frozen v0 + disclosed-exception pin
        "certification_common_v0_schema.json",  # frozen v0 + disclosed-exception pin
        "identity_vectors_v1.json",  # VECTORS_SHA256 in test_identity_vectors_v1.py
        "SOURCE.json",  # vendored TVL record; digest pins in test_tvl_vendored_schemas.py
        "trace-history-shape.json",  # vendored TVL file, digest pinned in SOURCE.json
        "tvl-runtime-contract-v2.schema.json",  # vendored TVL file, digest pinned in SOURCE.json
        "tvl-runtime-contract.schema.json",  # vendored TVL file, digest pinned in SOURCE.json
    }
)


def _text_values(node: object, pointer: str = "") -> Iterator[tuple[str, str]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in TEXT_KEYS and isinstance(value, str):
                yield f"{pointer}/{key}", value
            else:
                yield from _text_values(value, f"{pointer}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _text_values(value, f"{pointer}/{index}")


def _json_files() -> list[Path]:
    return sorted(PACKAGE_DIR.rglob("*.json"))


def test_scan_covers_the_shipped_json() -> None:
    assert len(_json_files()) > 100


@pytest.mark.parametrize("path", _json_files(), ids=lambda p: str(p.relative_to(PACKAGE_DIR)))
def test_public_text_names_no_server_internals(path: Path) -> None:
    if path.name in OWNED_BY_OTHER_BRANCH:
        pytest.skip("reworded on another branch; see OWNED_BY_OTHER_BRANCH")
    if path.name in BYTE_PINNED:
        pytest.skip("byte-pinned; see BYTE_PINNED")
    document = json.loads(path.read_text(encoding="utf-8"))
    hits = [
        f"{pointer}: {label}"
        for pointer, text in _text_values(document)
        for label, pattern in FORBIDDEN.items()
        if pattern.search(text)
    ]
    assert not hits, "public description text names server internals:\n" + "\n".join(hits[:20])


@pytest.mark.parametrize(
    ("label", "sample"),
    [
        ("server source path", "see src/routes/x.py"),
        ("python source file", "defined in model_parameters.py"),
        ("internal ticket id", "TRAIG-101 plan 8"),
        ("internal document path", "docs/identity/content-identity-v1.md"),
        ("backend repository name", "the TraigentBackend handler"),
        ("route module name", "analytics_routes wraps it"),
        ("service class or module name", "OptimizationComparisonService builds it"),
        ("service class or module name", "resolved through AgentDAL"),
        ("server response helper name", "built by response_handler.success_response"),
        ("cross-repo issue reference", "tracked in TraigentSchema#175 and BE#659"),
        ("internal phase marker", "API revision Phase 3"),
        ("internal rfc number", "RFC 0014 outputs"),
        ("reviewer or committee name", "revised after sol P2"),
    ],
)
def test_patterns_detect_each_forbidden_class(label: str, sample: str) -> None:
    assert FORBIDDEN[label].search(sample)


def test_patterns_allow_public_standards_and_file_extensions() -> None:
    clean = (
        "RFC 8785 and RFC 3339 apply; must end in .py, .ts or .json; see error_envelope_schema.json"
    )
    assert not any(pattern.search(clean) for pattern in FORBIDDEN.values())
