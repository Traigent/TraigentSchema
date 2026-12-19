# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Executable contracts for v2 certificates."""

from __future__ import annotations

from copy import deepcopy

import pytest

from traigent_schema import SchemaValidator, validate_declared_invariants

_VALIDATOR = SchemaValidator(contract="backend")
_DIGEST = "sha256:" + "a" * 64


def _v1_certificate() -> dict[str, object]:
    return {
        "schema_version": "traigent.guarantee_certificate.v1",
        "mode": "keep_accuracy_reduce_cost",
        "anchor_id": "baseline_B",
        "selected_id": "C1",
        "delta": 0.05,
        "epsilon": 0.10,
        "epsilon_acc": 0.05,
        "epsilon_cost": 0.05,
        "eta": 0.05,
        "eta_kind": "relative",
        "ci_method": "empirical_bernstein_fixed",
        "design": "paired",
        "multiplicity_scheme": "mode1_2K",
        "delta_prime_acc": 0.025,
        "delta_prime_cost": 0.0125,
        "per_candidate": {"baseline_B": "anchor", "C1": "selected"},
        "quality_ci": {"C1": [-0.0409809, 0.0409809]},
        "cost_ci": {"C1": [0.001, 0.001]},
        "sample_count": {"C1": 500},
        "cost_treated_as": "deterministic",
        "config_id": "C1",
        "spec_hash": _DIGEST,
        "config_hash": "sha256:" + "b" * 64,
        "scope_notes": ["covers paired evaluation evidence only"],
    }


def _v2_certificate() -> dict[str, object]:
    certificate = _v1_certificate()
    for binding_field in ("config_id", "config_hash", "spec_hash"):
        certificate.pop(binding_field)
    certificate.update(
        schema_version="traigent.guarantee_certificate.v2",
        subject={
            "hash_algorithm": "v1",
            "config_hash": "sha256:" + "b" * 64,
            "config_id": "C1",
            "function_ref": "app.routing:route",
            "environment": "production",
            "best_config_schema_version": "traigent.best_config.v2",
        },
    )
    return certificate


def _errors(payload: dict[str, object], schema: str) -> list[str]:
    return _VALIDATOR.validate_json(payload, schema)


def test_complete_v2_certificate_accepts_the_statistical_body() -> None:
    assert _errors(_v2_certificate(), "guarantee_certificate_v2_schema") == []


@pytest.mark.parametrize("field", ["spec_hash", "config_hash", "config_id"])
def test_v2_rejects_top_level_v1_binding_members(field: str) -> None:
    hybrid = _v2_certificate()
    hybrid[field] = _DIGEST if field != "config_id" else "C1"
    assert _errors(hybrid, "guarantee_certificate_v2_schema"), field


def test_v2_rejects_hybrid_bindings_and_incomplete_or_unknown_subjects() -> None:
    hybrid = _v2_certificate()
    hybrid.update(spec_hash=_DIGEST, config_hash=_DIGEST, config_id="C1")
    assert _errors(hybrid, "guarantee_certificate_v2_schema")

    for member in tuple(_v2_certificate()["subject"]):
        missing = _v2_certificate()
        del missing["subject"][member]
        assert _errors(missing, "guarantee_certificate_v2_schema"), member

    unknown_algorithm = _v2_certificate()
    unknown_algorithm["subject"]["hash_algorithm"] = "v2"
    assert _errors(unknown_algorithm, "guarantee_certificate_v2_schema")


def test_v1_certificate_corpus_keeps_its_existing_valid_and_invalid_outcomes() -> None:
    corpus_valid = _v1_certificate()
    assert _errors(corpus_valid, "guarantee_certificate_schema") == []

    corpus_invalid = deepcopy(corpus_valid)
    del corpus_invalid["sample_count"]
    assert _errors(corpus_invalid, "guarantee_certificate_schema")


# --- x-traigent-invariants: guarantee_certificate_v2 selected_id vs subject.config_id ---


def test_selected_id_matches_subject_config_id_has_no_violation() -> None:
    certificate = _v2_certificate()
    assert certificate["selected_id"] == certificate["subject"]["config_id"]
    violations = validate_declared_invariants(certificate, "guarantee_certificate_v2_schema")
    assert "SELECTED_ID_MATCHES_SUBJECT_CONFIG_ID" not in {v.code for v in violations}


def test_selected_id_mismatch_is_schema_valid_but_semantically_caught() -> None:
    """draft-07 cannot tie a field from one allOf branch to a field from another.

    selected_id comes from the shared statistical body; subject.config_id
    comes from the v2 binding delta. A certificate where they diverge is
    still schema-valid -- each is independently syntactically fine -- so
    only the public semantic interpreter catches the mismatch.
    """
    certificate = _v2_certificate()
    certificate["selected_id"] = "a-different-config"
    assert certificate["selected_id"] != certificate["subject"]["config_id"]

    assert _errors(certificate, "guarantee_certificate_v2_schema") == []

    violations = validate_declared_invariants(certificate, "guarantee_certificate_v2_schema")
    assert "SELECTED_ID_MATCHES_SUBJECT_CONFIG_ID" in {v.code for v in violations}


# --- x-traigent-invariants: guarantee_certificate_v2 per_candidate[selected_id] ---


def test_selected_id_maps_to_selected_disposition_has_no_violation() -> None:
    certificate = _v2_certificate()
    assert certificate["per_candidate"][certificate["selected_id"]] == "selected"
    violations = validate_declared_invariants(certificate, "guarantee_certificate_v2_schema")
    assert "SELECTED_ID_MAPS_TO_SELECTED_DISPOSITION" not in {v.code for v in violations}


def test_selected_id_disposition_mismatch_is_schema_valid_but_semantically_caught() -> None:
    """draft-07 cannot express a dynamic-key lookup into per_candidate.

    per_candidate's keys are open-ended candidate ids, not a fixed property
    set, so JSON Schema alone cannot tie selected_id's VALUE to the
    disposition recorded under that same value as a key. A certificate
    whose selected_id names a candidate recorded as 'feasible' rather than
    'selected' is still schema-valid -- only the public semantic
    interpreter catches the mismatch.
    """
    certificate = _v2_certificate()
    certificate["per_candidate"][certificate["selected_id"]] = "feasible"

    assert _errors(certificate, "guarantee_certificate_v2_schema") == []

    violations = validate_declared_invariants(certificate, "guarantee_certificate_v2_schema")
    assert "SELECTED_ID_MAPS_TO_SELECTED_DISPOSITION" in {v.code for v in violations}
