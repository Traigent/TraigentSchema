"""The customer content classes are refused on the optimization channel (fail closed)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("content_class_lint_cc", ROOT / "scripts" / "content_class_lint.py")
lint = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = lint
SPEC.loader.exec_module(lint)

OPTIMIZATION_DOC = "optimization/director_fixture_schema.json"
GROUP_DOC = "execution/experiment_group_schema.json"
FIELD = {"type": "string", "maxLength": 64}


@pytest.mark.parametrize("cls", ["customer_content", "customer_identifier"])
def test_optimization_channel_field_is_a_problem(cls):
    assert lint.semantic_problem(cls, FIELD, OPTIMIZATION_DOC)
    assert lint.semantic_problem(cls, FIELD)  # unknown document fails closed


@pytest.mark.parametrize("cls", ["customer_content", "customer_identifier"])
def test_experiment_group_surface_is_allowed(cls):
    assert lint.semantic_problem(cls, FIELD, GROUP_DOC) is None


def test_existing_experiment_group_tags_have_no_problem():
    path = ROOT / "traigent_schema" / "schemas" / GROUP_DOC
    data = json.loads(path.read_text(encoding="utf-8"))
    seen = 0

    def walk(n):
        nonlocal seen
        if isinstance(n, dict):
            c = n.get(lint.CLASS_KEY)
            if c in lint.CUSTOMER_CLASSES:
                seen += 1
                assert lint.semantic_problem(c, n, GROUP_DOC) is None
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)

    walk(data)
    assert seen > 0
