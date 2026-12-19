# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Routes the published SDKs call must be declared in a catalog they validate against.

`GET /api/v1/projects/{project_id}/analytics/dashboards/optimization-overview` is called by the Python
SDK (`traigent/cloud/analytics_client.py`) and the JS SDK
(`src/core-metrics/index.ts`, `src/analytics/analytics-client.ts`), and is served
by the backend's `analytics_bp` under `/api/v1`. The path is
contracted so `SchemaValidator` does not answer `UNVALIDATED_ENDPOINT` for it and
the response shape is pinned (#581).

`SDK_CALLED_ROUTES` is a hand-maintained list, not a derivation from the SDKs:
nothing here can notice an SDK calling something new. What it does enforce is
that a route once contracted stays contracted.
"""

from __future__ import annotations

import json

import pytest

from traigent_schema import SchemaValidator
from traigent_schema.utils import get_schemas_dir

UNVALIDATED = "UNVALIDATED_ENDPOINT"

# (contract, method, concrete path as an SDK sends it)
SDK_CALLED_ROUTES = [
    ("backend", "GET", "/api/v1/projects/p1/analytics/dashboards/optimization-overview"),
    # Control: a neighbouring analytics route the same SDK clients call.
    ("backend", "GET", "/api/v1/analytics/runs/r1/director-evidence"),
]

V1_OVERVIEW = "/api/v1/projects/{project_id}/analytics/dashboards/optimization-overview"


@pytest.mark.parametrize(("contract", "method", "path"), SDK_CALLED_ROUTES)
def test_sdk_called_route_is_contracted(contract: str, method: str, path: str) -> None:
    errors = SchemaValidator(contract=contract).validate_request(path, method, None)
    assert not [e for e in errors if UNVALIDATED in e], (
        f"{method} {path} is not declared in the {contract!r} catalog: {errors}"
    )


def _operation(endpoints_file: str, path: str) -> dict:
    document = json.loads((get_schemas_dir() / endpoints_file).read_text(encoding="utf-8"))
    assert path in document["paths"], f"{path} missing from {endpoints_file}"
    return document["paths"][path]["get"]


def test_v1_overview_declares_the_query_bounds_the_backend_enforces() -> None:
    """`ProjectOptimizationOverviewDashboardQuery`: days 1-3660 (30), limit 1-25 (5).

    The twin comparison above would stay green if BOTH mounts drifted together,
    so the bounds the backend's request model actually enforces are pinned once
    here as well.
    """
    operation = _operation("analytics/analytics_endpoints.json", V1_OVERVIEW)
    parameters = {p["name"]: p for p in operation["parameters"]}

    assert parameters["days"]["schema"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 3660,
        "default": 30,
    }
    assert parameters["limit"]["schema"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": 25,
        "default": 5,
    }
    assert parameters["project_id"]["in"] == "path"
    assert parameters["project_id"]["required"] is True
    assert all(not p["required"] for name, p in parameters.items() if name != "project_id")


def test_v1_overview_entry_keeps_its_identity_and_payload() -> None:
    """The operation is the project-scoped overview and its 200 is the envelope over the unchanged payload."""
    v1 = _operation("analytics/analytics_endpoints.json", V1_OVERVIEW)
    assert v1["operationId"] == "analytics.get_project_optimization_overview_dashboard"
    assert v1["responses"]["200"]["content"]["application/json"]["schema"] == {
        "$ref": "./optimization_overview_dashboard_response_schema.json"
    }

    envelope = json.loads(
        (
            get_schemas_dir()
            / "analytics"
            / "optimization_overview_dashboard_response_schema.json"
        ).read_text(encoding="utf-8")
    )
    assert envelope["properties"]["data"] == {
        "$ref": "../projects/project_scoped_optimization_overview_dashboard_schema.json"
    }


def test_v1_overview_declares_the_error_responses_its_siblings_do() -> None:
    """404 is reachable here and every contracted neighbour declares it.

    The project id resolves from `X-Project-Id` (which the Python SDK always
    sends) and an unknown one raises `PROJECT_NOT_FOUND` with status 404.

    The expected set is the response convention of the `runs/{run_id}/*` family;
    `director-evidence` additionally declares 503.
    """
    # The `runs/{run_id}/*` family keeps this convention (the root-address siblings were retired
    # from the contract, so the set is stated here instead of derived).
    shared = {"200", "400", "401", "403", "404", "429", "500"}

    # The dashboard follows the same set except that query validation is a 422
    # (response_handler.validation_error_response), not the 400 the runs/* family declares.
    v1 = _operation("analytics/analytics_endpoints.json", V1_OVERVIEW)
    assert set(v1["responses"]) == (shared - {"400"}) | {"422"}
