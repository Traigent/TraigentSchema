# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Traigent-Commercial
# Copyright (c) 2024-2026 Traigent Ltd. Dual-licensed: AGPL-3.0 or commercial.
"""Reference implementation of the specification sync document digest.

``document_digest = "sha256:" + lowercase_hex(SHA-256(UTF8(DOMAIN) || 0x00 ||
jcs_v1(document_without_document_digest)))``, with ``DOMAIN`` fixed to
``traigent.specification.sync.v1``. The canonical form is jcs_v1 (``fp2.canonicalize``):
the document carries no floats (any float, ``0.0`` included, raises ``ValueError``), so
decimal values travel as strings.

The shared vectors in ``traigent_schema/data/specification/digest_vectors.json`` are
reproduced by :func:`document_digest` and are what the SDK and the API server test against.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any, cast

from traigent_schema import fp2

__all__ = [
    "DIGEST_DOMAIN",
    "VERDICTS_DIGEST_DOMAIN",
    "document_digest",
    "preimage",
    "verdicts_digest",
    "verdicts_preimage",
]

DIGEST_DOMAIN = "traigent.specification.sync.v1"
VERDICTS_DIGEST_DOMAIN = "traigent.specification.verdicts.v1"
_DIGEST_FIELD = "document_digest"


def _refuse_floats(node: Any) -> None:
    """Raise ``ValueError`` on any float (``0.0`` and ``1.0`` included) anywhere in the document."""
    if isinstance(node, float):
        raise ValueError("float values are not allowed in a specification document")
    if isinstance(node, Mapping):
        for value in node.values():
            _refuse_floats(value)
    elif isinstance(node, (list, tuple)):
        for value in node:
            _refuse_floats(value)


def preimage(document: Mapping[str, Any]) -> bytes:
    """Bytes that are hashed: domain, a NUL byte, then jcs_v1 of the document without its digest."""
    _refuse_floats(document)
    body = {key: value for key, value in document.items() if key != _DIGEST_FIELD}
    canonical = cast(str, fp2.canonicalize(body)).encode("utf-8")
    return DIGEST_DOMAIN.encode("utf-8") + b"\x00" + canonical


def document_digest(document: Mapping[str, Any]) -> str:
    """Return ``sha256:<64 lowercase hex>`` for a sync document (its digest field is ignored)."""
    return "sha256:" + hashlib.sha256(preimage(document)).hexdigest()


def verdicts_preimage(body: Mapping[str, Any]) -> bytes:
    """Bytes hashed for a verdict set: domain, a NUL byte, then jcs_v1 of the whole request body."""
    _refuse_floats(body)
    canonical = cast(str, fp2.canonicalize(dict(body))).encode("utf-8")
    return VERDICTS_DIGEST_DOMAIN.encode("utf-8") + b"\x00" + canonical


def verdicts_digest(body: Mapping[str, Any]) -> str:
    """Return ``sha256:<64 lowercase hex>`` (``set_digest``) for a verdicts request body."""
    return "sha256:" + hashlib.sha256(verdicts_preimage(body)).hexdigest()
