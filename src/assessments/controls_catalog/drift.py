"""Catalog drift detection via structural hash.

Computes a SHA-256 hash over the assessment-relevant fields of controls and
queries, sorted deterministically. Two hashes that match mean the live control
state is identical to the catalog payload for assessment purposes.

Control fields included: control_id, control_type, default_severity, is_active,
implementation_version, target_model.

Query fields included: name, canonical_query, is_baseline, adjusted_severity, precedence,
is_active.

Fields excluded: pk, created_at, updated_at, name (control), description,
rationale, audit, remediation, short_remediation, short_description, and the four
Control Detail fields the health check document prints (what_it_checks, why_it_matters,
where_to_confirm, what_to_change) — these do not affect query evaluation or finding
generation.
"""

from __future__ import annotations

import hashlib
import json

from assessments.models import Control


def _control_fingerprint(
    control_id: str,
    control_type: str,
    default_severity: str,
    is_active: bool,
    implementation_version: str,
    target_model: str,
    queries: list[dict],
) -> dict:
    return {
        "control_id": control_id,
        "control_type": control_type,
        "default_severity": default_severity,
        "is_active": is_active,
        "implementation_version": implementation_version,
        "target_model": target_model,
        "queries": sorted(queries, key=lambda q: q["name"]),
    }


def _query_fingerprint(query: dict) -> dict:
    # `precedence` IS ASSESSMENT-RELEVANT, added 2026-12-11 with the move to first-match. The
    # FIRST matching calibration grades a row, so this number decides which severity a customer
    # reads just as directly as `adjusted_severity` does - a control reordered in the UI and not
    # in its catalogue has drifted in the only sense this hash is for. `.get` on the payload
    # side because a catalogue written before the field existed carries no key, and that absence
    # has to compare equal to a baseline's NULL rather than raise.
    return {
        "name": query["name"],
        "canonical_query": query["canonical_query"],
        "is_baseline": query["is_baseline"],
        "adjusted_severity": query["adjusted_severity"],
        "precedence": query.get("precedence"),
        "is_active": query["is_active"],
    }


def _fingerprint_to_hash(fingerprints: list[dict]) -> str:
    serialized = json.dumps(fingerprints, sort_keys=True)
    return hashlib.sha256(serialized.encode()).hexdigest()


def hash_live_controls() -> str:
    """Return a hash of the current live control and query state."""
    controls = (
        Control.objects.prefetch_related("queries")
        .order_by("control_id")
    )
    fingerprints = []
    for control in controls:
        queries = [
            _query_fingerprint({
                "name": q.name,
                "canonical_query": q.canonical_query,
                "is_baseline": q.is_baseline,
                "adjusted_severity": q.adjusted_severity,
                "precedence": q.precedence,
                "is_active": q.is_active,
            })
            for q in control.queries.order_by("name")
        ]
        fingerprints.append(_control_fingerprint(
            control.control_id,
            control.control_type,
            control.default_severity,
            control.is_active,
            control.implementation_version,
            control.target_model,
            queries,
        ))
    return _fingerprint_to_hash(fingerprints)


def hash_catalog_payload(payload: dict) -> str:
    """Return a hash of a catalog payload using the same field set."""
    controls = sorted(payload.get("controls", []), key=lambda c: c["control_id"])
    fingerprints = []
    for control in controls:
        queries = [
            _query_fingerprint(q)
            for q in control.get("queries", [])
        ]
        fingerprints.append(_control_fingerprint(
            control["control_id"],
            control["control_type"],
            control["default_severity"],
            control["is_active"],
            control["implementation_version"],
            control.get("target_model", ""),
            queries,
        ))
    return _fingerprint_to_hash(fingerprints)


def catalog_has_drifted(catalog_payload: dict) -> bool:
    """Return True if live controls differ from the given catalog payload."""
    return hash_live_controls() != hash_catalog_payload(catalog_payload)
