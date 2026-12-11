"""Catalog export helpers."""

from __future__ import annotations

from assessments.controls_catalog.schemas import (
    CATALOG_PAYLOAD_TYPE,
    CATALOG_SEED_TYPE,
    SUPPORTED_SCHEMA_VERSION,
    validate_catalog_payload,
    validate_catalog_seed_payload,
)
from assessments.models import Catalog, Control

from assessments.control_queries import evaluation_order_key


def export_control_catalog(*, key: str, label: str, version: str, description: str) -> dict:
    controls = (
        Control.objects.prefetch_related("queries")
        .order_by("control_id", "pk")
    )
    payload = {
        "type": CATALOG_PAYLOAD_TYPE,
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "catalog": {
            "key": key,
            "label": label,
            "version": version,
            "description": description,
        },
        "controls": [],
    }

    for control in controls:
        control_payload = {
            "control_id": control.control_id,
            "name": control.name,
            "control_type": control.control_type,
            "description": control.description,
            "rationale": control.rationale,
            "audit": control.audit,
            "remediation": control.remediation,
            "short_remediation": control.short_remediation,
            "what_it_checks": control.what_it_checks,
            "why_it_matters": control.why_it_matters,
            "where_to_confirm": control.where_to_confirm,
            "what_to_change": control.what_to_change,
            "default_severity": control.default_severity,
            "implementation_version": control.implementation_version,
            "target_model": control.target_model,
            "is_active": control.is_active,
            "queries": [],
        }
        # IN EVALUATION ORDER, basis last, and CARRYING `precedence`. Both halves matter. The
        # order a control's calibrations are checked in decides which of several matching ones
        # grades a row, so a catalogue that did not carry it would re-create every query
        # unplaced on the next apply - and an unplaced set ties, which falls back to `name`.
        # That is the alphabetical precedence the field exists to abolish, returning through the
        # one path nobody watches: a fresh install.
        for query in sorted(control.queries.all(), key=evaluation_order_key):
            control_payload["queries"].append(
                {
                    "name": query.name,
                    "short_description": query.short_description,
                    "canonical_query": query.canonical_query,
                    "is_baseline": query.is_baseline,
                    "adjusted_severity": query.adjusted_severity,
                    "precedence": query.precedence,
                    "is_active": query.is_active,
                }
            )
        payload["controls"].append(control_payload)

    # A SNAPSHOT OF WHAT IS ALREADY HERE, not a proposal for what to ship: a control written
    # before `short_remediation` existed carries none, and refusing its snapshot would refuse
    # the upgrade that introduces the field. See `schemas._validate_short_remediation`.
    return validate_catalog_payload(payload, require_client_text=False)


def export_catalog_seed_payload(*, catalogs=None) -> dict:
    catalog_rows = list(catalogs if catalogs is not None else Catalog.objects.order_by("pk"))
    payload = {
        "type": CATALOG_SEED_TYPE,
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "catalogs": [catalog.payload for catalog in catalog_rows],
    }
    return validate_catalog_seed_payload(payload)
