"""The two checks that go beyond "is this valid query JSON", for security rules only.

BOTH ARE SECURITY-RULE-SPECIFIC BY CONSTRUCTION, which is why they live here rather than
beside the generic translator. The concept check (in `concepts.py`) is hand-written regexes
about sources, destinations, zones, applications and services. The value-alignment check below
reads `SecurityRuleSearchVocabularyEntry`, an index that exists for security rules and for no
other searchable model. Renaming either one would not generalize it.

WHAT THEY CATCH that `validate_search_payload` cannot: a query that is valid and wrong. A
model can name a real field, pick an operator it takes, and still drop the destination the
person asked about, or invent a plausible object name when the estate's own name was in the
prompt. Both raise `SearchSyntaxError`, so the translator's repair loop treats them exactly as
it treats a bad operator - send the complaint back and let the next attempt fix it.

This module was the OpenAI translator until 2026-12-10. The provider call and its three-attempt
loop moved to `plain_language/translator.py`, which runs for all 75 searchable models; what
stayed is the part that was never about a provider.
"""

from __future__ import annotations

import re

from assessments.plain_language.security_rules.grounding import GroundedVocabularyCandidate
from assessments.search.exceptions import SearchSyntaxError


GROUNDED_FIELD_FAMILIES = {
    "source_address_name": "source_address_name",
    "destination_address_name": "destination_address_name",
    "application": "application",
    "service": "service",
}
STRONG_GROUNDING_SCORE = 6


def collect_clause_fields(node: dict) -> set[str]:
    if "field" in node:
        return {node["field"]}

    fields: set[str] = set()
    for clause in node.get("clauses", []):
        fields.update(collect_clause_fields(clause))
    return fields


def collect_clause_values_by_field(node: dict) -> dict[str, list[str]]:
    if "field" in node:
        return {node["field"]: [node["value"]]}

    collected: dict[str, list[str]] = {}
    for clause in node.get("clauses", []):
        child_values = collect_clause_values_by_field(clause)
        for field_name, values in child_values.items():
            collected.setdefault(field_name, []).extend(values)
    return collected


def validate_grounded_value_alignment(
    canonical_query: dict,
    grounded_candidates_by_family: dict[str, list[GroundedVocabularyCandidate]],
) -> None:
    if not grounded_candidates_by_family:
        return

    clause_values_by_field = collect_clause_values_by_field(canonical_query)
    misaligned_families: list[str] = []

    for field_name, field_family in GROUNDED_FIELD_FAMILIES.items():
        candidates = grounded_candidates_by_family.get(field_family, [])
        if not candidates or candidates[0].score < STRONG_GROUNDING_SCORE:
            continue

        clause_values = clause_values_by_field.get(field_name, [])
        if not clause_values:
            continue
        if any(_clause_value_aligns_with_candidates(value, candidates) for value in clause_values):
            continue

        candidate_preview = ", ".join(candidate.canonical_value for candidate in candidates[:3])
        misaligned_families.append(f"{field_family} ({candidate_preview})")

    if misaligned_families:
        raise SearchSyntaxError(
            "Canonical query used non-grounded values despite strong local vocabulary candidates for: "
            + "; ".join(misaligned_families)
            + ". Prefer local canonical values, and prefer contains over eq when the request describes a broad family."
        )


def _clause_value_aligns_with_candidates(
    clause_value: str,
    candidates: list[GroundedVocabularyCandidate],
) -> bool:
    normalized_clause = _normalize_lookup_value(clause_value)
    compact_clause = _compact_lookup_value(clause_value)
    canonicalish = _looks_like_canonical_value(clause_value)

    for candidate in candidates:
        if clause_value == candidate.canonical_value:
            return True

        normalized_candidate = _normalize_lookup_value(candidate.canonical_value)
        compact_candidate = _compact_lookup_value(candidate.canonical_value)

        if canonicalish and (
            normalized_clause == normalized_candidate
            or (normalized_clause and normalized_clause in normalized_candidate)
            or (compact_clause and compact_clause in compact_candidate)
        ):
            return True

    return False


def _normalize_lookup_value(value: str) -> str:
    lowered = value.strip().lower()
    separated = re.sub(r"[^a-z0-9]+", " ", lowered)
    return re.sub(r"\s+", " ", separated).strip()


def _compact_lookup_value(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.strip().lower())


def _looks_like_canonical_value(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if any(marker in stripped for marker in ("-", "_")):
        return True
    lowered = stripped.lower()
    return lowered.startswith(("ao", "ag", "ms", "svc", "tcp", "udp")) and " " not in stripped
