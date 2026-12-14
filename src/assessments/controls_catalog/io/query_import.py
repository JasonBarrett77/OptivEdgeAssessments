"""Replace one control's queries from a file, without touching the rest of the catalog.

THE FILE IS THE COMPLETE SET, not a patch. The first matching calibration sets a severity, so a
query means something only in its place among the others: merging a file into whatever is already
there would give an order nobody wrote. Replacing makes the file's order the control's order, and
importing a corrected file leaves nothing behind from the last one.

EVERY ASSESSMENT RUN IS DISCARDED, the rule a catalog apply and a normalization already follow
(`lifecycle.py`): a run graded by queries that are gone would show severities nothing explains.
"""

from __future__ import annotations

from dataclasses import dataclass

from django.apps import apps
from django.core.exceptions import ValidationError
from django.db import transaction

from assessments.controls_catalog.schemas import validate_control_queries_payload
from assessments.models import AssessmentRun, Control, ControlQuery
from assessments.search.compiler import compile_predicate
from assessments.search.exceptions import SearchSyntaxError

NEW, CHANGED, UNCHANGED, REMOVED = "New", "Changed", "Unchanged", "Removed"

#: What a query is, for telling a changed one from an unchanged one.
QUERY_FIELDS = ("short_description", "canonical_query", "asserted_fields", "is_baseline",
                "adjusted_severity", "precedence", "is_active")


@dataclass(frozen=True)
class QueryChange:
    change: str
    name: str
    severity: str
    is_baseline: bool


def validate_query_file(control: Control, payload) -> list[dict]:
    queries = validate_control_queries_payload(payload, control=control)
    for query in queries:
        # COMPILED AS WELL AS VALIDATED. Validation checks field and operator names; a wrong
        # VALUE is only refused by the compiler, and at run time that is a silently skipped query.
        model = apps.get_model(query["canonical_query"]["model"])
        try:
            compile_predicate(model, query["canonical_query"])
        except SearchSyntaxError as exc:
            raise ValidationError(f"Query '{query['name']}': {exc}") from exc
    return queries


def _severity_label(value) -> str:
    return Control.Severity(value).label if value else ""


def plan_query_import(control: Control, queries: list[dict]) -> list[QueryChange]:
    """What importing `queries` would do to each query, in the file's order, removals last."""
    current = {query.name: query for query in control.queries.all()}
    changes = []
    for query in queries:
        existing = current.pop(query["name"], None)
        if existing is None:
            change = NEW
        elif all((getattr(existing, field) or None) == (query[field] or None)
                 for field in QUERY_FIELDS):
            change = UNCHANGED
        else:
            change = CHANGED
        changes.append(QueryChange(change, query["name"],
                                   _severity_label(query["adjusted_severity"]),
                                   query["is_baseline"]))
    changes += [QueryChange(REMOVED, query.name, _severity_label(query.adjusted_severity),
                            query.is_baseline) for query in current.values()]
    return changes


def apply_query_import(control: Control, queries: list[dict]) -> int:
    """Replace the control's queries. Returns how many assessment runs were discarded."""
    with transaction.atomic():
        runs = AssessmentRun.objects.count()
        AssessmentRun.objects.all().delete()
        control.queries.all().delete()
        for query in queries:
            ControlQuery.objects.create(control=control, name=query["name"],
                                        **{field: query[field] for field in QUERY_FIELDS})
    return runs
