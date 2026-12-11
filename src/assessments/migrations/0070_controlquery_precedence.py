"""A number that says which matching calibration sets a row's severity.

Two steps that belong together and must never be split: the column, and the numbering that
makes first-match reproduce the rule it replaces.

WHY THE SEEDING IS NOT ARBITRARY. Before this, several calibrations matching one row were
resolved by taking the WORST of them. First-match replaces that, and first-match over a list
ordered by DESCENDING severity picks the same query the `max` did - including ties, which both
rules break by name. So numbering every existing calibration worst-first makes the switch a
no-op on data that already exists. Measured against the lab before writing this: 4,944 findings
were graded by a calibration and every one of them kept its severity.

That property is the whole reason this migration can be applied to a shipped catalogue. 219
controls have queries and 90 of them have two or more graded calibrations; the queries were
authored in the knowledge that the worst one wins, and at least one control's pair was written
to be mutually exclusive BECAUSE of it (`models.ManagementSslTlsPosture`). A seeding that moved
grades would have put that authoring in question.

SPACED BY TEN, so Jason can insert a calibration between two others without renumbering.

A BASELINE IS LEFT NULL and its precedence is never read: evaluation orders by `is_baseline`
first, so the basis is always the last thing considered no matter what it carries. NULL is also
this field's "not placed yet" - `ControlQuery.save` gives an unplaced calibration the next
number, which is what keeps a query created by the catalogue importer or a script from sharing
one value with every other and falling back to alphabetical order.

INACTIVE CALIBRATIONS ARE NUMBERED TOO. An inactive query is one that may be switched back on,
and finding it unnumbered at that moment - sharing precedence 0 with everything else that was
skipped - would make its position an accident again.
"""
from django.db import migrations, models


# Inlined rather than imported from `assessments.models`: a data migration has to keep working
# against the field values as they were when it ran, and an import would follow the app forward.
SEVERITY_RANK = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
STEP = 10


def _sort_key(query):
    # Worst first, then by name, then by pk - the same key the `max` it replaces resolved ties
    # with, so the numbering cannot reorder two calibrations that share a severity. A query with
    # no adjusted severity sorts last: it cannot grade a row, so its position is unobservable
    # until somebody gives it a severity, at which point they can place it themselves.
    rank = SEVERITY_RANK.get(query.adjusted_severity or "", -1)
    return (-rank, query.name or "", query.pk)


def seed_precedence(apps, schema_editor):
    ControlQuery = apps.get_model("assessments", "ControlQuery")
    by_control = {}
    for query in ControlQuery.objects.filter(is_baseline=False).iterator():
        by_control.setdefault(query.control_id, []).append(query)
    updated = []
    for queries in by_control.values():
        for position, query in enumerate(sorted(queries, key=_sort_key), start=1):
            query.precedence = position * STEP
            updated.append(query)
    if updated:
        ControlQuery.objects.bulk_update(updated, ["precedence"], batch_size=200)
    # Baselines are left NULL. Their precedence is never read - evaluation orders on
    # `is_baseline` before it - and NULL is what lets the control page print "last" instead of a
    # number that would suggest the basis could be moved.
    ControlQuery.objects.filter(is_baseline=True).update(precedence=None)


def clear_precedence(apps, schema_editor):
    # The reverse of the numbering only. Dropping the column is the schema operation's own
    # reverse; this exists so that reversing both steps leaves no half-numbered table behind if
    # the column is re-added later. NULL, not 0: NULL is this field's "not placed yet".
    ControlQuery = apps.get_model("assessments", "ControlQuery")
    ControlQuery.objects.update(precedence=None)


class Migration(migrations.Migration):

    dependencies = [
        ("assessments", "0069_configurationsearchstate_writer_notes"),
    ]

    operations = [
        migrations.AddField(
            model_name="controlquery",
            name="precedence",
            field=models.IntegerField(
                null=True,
                blank=True,
                help_text=(
                    "Order this query is checked in, lowest first. The first matching "
                    "calibration sets the severity. Leave blank to put it last. The basis "
                    "query is always checked last."
                ),
            ),
        ),
        migrations.AlterModelOptions(
            name="controlquery",
            options={
                "ordering": [
                    "control__control_id",
                    "is_baseline",
                    "precedence",
                    "name",
                    "id",
                ]
            },
        ),
        migrations.RunPython(seed_precedence, clear_precedence),
    ]
