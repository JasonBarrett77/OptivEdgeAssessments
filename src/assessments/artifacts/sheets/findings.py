"""Engineer-detail xlsx, prototype: the shape EVERY device-setting findings sheet uses.

Jason, 2026-09-15, after the first such sheet worked: "Let's look at the next set of controls that
can be naturally grouped in a single sheet." The second group has the same shape as the first, so
the sheet is built once, here, and each group supplies only a `DeviceSettingSheet` - its control
type and what the domain is. Copying this module per group is exactly the mistake
`object_findings.py` exists to stop in OptivEdgeAssessments.

WHAT SHAPE THIS FITS. Control types whose subject is an appliance-scoped settings row - one row per
firewall, no object name. A sheet may span SEVERAL such types where they answer one question of the
device (NTP, SNMP and system identity are "device services"), because the row shape is identical
and only the model behind it differs. A control may test more than one field: the tested fields,
their values and their provenance are then written one per line in the same order, so the cells
read across.

A named-object domain - administrators, certificates, server profiles - needs subject columns of
its own, which a sheet declares; everything else here is shared with them.

WHAT IS DERIVED, NOT TYPED.
- The finding model and its subject come from `finding_registry.FINDING_KINDS`, by control type.
- The controls come from the catalog, by the same control type.
- The field a control tests is read from its baseline query.
- "Fires when" is rendered from the clauses of the query that SET THE GRADE, and from the
  baseline's where only the baseline matched. It is the FAILING condition; printing it as the
  expected value inverts every threshold. The workbook's tabs no longer draw it - see
  `WORKBOOK_TESTED_COLUMNS` - and the live findings pages do.
- The Template cell is `FieldProvenance.raw_value`, which normalization already stores as the bare
  template or stack name. It is not parsed out of anything here.
- PROVENANCE IS READ, NOT DECIDED. Integrations records what a key's absence meant since
  2026-09-21 - a measured PAN-OS default, an assumed one, or nothing configured - and declares the
  computed columns on the model. Before that this sheet resolved a blank per spec, which could not
  be right: implicit values are per KEY and point opposite ways inside one node.

WHAT IT REFUSES TO DO.
- Write a sheet that does not hold every finding of the kind, or findings spanning two runs.
- Present an assumed default as a vendor fact. `assumed_default` reads "Assumed - not measured".
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, NamedTuple

from django.contrib.contenttypes.models import ContentType
from django.core.exceptions import FieldDoesNotExist
from django.db.models import JSONField

from assessments import finding_registry
from assessments.control_queries import deciding_calibration
from assessments.models import AssessmentRun, Control
from optivedge_integrations.integrations.models import Appliance, FieldProvenance, Snapshot

from ..layout import (
    NONE, SEVERITY_FILL, SheetInfo, TAB_COLOURS, category_of, ha_role, plural, severity_group, utc, write_header_block, write_link,
    write_table)
from ..errors import ArtifactBuildError
from .. import scope

#: What the Config collected column says for a finding with no snapshot recorded - a run that
#: predates `FindingBase.snapshot`, which fills itself on the next run.
NOT_RECORDED = "Not recorded"


def collected_at_by_snapshot(findings) -> dict:
    """{snapshot_id: collected_at} for the configuration a set of findings was computed from.

    ONE small query, keyed off `FindingBase.snapshot_id` - a column on finding rows that are
    already loaded - so the snapshot table is never joined and `Snapshot.payload` is never
    selected. That is the whole point of it.

    This replaced `select_related("source_snapshot")` on every spec, which read the same
    timestamp through the subject. `select_related` is a JOIN, so the payload came back once
    per ROW: 511 rule findings pointing at 8 snapshots fetched 210 MB of JSON text and decoded
    it into 1.75 GB of Python objects, to render 8 distinct dates. Measured 2026-10-05 at
    12.90s for that one tab.

    Reading it from the finding rather than the subject is also the honest answer - see
    `FindingBase.snapshot`. The subject's `source_snapshot` says what that object is CURRENTLY
    parsed from, which is a different question once anything has been re-collected.
    """
    ids = {f.snapshot_id for f in findings if f.snapshot_id is not None}
    if not ids:
        return {}
    return dict(Snapshot.objects.filter(pk__in=ids).values_list("pk", "collected_at"))


def collected_text(finding, collected) -> str:
    """The Config collected cell: the run's own answer, or NOT_RECORDED."""
    when = collected.get(finding.snapshot_id)
    return utc(when) if when else NOT_RECORDED


def newest_collection(findings, collected) -> str:
    """The Config collected cell for a row that folds SEVERAL findings into one.

    The newest, because the row is a single fix and the reader wants to know how current the
    most recently seen copy was. A row whose findings all predate the field reads NOT_RECORDED
    rather than claiming a date it does not have.
    """
    dates = [collected[f.snapshot_id] for f in findings
             if collected.get(f.snapshot_id) is not None]
    return utc(max(dates)) if dates else NOT_RECORDED


class ValueReader(NamedTuple):
    """How to read a tested field that is not a column on the subject.

    `members` returns the child objects the value lives on - a surface's services, its permitted
    sources - and their own provenance rows answer the cell, because that is where the keys are
    (OptivEdgeIntegrations, 2026-09-21: "Read provenance from the object the field is on"). Where
    the value has no such rows, `provenance` states in prose where it does come from.
    """
    read: Callable
    provenance: str = ""
    members: Callable | None = None


def member_provenance_index(spec, subjects) -> dict:
    """One provenance index over the CHILD rows every value reader walks to.

    The subject's own provenance has always been bulk-loaded; its members' was not.
    `member_provenance` called `member.provenance_for("__entry__")` per member, which is a query
    each: the Management Interfaces tab issued 88 of its 96 queries this way, one per service
    and per permitted source across 15 rows. It scales with members, not with rows, so it was
    invisible on a small estate and would not have stayed that way.

    Members themselves cost nothing to walk - they come from `subject_prefetch` - so this only
    replaces the per-member provenance lookup.
    """
    members = []
    for reader in spec.value_readers.values():
        if reader.members is None:
            continue
        for subject in subjects:
            members.extend(reader.members(subject))
    return provenance_index(members)


def member_provenance(reader, subject, index) -> str:
    """The distinct answers the child rows give, worst-known-first order kept as encountered.

    Reads the bulk index, with the same DERIVED fallback `provenance_for` applies - a computed
    column has no stored row and must not read as "Not recorded".
    """
    labels = []
    for member in reader.members(subject):
        model = type(member)
        row = index.get(
            (ContentType.objects.get_for_model(model).pk, member.pk, "__entry__"))
        if row is None and "__entry__" in model.DERIVED_FIELDS:
            row = FieldProvenance(provenance_type=FieldProvenance.ProvenanceType.DERIVED)
        label = row.get_provenance_type_display() if row is not None else "Not recorded"
        if label not in labels:
            labels.append(label)
    return "\n".join(labels) or "Not recorded"


def _default_template_cell(subject, provenance_of, fields):
    """One template name per tested field, blank where none was pushed by a template."""
    names = []
    for field, stored in fields:
        # No `if stored` short-circuit: the accessor handed to a source column WALKS to the
        # object when the field has no answer of its own, and a derived field on a
        # template-pushed object still has to name the template.
        row = provenance_of(field)
        names.append(row.raw_value if row is not None and row.provenance_type == "template" else "")
    return "\n".join(names) if any(names) else ""


DEFAULT_SOURCE_COLUMNS = (
    ("Template", 22, True, _default_template_cell),
)


#: (header, width, wrap, read(subject, provenance_of)) for an appliance-scoped settings row.
DEFAULT_SUBJECT_COLUMNS = (
    ("Appliance", 16, False, lambda s, _p: s.appliance.hostname or NONE),
    ("HA role", 10, False, lambda s, _p: ha_role(s.appliance)),
)

@dataclass(frozen=True)
class DeviceSettingSheet:
    """One worksheet: every finding of one or more control types, over appliance-scoped models.

    `description` is the DOMAIN, for the Summary tab - what is assessed, not how the sheet is laid
    out. `title` is needed only where a sheet spans several control types and so has no single
    control-type label to take it from. Everything else is derived: the finding models and their
    subjects from the registry, the controls from the catalog, the table name from the title.
    """
    control_types: tuple
    description: str
    title: str = ""
    #: Which PAN-OS category this tab belongs to, where the subject is not on the configuration
    #: rail and so `layout.category_of` cannot derive it. Empty means derive, which is right for
    #: every tab whose subject IS a configuration object: deriving it means the workbook cannot
    #: disagree with the app about where an object lives.
    #:
    #: `category_of` has offered this escape hatch in its own error text since it was written -
    #: "Add it there, or give the sheet an explicit category" - and nothing implemented the
    #: second half until the normalization coverage tab needed it. Its subject is OUR OWN record
    #: of a failed normalization, which has no rail entry and should not have one: the rail is
    #: "the promise about what can be asked" of a device, and this is not a device object. The
    #: alternative was inventing a fifth member of `CATEGORIES`, which is PAN-OS's own four.
    category: str = ""
    #: The columns naming the subject, between Status and the tested value. The default suits an
    #: appliance-scoped settings row; a named object declares its own - a rule needs its name, its
    #: vsys and its rulebase, and an appliance column would be wrong for it (a rule belongs to a
    #: vsys, which on an HA pair spans both firewalls). Each is
    #: (header, width, wrap, read(subject, provenance_of)).
    subject_columns: tuple = DEFAULT_SUBJECT_COLUMNS
    #: Tested fields whose value is NOT on the subject row - `service` lives on the rule's service
    #: members. Each reader also states what its Provenance cell says, because "no FieldProvenance
    #: row" means something different here than it does for an absent key.
    value_readers: dict = field(default_factory=dict)
    #: The appliance a finding's row links to on the Appliances tab, or None where a subject has no
    #: single appliance. Vsys-scoped subjects return None: linking a rule to one half of an HA
    #: pair would assert something false.
    appliance_of: Callable = lambda subject: subject.appliance
    #: What to fetch with the findings, relative to the subject. The defaults suit a settings row
    #: reached through its appliance; a sheet whose subject columns walk somewhere else says so,
    #: rather than paying a query per row for it.
    #:
    #: `source_snapshot` was here, and in two specs that name their own, purely so the Config
    #: collected column could read one timestamp. A joined snapshot brings its `payload` with
    #: it, once per row - see `collected_at_by_snapshot`. Nothing walks to the snapshot now, and
    #: nothing should: the date comes from the FINDING.
    subject_select_related: tuple = ("appliance__appliance_group",)
    subject_prefetch: tuple = ()
    #: The columns after Provenance saying WHERE a pushed value came from. The default names the
    #: template per tested field. A sheet whose subjects are pushed as a unit says it once instead
    #: - a rule comes from ONE device group, so naming it per field would repeat it - and carries
    #: the exception in a note. Each is (header, width, wrap, read(subject, provenance_of, fields)).
    source_columns: tuple = DEFAULT_SOURCE_COLUMNS
    #: One column per SETTING the sheet's controls test, derived from their baseline queries and
    #: filled for every row - so a row shows the whole object, with the value that caused the
    #: finding marked. A sheet that names its settings itself (the policy tab has Service, Action
    #: and the rest) sets this False and declares `field=` on those columns instead.
    auto_setting_columns: bool = True
    #: Which of TESTED_COLUMNS this sheet carries. A sheet whose subject columns already show
    #: every field its controls test - as the policy sheet does with Action and Service - passes
    #: () and drops the block rather than printing a column of dashes.
    tested_columns: tuple = ("Provenance",)
    #: How the Provenance cell reads. The default answers per tested field, which is right where
    #: a row can take one value from a template and another locally. A subject pushed as a UNIT
    #: answers once for the whole object instead - repeating "Device Group" per field says nothing
    #: the first line did not. Signature: read(subject, provenance_of, fields).
    provenance_cell: Callable = None
    #: Tested fields a subject column already presents, so the per-field cells do not repeat them.
    #: `Fires when` still shows the whole condition: the control tests what it tests, and dropping
    #: a clause from it would misreport the control.
    #:
    #: WRITE IT AS {field: carrying column heading} WHEREVER A COLUMN CARRIES THE FACT, because a
    #: hidden field is still the value at fault and the row has to say which cell holds it.
    #: `build_rows` marks the value at fault by matching a column's declared `field` against the
    #: matched queries' `asserted_fields`, and a hidden field has no column of its own - so a
    #: control whose every asserted field was hidden marked NOTHING, and the row rendered finished
    #: with no cell named as the thing to fix. Measured on the lab estate 2026-11-03: FOURTEEN
    #: controls in that state over 12,665 of 17,437 rows - every PAN-SPY, PAN-VLN and PAN-AVW
    #: control on the five by-rule tabs, plus PAN-POL-002 and PAN-POL-014 on the rules sheet, with
    #: no control partly marked, which is the signature of a declaration rather than of data.
    #: Naming the column puts the mark where the value actually is: PAN-POL-002's host count marks
    #: `Sources`, a spyware verdict marks `Profiles`.
    #:
    #: A BARE TUPLE STILL MEANS WHAT IT ALWAYS DID - hidden, with no column named - and `()` stays
    #: the right declaration for a sheet that hides nothing. Map a field to `""` to say
    #: deliberately that nothing on this sheet carries it, which is not the same as not knowing.
    hidden_fields: tuple | dict = ()
    #: What to HEAD a derived setting column, where the field name is not what a customer should
    #: read. `setting_columns` is derived on purpose - a control added to the catalog brings its
    #: setting with it - and the price has always been that the heading is the raw field name.
    #: Measured 2026-10-28: 23 of 31 findings tabs carry at least one, and `password-complexity`
    #: carries twelve, so `minimum_uppercase` and `ikev1_dpd_enabled_known` are headings a
    #: customer reads today.
    #:
    #: NOT DERIVED BY TITLE-CASING THE FIELD NAME, which was the first thing tried and is worse
    #: than leaving it alone: `ikev1_dpd_enabled_known` becomes "Ikev1 Dpd Enabled Known", and
    #: every acronym this subject matter is made of - DPD, DH, IKEv1, SHA, MFA, LDAP, OCSP - comes
    #: out wrong. A map is typed per sheet, so a heading is written by somebody who knows what the
    #: setting is, and a field with no entry keeps its own name rather than being mangled.
    #:
    #: A sheet is not obliged to name every field. This is a presentation nicety and an absent
    #: entry is not a defect, which is why nothing checks the map for completeness.
    setting_labels: dict = field(default_factory=dict)
    #: Restrict the sheet to these control ids; empty means every control of `control_types`.
    #:
    #: Needed from 2026-10-12, when eleven controls about security profiles became rule-based
    #: (Jason: "present each security profile finding on its own. Separate views for antivirus,
    #: antispyware, etc. Still rule based."). They share one control TYPE with the twenty-odd
    #: PAN-POL controls, so a type is no longer fine enough to say what a sheet is about.
    control_ids: tuple = ()
    #: Controls to leave OUT, for the sheet that would otherwise carry everything of its type.
    #: The generic rules sheet names this so a profile control is not reported twice - once
    #: there and once on its own per-kind view.
    exclude_control_ids: tuple = ()

    def kind_for(self, control_type):
        """The registry's entry for a control type - not restricted to this sheet's own types, so
        a borrowed control's findings can be read the same way."""
        return next(k for k in finding_registry.FINDING_KINDS
                    if k.control_type == control_type)

    def kinds_for(self, controls):
        """The finding kinds the sheet's controls actually write to."""
        return tuple(dict.fromkeys(self.kind_for(c.control_type) for c in controls))

    @staticmethod
    def subject_model(kind):
        return kind.model._meta.get_field(kind.subject_field).related_model

    @property
    def sheet_title(self) -> str:
        if self.title:
            return self.title
        (control_type,) = self.control_types
        return Control.ControlType(control_type).label

    @property
    def table_name(self) -> str:
        return re.sub(r"[^A-Za-z0-9]", "", self.sheet_title) + "Findings"

#: Every operator a control query can carry, in the words the condition reads best in. The
#: address-set five take their phrasing from the LOCKED MEANINGS in
#: `docs/security-rule-search-spec.md` rather than from what the name suggests - `equals` is
#: whole-set equality and `exactly` is exact membership, which are different questions.
OPERATORS = {
    "eq": "=",
    "lt": "<",
    "lte": "≤",
    "gt": ">",
    "gte": "≥",
    "contains": "contains",
    # Traffic-match semantics: would traffic using this value match the rule.
    "matches": "matches",
    # Effective-member semantics, resolved through groups rather than literal tokens.
    "includes": "includes",
    # Present as an exact effective member.
    "exactly": "includes exactly",
    # The rule's effective address space overlaps the value.
    "intersects": "overlaps",
    # The rule's FULL effective address set equals the value.
    "equals": "is exactly",
}
#: Negating a comparison, rather than writing "not (x = y)".
NEGATED_OPERATORS = {
    "eq": "≠",
    "lt": "≥",
    "lte": ">",
    "gt": "≤",
    "gte": "<",
    "contains": "does not contain",
    "matches": "does not match",
    "includes": "does not include",
    "exactly": "does not include exactly",
    "intersects": "does not overlap",
    "equals": "is not exactly",
}
#: Operators whose value is not printed - the operator IS the condition.
UNARY_OPERATORS = {"is_empty": "is empty", "is_not_empty": "is not empty"}


# --------------------------------------------------------------------------------------------
# Reading the catalog
# --------------------------------------------------------------------------------------------

def baseline_query(control):
    baselines = [q for q in control.queries.all() if q.is_baseline and q.is_active]
    if len(baselines) != 1:
        raise ValueError(f"{control.control_id}: expected one active baseline query, "
                         f"found {len(baselines)}")
    return baselines[0]


def clauses(node):
    if "clauses" in node:
        for child in node["clauses"]:
            yield from clauses(child)
    elif "field" in node:
        yield node


def tested_fields(subject_model, control, readers=()) -> list[tuple[str, bool]]:
    """(field, stored) in the order the baseline's clauses name them - the order every per-field
    cell on the row is written in, so Setting, Observed value, Provenance and Template read across.

    `stored` is False for a field the model does not store: `ManagementTlsBinding.min_version` is a
    property reading through the SSL/TLS profile, and a value resolved from another object has no
    provenance of its own to show."""
    # THE BASELINE FIRST, THEN EVERY OTHER ACTIVE QUERY. It read the baseline alone until
    # 2026-10-28, so a field asserted on by only a non-baseline query got NO COLUMN: on the IKE
    # gateways tab `ikev2_dpd_enabled` was the thing a control reported and the row did not show
    # it. The baseline leads so the established order is unchanged for every control whose
    # calibration queries add no new field, which is most of them - the 80 single-record controls
    # measured across the pipeline's 28 stage 5 artifacts are byte-identical either way.
    names = []
    for clause in clauses(baseline_query(control).canonical_query):
        if clause["field"] not in names:
            names.append(clause["field"])
    # READ THE PREFETCHED LIST AND SORT IN PYTHON. This was
    # `control.queries.filter(is_active=True).order_by("-is_baseline", "name", "pk")` until
    # 2026-11-02, and `.filter()` on a related manager IGNORES `prefetch_related("queries")` -
    # which `load()` and `selected_controls(spec).prefetch_related("queries")` both set up - so it
    # issued a fresh `assessments_controlquery` SELECT on EVERY CALL. `baseline_query()` two lines
    # above already used the prefetch, so the two halves of this function disagreed.
    #
    # MEASURED COST, 2026-11-02, on a seeded 13,200-finding estate: most tabs escape it because
    # `build_rows` computes `fields_by_control` once per CONTROL - the security-rules tab pays a
    # flat 78 queries for 6,000 rows - but `rules_by_device_group.fold()` calls this once per
    # FINDING, so it paid one query per row: 6,036 of the whole report build's 6,843 queries, 88%,
    # and exactly linear (12,036 at 12,000 findings). After this change the fold is 17 queries and
    # `store_run_tables` is 381 rather than 6,843, 4.56s rather than 2.44s, with rows, implicated
    # cells and count asserted BYTE-IDENTICAL.
    #
    # THE ORDER IS PRESERVED EXACTLY and that was checked rather than assumed: `-is_baseline`
    # descending on a boolean puts True first, which `not q.is_baseline` ascending reproduces.
    # `order_by("name")` sorts in the DATABASE's collation and `list.sort()` by Python codepoint,
    # which can differ - measured across the whole catalogue: 578 query names, ZERO non-ASCII, and
    # exactly one control (PAN-NET-007) where codepoint and case-insensitive order disagree, on
    # `BGP peer ...` versus `Baseline ...` - and that one resolves because the baseline is pulled
    # out first by the primary key. This project is on SQLite, whose default collation is binary
    # and therefore identical to Python's. ON A LOCALE-AWARE POSTGRES, PAN-NET-007 IS WHERE A
    # DIVERGENCE WOULD SHOW UP FIRST.
    active = [query for query in control.queries.all() if query.is_active]
    active.sort(key=lambda query: (not query.is_baseline, query.name, query.pk))
    for query in active:
        for clause in clauses(query.canonical_query):
            if clause["field"] not in names:
                names.append(clause["field"])
    fields = []
    for name in names:
        if name in readers:
            fields.append((name, False))
            continue
        try:
            subject_model._meta.get_field(name)
            stored = True
        except FieldDoesNotExist:
            if not hasattr(subject_model, name):
                raise ValueError(f"{control.control_id} tests {name!r}, which "
                                 f"{subject_model.__name__} neither stores nor computes. A value "
                                 f"held on related rows needs a value_reader on the sheet.")
            stored = False
        fields.append((name, stored))
    return fields


def tested_cells(spec, finding, subject, shown, provenance, tested=None):
    """The Fires when / Provenance cells this table carries, in the order `columns_for` lays
    them out.

    `tested` overrides the spec, because which of these a SURFACE shows is the surface's
    decision: the workbook drops them where its own columns already say the same thing, and
    the live pages carry provenance everywhere (Jason, 2026-09-25: "can we add the provenance
    data, even if both presentation surfaces don't use it?"). The row is computed either way.
    """
    carried = spec.tested_columns if tested is None else tested
    by_header = {
        "Fires when (failing condition)": lambda: fires_when_matched(finding),
        "Provenance": lambda: provenance,
    }
    return [make() for header, _w, _wrap in TESTED_COLUMNS
            if header in carried for make in (by_header[header],)]


#: The value at fault: bold on a light amber fill. Not one of the severity fills - those are the
#: Severity column's vocabulary, and a reader should not have to ask whether this cell is a
#: severity. One format per wrap setting, made once per workbook BY THE BUILD - the cache was a
#: module dict keyed on `id(workbook)`, and CPython reuses an address once an object is freed,
#: so a later workbook could be handed a format belonging to a closed one.
IMPLICATED_FILL = "#FFF2CC"


def implicated_format(build, wrap):
    return build.format(
        ("implicated", bool(wrap)),
        {"bold": True, "bg_color": IMPLICATED_FILL, "valign": "top", "text_wrap": bool(wrap)})


def read_value(spec, subject, field) -> str:
    reader = spec.value_readers.get(field)
    return reader.read(subject) if reader else display_value(getattr(subject, field))


def display_value(value) -> str:
    """A cell that says what it means. An empty string is a real observation - pan-fw-111 binds no
    TLS profile, so its `profile_name` and the `min_version` behind it are both empty - and a blank
    cell would read as a gap in the report instead."""
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if value is None:
        return "(none)"
    if value == "":
        return "(empty)"
    return str(value)


def fires_when(control) -> str:
    """The baseline as one line. A nested group keeps its parentheses: PAN-MGT-010's fourth clause
    is an AND inside an OR, and flattening it would print a condition the control does not have."""
    return condition(control, baseline_query(control))


def render_node(control, node, top=False) -> str:
    if "clauses" in node:
        joiner = f" {node.get('operator', 'and')} "
        rendered = joiner.join(render_node(control, child) for child in node["clauses"])
        return rendered if top or len(node["clauses"]) == 1 else f"({rendered})"

    negated = bool(node.get("negated"))
    if node["op"] in UNARY_OPERATORS:
        op = node["op"]
        if negated:
            op = "is_not_empty" if op == "is_empty" else "is_empty"
        return f"{node['field']} {UNARY_OPERATORS[op]}"
    table = NEGATED_OPERATORS if negated else OPERATORS
    op = table.get(node["op"])
    if op is None:
        # An operator with no phrasing yet. Printed as it stands rather than raised: this
        # renders into a findings PAGE as well as a workbook cell, and refusing the whole
        # table because one condition reads awkwardly is the wrong trade. The gap is caught
        # by `test_artifacts`, which checks the phrasings against the search registry - a test
        # fires when the operator is ADDED, rather than when someone opens the right page.
        op = f"{'not ' if negated else ''}{node['op']}"
    return f"{node['field']} {op} {display_value(node['value'])}"


#: The longest condition printed in a cell. The longest one shipped is 229 characters; a
#: calibration listing a client's zones runs to thousands, which nobody can read in a cell, which
#: a findings page would repeat on every row, and which past 32,767 Excel does not store at all.
CONDITION_LIMIT = 1000


def condition(control, query) -> str:
    """One query's own failing condition, or where to read it when it is too long for a cell."""
    rendered = render_node(control, query.canonical_query, top=True)
    if len(rendered) <= CONDITION_LIMIT:
        return rendered
    return f"Too long to show here: see the query \"{query.name}\" on {control.control_id}"


def deciding_queries(finding) -> list:
    """The matched queries that GAVE this finding its severity, or none where the default did.

    Every query that matched and carries a severity is not the answer, and that was P450's sharp
    form: on 16 of 20 PAN-DCP-001 rows the basis cell named `The protocol ceiling is TLS 1.2`,
    which carries `adjusted_severity: low` and is the one genuine DOWNGRADE in that control, as
    a reason for High. The FIRST match in evaluation order wins (`deciding_calibration`), so the
    queries that decided are the ones whose own severity is that query's; the rest argued for
    something else and are named in `Matched queries` where that is what they are.

    THIS TOOK THE WORST MATCH UNTIL 2026-12-14, three days after the evaluator stopped doing so.
    Nothing showed it, because every shipped calibration is ordered worst first. The first one
    written to LOWER a grade would have read "Catalog has changed since this run" on every row.

    Several can tie - PAN-GPP-005's two calibrations clause on different fields and one portal
    matches both at medium - so this returns a list rather than a query.
    """
    control = finding.control
    matched = set(finding.matched_query_names or ())
    adjusting = [q for q in control.queries.all()
                 if q.name in matched and not q.is_baseline and q.adjusted_severity]
    if not adjusting:
        return []
    severity = deciding_calibration(adjusting).adjusted_severity
    return [q for q in adjusting if q.adjusted_severity == severity]


def fires_when_matched(finding) -> str:
    """The condition of the query that set the grade - or the baseline's, where none did.

    IT USED TO BE THE BASELINE'S ON EVERY ROW, which is P613 and the defect Jason met on a
    production NTP row: PAN-SVC-001 with two servers configured, graded by a query about whether
    the clock follows one of them, printing `server_count < 2` - a condition false of that row.
    29 controls carry 46 queries whose clause fields are wholly disjoint from their baseline's,
    so the cell could state a condition about fields the matched query never constrains.

    The workbook's findings tabs no longer draw this cell at all (P613e): their Control ID links
    to the control's row for that severity, where the condition is written once. The live
    findings pages ask for the full tested set and keep it, which is why it is fixed and not
    simply deleted.
    """
    deciding = deciding_queries(finding)
    if not deciding:
        return fires_when(finding.control)
    return "\n".join(condition(finding.control, q) for q in deciding)


def severity_basis(finding) -> str:
    """Why the finding carries its severity: the control default, or the queries that set it.

    "GRADED AT" WHERE NOTHING MOVED, "ADJUSTED TO" WHERE IT DID - P450's first defect. 221 of
    the catalog's non-baseline queries, on 109 controls, carry an adjusted severity EQUAL to
    their control's default, so the cell announced an adjustment that moved nothing on 2,667 of
    the lab run's 13,520 findings. The worst of them were PAN-GPP-002's four critical rows,
    where critical is the default and the cell read "Adjusted to Critical by: What this row
    demands could not be resolved" - an announcement landing on the rows a reader is most
    likely to misread.
    """
    control = finding.control
    deciding = deciding_queries(finding)
    derived = deciding[0].adjusted_severity if deciding else control.default_severity
    if derived != finding.severity:
        return (f"Catalog has changed since this run:\ncurrent queries give {derived},\n"
                f"the run recorded {finding.severity}")
    if not deciding:
        return "Control default"
    # Not "Adjusted from High to Medium": the Severity column beside it already says Medium, and
    # the control's own default is on the Controls tab (Jason, 2026-09-18).
    moved = "Adjusted to" if derived != control.default_severity else "Graded at"
    return "\n".join([
        f"{moved} {finding.get_severity_display()} by:",
        *(q.name for q in deciding),
    ])


# --------------------------------------------------------------------------------------------
# Provenance
# --------------------------------------------------------------------------------------------

def provenance_index(subjects) -> dict[tuple[int, int, str], FieldProvenance]:
    """(content type id, object id, field) -> row, over subjects of any number of models."""
    index = {}
    by_model = defaultdict(list)
    for subject in subjects:
        by_model[type(subject)].append(subject.pk)
    for model, pks in by_model.items():
        content_type = ContentType.objects.get_for_model(model)
        for row in FieldProvenance.objects.filter(content_type=content_type, object_id__in=pks):
            index[(content_type.pk, row.object_id, row.field_name)] = row
    return index


def remediation_accessor(provenance_of, stored_by_field, entry_row):
    """`provenance_of`, but answering WHERE TO GO AND CHANGE IT rather than where it came from.

    `read-template-provenance.md` states the distinction: "Provenance answers **where do I go
    to change this**, not what a value's history is." A tested field often cannot answer that -
    `binding_count` on an unused interface management profile is DERIVED, and a derived number
    has no location - but the OBJECT can: the profile is defined locally or pushed by a
    template, and that is where it gets deleted or rescoped.

    So: the field's own provenance, else the object's `__entry__`, else nothing. Measured on
    lab data 2026-10-05 - the field answers 81% of findings, the object a further 10%, and the
    8% remaining were the two gaps Integrations has since closed.

    A walk rather than a per-control declaration, deliberately. A declaration would be 71
    decisions to keep current, and the walk extends itself - the same argument
    `artifacts/domains.py` and the asserted-model set make.

    DERIVED counts as no answer. `provenance_of` synthesises a DERIVED row for a declared
    computed column, which is true and useless here: it is the case the object has to answer.

    `stored_by_field` is consulted rather than taking a second argument, because a source
    column's contract passes one field name and nothing else.
    """
    def remediation_of(field):
        row = provenance_of(field) if stored_by_field.get(field, True) else None
        if row is not None and row.provenance_type != FieldProvenance.ProvenanceType.DERIVED:
            return row
        return entry_row
    return remediation_of


def provenance_cells(row: FieldProvenance | None, *, stored=True) -> tuple[str, str]:
    """(provenance, template) for one field, from what Integrations RECORDED.

    Nothing is decided here. Until 2026-09-21 a missing row was the only answer for a key the
    payload did not carry, and this sheet resolved it per spec - which could not be right, because
    implicit values are per KEY and point opposite ways inside one node: in `deviceconfig/system`
    an absent `disable-http` means the service is ON while an absent `enable-log-high-dp-load`
    means it is OFF. Integrations now stores which of those a blank was, so the sheet reads it.

    A missing row now means one thing: nothing tracks that field.
    """
    if not stored:
        # A field the model does not store at all - `ManagementTlsBinding.min_version` reads
        # through the SSL/TLS profile. The same word the model uses for a column it computes.
        return FieldProvenance.ProvenanceType.DERIVED.label, ""
    if row is None:
        return "Not recorded", ""
    if row.provenance_type == FieldProvenance.ProvenanceType.TEMPLATE:
        # Stored bare by normalization; @ptpl names a template OR a stack, and we do not guess.
        return row.get_provenance_type_display(), row.raw_value
    if row.provenance_type == FieldProvenance.ProvenanceType.ASSUMED_DEFAULT:
        # NEVER "PAN-OS default": the value is our inference, not a fact about the device. 57 rows
        # in the lab carry it - server-profile admin_use_only, the authentication-profile lockout
        # pair, certificate-profile timeouts - and printing them as vendor behaviour would state
        # something about a customer's firewall that nobody established.
        return "Assumed - not measured", ""
    return row.get_provenance_type_display(), ""


# --------------------------------------------------------------------------------------------
# Building the rows
# --------------------------------------------------------------------------------------------

#: (header, width, wrap). A width of None is sized to the longest LINE of any value, so a cell
#: never wraps mid-line. Every column is also at least as wide as its header plus the table's
#: filter button - see `column_width`.
HEAD_COLUMNS = [
    ("Finding #", None, False),
    ("Control ID", 13, False),
    ("Control", None, False),
    ("Severity", 10, False),
    ("Severity basis", None, True),
    ("Status", 9, False),
]

TESTED_COLUMNS = [
    ("Fires when (failing condition)", 30, True),
    ("Provenance", 15, True),
]

#: WHAT THE WORKBOOK'S FINDINGS TABS CARRY, decided by the surface rather than by each spec -
#: which is what the `tested` override has always been for, now said once instead of 58 times.
#:
#: Jason, 2026-11-18, on `Severity basis`: *"Can we remove that column and adjust the control
#: link to the specific control+severity on the control sheet?"* And on `Fires when`, P613e:
#: *"DROP the column from the findings rows and let the Controls sheet carry it alone."* Both
#: cells restate something about the CONTROL on a row that is about one firewall, and the row
#: already carries the Control ID - which now links to that control's row for that severity,
#: where the grade, the queries that give it, their conditions and their Evidence sentences are
#: written once. `Matched queries` still names, on every row, which of them fired.
#:
#: THE LIVE FINDINGS PAGES KEEP BOTH. They ask for the full sets explicitly (`views.py`), and
#: they have no sheet to send a reader to.
WORKBOOK_TESTED_COLUMNS = ("Provenance",)
WORKBOOK_HEAD_COLUMNS = tuple(header for header, _w, _wrap in HEAD_COLUMNS
                              if header != "Severity basis")

TAIL_COLUMNS = [
    ("Matched queries", 24, True),
    ("Config collected (UTC)", 20, False),
]


def carrying_columns(spec) -> dict:
    """{hidden field: the heading of the column that carries it}, from `hidden_fields`.

    A tuple declares a hidden field and names no column, which is what every sheet wrote before
    the mapping existed; a dict names one per field. Either way this is the only reader of the
    difference, so a sheet may be written in whichever form says what it means.
    """
    hidden = spec.hidden_fields
    if isinstance(hidden, dict):
        return {field: column for field, column in hidden.items() if column}
    return {}


def as_column(entry):
    """(header, width, wrap, read, field). `field` names the setting a column presents, where it
    presents one - that is what lets the cell be marked when the row's control tests it."""
    header, width, wrap, read, *rest = entry
    return header, width, wrap, read, (rest[0] if rest else None)


def setting_columns(spec, controls):
    """One column per setting the sheet's controls test, in control order.

    Derived rather than typed: a control added to the catalog brings its setting with it. A field
    belongs to the model its control targets, so on a sheet spanning several models a row shows
    "-" in the columns belonging to the others - the setting is not absent, it is not applicable.
    """
    if not spec.auto_setting_columns:
        return []
    # A field a subject column already presents is not repeated: the AAA sheet names `kind` as a
    # column of its own, and a second column of the same name is both noise and an invalid table.
    columns = []
    seen = {column[4] for column in map(as_column, spec.subject_columns) if column[4]}
    for control in controls:
        model = spec.subject_model(spec.kind_for(control.control_type))
        for field, _stored in tested_fields(model, control, spec.value_readers):
            if field in seen or field in spec.hidden_fields:
                continue
            seen.add(field)

            def read(subject, _p, _field=field, _model=model):
                return read_value(spec, subject, _field) if isinstance(subject, _model) else NONE

            columns.append((spec.setting_labels.get(field, field), None, False, read, field))
    return columns


def columns_for(spec, settings, tested=None):
    """One layout for every findings tab (Jason, 2026-09-18): which finding and which control,
    its status, WHERE it occurs and where the values came from, then the SETTINGS themselves, and
    metadata last. The policy tab set the order; the rest follow it."""
    carried = spec.tested_columns if tested is None else tested
    return (HEAD_COLUMNS
            + [c[:3] for c in map(as_column, spec.subject_columns)]
            + [c for c in TESTED_COLUMNS if c[0] in carried]
            + [c[:3] for c in map(as_column, spec.source_columns)]
            + [c[:3] for c in settings]
            + TAIL_COLUMNS)


def build_rows(spec, findings, controls, settings, tested=None):
    subject_by_finding = {f: spec.kind_for(f.control.control_type).subject_of(f) for f in findings}
    provenance = provenance_index(set(subject_by_finding.values()))
    member_prov = member_provenance_index(spec, set(subject_by_finding.values()))
    fields_by_control = {
        c.pk: tested_fields(spec.subject_model(spec.kind_for(c.control_type)), c,
                            spec.value_readers)
        for c in controls}
    # {control: {query name: the fields that query ASSERTS on}}, built from the queries already
    # prefetched for `controls` rather than read per finding - `test_query_count_does_not_grow_
    # with_rules` catches the N+1 that reading `finding.control_queries` per row produces, which
    # is how the first version of this was written.
    asserted_by_control = {
        c.pk: {q.name: list(q.asserted_fields or []) for q in c.queries.all()}
        for c in controls}
    columns = columns_for(spec, settings, tested)
    #: Seeded once per build from the distinct snapshots these findings name, the way
    #: `AssessmentRun.next_reference_number` seeds its counter once per run.
    collected = collected_at_by_snapshot(findings)
    #: (row index, column index) of every cell holding a value the row's control tests.
    implicated = []
    #: The subject and setting cells, per subject. They read the subject and nothing about the
    #: finding - `provenance_of` is bound to the subject too - so a rule with findings under ten
    #: controls drew the same cells ten times. Production, 2026-10-15: 126k rule findings on
    #: 12k rules, and the Profiles cell alone walked each rule's verdicts 22 times per row.
    cells_by_subject = {}
    #: Read once: the sheet's own statement of which column carries each field it hides.
    carries = carrying_columns(spec)

    rows = []
    for row_index, finding in enumerate(findings):
        policy = subject_by_finding[finding]
        fields = fields_by_control[finding.control_id]
        content_type_id = ContentType.objects.get_for_model(type(policy)).pk

        def provenance_of(field, _pk=policy.pk, _ct=content_type_id, _model=type(policy)):
            """The bulk-fetched row, or the model's own answer for a column it COMPUTES.

            `DERIVED_FIELDS` is declared on the model beside the column it describes - 103 of them
            across 21 models - rather than hand-kept here, a repository away from the field.

            AND THE READ IS DEFENSIVE BECAUSE THE DECLARATION BELONGS TO `ProvenancedMixin`, which
            not every subject a tab reports on is. `integrations.Zone` is a `SyncTrackedModel`: it
            has no `DERIVED_FIELDS` attribute at all, and nothing writes a `FieldProvenance` row
            for a zone either - so this branch was reached for every field of every row and the
            whole Security Zones tab failed to build (run 147, 2026-11-02). A model that is not
            provenanced has no computed columns to synthesise a row for, so "no row" IS the honest
            answer here, and an empty tuple produces exactly that: `remediation_of` falls through
            to `entry_row`, the object's own entry row, which is the right fallback because the
            location of an unprovenanced field is the location of the object. For the 21 models
            that do declare the attribute, behavior is byte-identical.
            """
            row = provenance.get((_ct, _pk, field))
            if row is None and field in getattr(_model, "DERIVED_FIELDS", ()):
                return FieldProvenance(
                    provenance_type=FieldProvenance.ProvenanceType.DERIVED)
            return row

        shown = [(f, stored) for f, stored in fields if f not in spec.hidden_fields]
        # WHICH FIELDS THE PROVENANCE AND TEMPLATE CELLS ANSWER FOR: the ones the matched queries
        # ASSERT on, and not every field the control clauses on. Both cells emit ONE LINE PER
        # FIELD, so a control whose baseline also carries a SCOPING clause printed two answers to
        # two different questions in one cell, unlabelled. PAN-AAA-008 clauses on `kind` to scope
        # the six profile kinds that share one table; `kind` has no provenance row of its own, so
        # the walk fell through to the object's `__entry__` - and a template-pushed SAML profile
        # with that one checkbox overridden on the device read `Template / Local` about a single
        # object (Jason, 2026-11-23). Measured on the run of record: 2,769 of 4,570 rows carried
        # more than one line and 844 carried lines that disagree, over 107 controls.
        #
        # THE SAME `asserted` THE FILL USES, hoisted here because two things now read it - see the
        # fill's own note below for why an empty `asserted_fields` has to keep the old behavior.
        # `or shown` covers the case the fill handles separately: a control whose every asserted
        # field is HIDDEN has nothing left in `shown` and would leave both cells blank.
        by_name = asserted_by_control.get(finding.control_id, {})
        asserted = {field for name in (finding.matched_query_names or [])
                    for field in by_name.get(name, ())}
        answering = [pair for pair in shown if pair[0] in asserted] or shown
        #: Already loaded - `provenance_index` indexes every row for these subjects, the entry
        #: row among them - so the walk costs no query.
        entry_row = provenance.get((content_type_id, policy.pk, "__entry__"))
        remediation_of = remediation_accessor(provenance_of, dict(fields), entry_row)
        cells = []
        for field, stored in answering:
            reader = spec.value_readers.get(field)
            if reader is not None and reader.members:
                cells.append((member_provenance(reader, policy, member_prov), ""))
            elif reader is not None:
                # A reader's static `provenance` is prose ABOUT THE FIELD, and both that exist
                # say "Derived" - true, and no help in finding the thing to change. So the
                # object answers where it can, and the prose stands only where it cannot.
                resolved = (remediation_of(field)
                            if reader.provenance == FieldProvenance.ProvenanceType.DERIVED.label
                            else None)
                cells.append(provenance_cells(resolved, stored=True) if resolved is not None
                             else (reader.provenance, ""))
            else:
                resolved = remediation_of(field)
                # `stored` only decides the wording when NOTHING answered. A field that is not
                # a column of its own still has a location once the walk reaches the object,
                # and `provenance_cells` returns "Derived" on `stored=False` before it looks at
                # the row - so the resolved row has to be presented as the answer it is.
                cells.append(provenance_cells(
                    resolved, stored=True if resolved is not None else stored))
        if spec.provenance_cell is not None:
            prov = spec.provenance_cell(policy, provenance_of, answering)
        else:
            prov = "\n".join(p for p, _ in cells)

        subject_key = (type(policy), policy.pk)
        if subject_key not in cells_by_subject:
            cells_by_subject[subject_key] = (
                [read(policy, provenance_of)
                 for _h, _w, _wrap, read, _f in map(as_column, spec.subject_columns)],
                [read(policy, provenance_of) for _h, _w, _wrap, read, _f in settings])
        subject_cells, setting_cells = cells_by_subject[subject_key]

        tested_cell_values = tested_cells(spec, finding, policy, shown, prov, tested)
        source_cells = [read(policy, remediation_of, answering)
                        for _h, _w, _wrap, read, _f in map(as_column, spec.source_columns)]

        # WHAT THE FILL MARKS: the fields the MATCHED queries assert on, where they say. Until
        # 2026-10-28 this was every field in `fields` - the baseline's clauses, whichever query
        # matched and including the ones that merely SCOPE the control. Measured across the
        # pipeline's 28 stage 5 artifacts: 107 of 220 controls carry a non-assertion clause in
        # their baseline, so nearly half the catalogue marked at least one cell that was not the
        # fault. The worst shape, on one IKE gateway: the matched query was "IKEv2 idle liveness
        # probe switched off" and the marked cell read `ike_version = ikev2`, which the baseline
        # clause EXCLUDES and the matched query REQUIRES - the row named as the fault the single
        # setting that gateway had right, while the cell at fault carried no mark at all.
        #
        # EMPTY `asserted_fields` FALLS BACK, and that is not a hedge: a control whose queries
        # predate the pipeline has no role recorded anywhere, 71 of 249 such fields resolving to
        # nothing stage 5 declares, so the old behaviour is the best available for it. Those rows
        # stay imperfect instead of breaking, and they become correct when their domain's stage 8
        # run rewrites the entry.
        tested_names = asserted or {field for field, _ in fields}
        # AND A HIDDEN FIELD IS STILL THE VALUE AT FAULT. It has no column of its own by
        # definition, so a control whose every asserted field is hidden marked nothing at all -
        # fourteen of them, over 12,665 rows, until 2026-11-03. Where the sheet names the column
        # that carries the fact, the mark lands on that cell instead: see `hidden_fields`.
        carried = {carries[field] for field in tested_names if field in carries}
        offset = len(HEAD_COLUMNS)
        for i, column in enumerate(map(as_column, spec.subject_columns)):
            if column[4] in tested_names or column[0] in carried:
                implicated.append((row_index, offset + i))
        offset += len(subject_cells) + len(tested_cell_values) + len(source_cells)
        for i, column in enumerate(settings):
            if column[4] in tested_names or column[0] in carried:
                implicated.append((row_index, offset + i))

        rows.append([
            # The app's own identifier (FindingBase.reference), so a row here and the same
            # finding anywhere else in the app carry one name.
            finding.reference,
            finding.control.control_id,
            finding.control.name,
            finding.get_severity_display(),
            severity_basis(finding),
            finding.get_status_display(),
            *subject_cells,
            *tested_cell_values,
            *source_cells,
            *setting_cells,
            "\n".join(finding.matched_query_names) or NONE,
            collected_text(finding, collected),
        ])
    assert all(len(r) == len(columns) for r in rows), "row/column mismatch"
    return rows, implicated


# --------------------------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------------------------



def model_at(model, path: str):
    """The model a `__`-separated relation path ends on."""
    for part in path.split("__"):
        model = model._meta.get_field(part).related_model
    return model


def verbatim_payload_paths(kind, spec) -> tuple:
    """The `raw_*` columns on the models a kind joins - fetched otherwise, read never.

    TWO conditions, and both matter. The field must be a JSONField, which `_meta` is asked
    rather than a name being trusted - AGENTS.md rejected detecting JSON fields by name, since
    it would need nineteen renames and would still miss the twentieth. And it must be `raw_*`,
    which is the one naming rule that DOES hold here: verbatim vendor data, and the query
    service boundary already forbids reading it, so deferring it cannot break a reader that is
    allowed to exist.

    That second condition is the whole care in this function. Most JSONFields on these models
    ARE read - `ciphers`, `bound_interface_names`, `exposed_surfaces`, `unauthenticated_servers`
    are the newline-separated cells - and deferring those would turn each one into a query per
    row: slower than the problem, and silent. Measured 2026-10-05: deferring the raw payloads
    alone takes the policy tab from 0.72s to 0.48s and 20.4 MB to 16.3 MB, with query counts
    unchanged.
    """
    paths = [kind.subject_field] + [f"{kind.subject_field}__{path}"
                                    for path in spec.subject_select_related]
    deferred = []
    for path in paths:
        model = model_at(kind.model, path)
        deferred += [f"{path}__{f.name}" for f in model._meta.get_fields()
                     if isinstance(f, JSONField) and f.name.startswith("raw_")]
    return tuple(deferred)


def selected_controls(spec):
    """The controls a table reports on: active, of its types, narrowed by its id lists."""
    selected = Control.objects.filter(control_type__in=spec.control_types, is_active=True)
    if spec.control_ids:
        selected = selected.filter(control_id__in=spec.control_ids)
    if spec.exclude_control_ids:
        selected = selected.exclude(control_id__in=spec.exclude_control_ids)
    return selected


def load(spec, subjects=None):
    """A domain's controls and findings, each finding carrying its control and its subject.

    `subjects` is a build's cache (`WorkbookBuild.subjects`): pass it and a subject another tab
    already loaded THE SAME WAY - same model, same joins, same prefetches - is reused rather
    than loaded again. Six tabs report on security rules; production, 2026-10-15, loaded its
    12,188 rules and their ten member sets six times over, and most of the build's 3.3 million
    model instances were those copies. A live page passes nothing and loads its own.
    """
    controls = list(selected_controls(spec).prefetch_related("queries").order_by("control_id"))
    control_by_id = {control.pk: control for control in controls}
    findings = []
    # SHARED, NOT JOINED. A subject with findings under several controls is ONE object, and
    # loading it through each finding made a copy per finding - with every prefetch set up again
    # on every copy. On the lab, 2026-10-14, the anti-spyware tab's 4,841 findings carried 965
    # distinct rules and Django built eleven prefetches for each of the 4,841: 4s of the tab's
    # 6s, with no query to show for it. So the subjects are loaded once, by id, and the control
    # each finding names is the one already loaded above with its queries.
    for kind in spec.kinds_for(controls):
        # No `select_related("assessment_run")`: a join builds a run per FINDING. One run is
        # shared instead, below, the same way the control is.
        rows = list(kind.model.objects.filter(control__in=controls))
        prefix = f"{kind.subject_field}__"
        subject_model = kind.model._meta.get_field(kind.subject_field).related_model
        deferred = tuple(path.removeprefix(prefix) for path in verbatim_payload_paths(kind, spec)
                         if path.startswith(prefix))
        subject_ids = {getattr(row, f"{kind.subject_field}_id") for row in rows}
        cache_key = (subject_model, tuple(spec.subject_select_related),
                     tuple(spec.subject_prefetch), deferred)
        subject_by_id = {} if subjects is None else subjects.setdefault(cache_key, {})
        missing = subject_ids - subject_by_id.keys()
        if missing:
            subject_by_id.update(
                (subject.pk, subject) for subject in
                subject_model.objects.filter(pk__in=missing).select_related(
                    *spec.subject_select_related).prefetch_related(
                    *spec.subject_prefetch).defer(*deferred))
        for row in rows:
            row.control = control_by_id[row.control_id]
            setattr(row, kind.subject_field,
                    subject_by_id[getattr(row, f"{kind.subject_field}_id")])
        findings += rows
    # Reference order: the run allocates by generator, then control, then subject, so this is
    # also control-then-appliance within a kind - and every tab's numbers read upward.
    findings.sort(key=lambda f: f.reference_number)

    runs = {f.assessment_run_id for f in findings}
    if len(runs) > 1:
        raise ArtifactBuildError(f"{spec.sheet_title}: rows span runs {sorted(runs)}; refusing to merge")
    if runs:
        run = AssessmentRun.objects.get(pk=runs.pop())
        for finding in findings:
            finding.assessment_run = run
    return controls, findings


def check_every_tested_field_is_presented(spec, controls, settings):
    """A control must not fire onto a sheet that shows nothing about why.

    The policy tab names its own columns and drops the generic Setting / Observed value pair, which
    is right while every field its controls test has a column. A control added later that tests
    something else - a profile group, a log setting - would land as a row whose cells all look
    fine. This fails the build instead, naming the control and the field (Jason, 2026-09-18).

    A field is presented when a setting column carries it, when a subject column declares it, or
    when the sheet lists it in `hidden_fields` - which is a deliberate statement that another
    column already says it, and carries a comment saying which.
    """
    presented = ({column[4] for column in map(as_column, spec.subject_columns)}
                 | {column[4] for column in settings}
                 | set(spec.hidden_fields))
    for control in controls:
        model = spec.subject_model(spec.kind_for(control.control_type))
        for field, _stored in tested_fields(model, control, spec.value_readers):
            if field not in presented:
                raise ArtifactBuildError(
                    f"{spec.sheet_title}: {control.control_id} tests {field!r} and no column on "
                    f"the sheet shows it. Add a column for it, or list it in hidden_fields with "
                    f"the column that does.")


#: Every tested column there is. A surface passes this when it wants the provenance and the
#: firing condition regardless of what the spec's own tab carries.
ALL_TESTED_COLUMNS = tuple(header for header, _w, _wrap in TESTED_COLUMNS)


@dataclass(frozen=True)
class FindingsTable:
    """One domain's findings as columns and rows, before anything decides how to draw them.

    The workbook and the live findings pages are the same table in two media, and the only
    way they stay that way is by being ONE table: xlsxwriter formatting lives in `write_sheet`,
    HTML lives in the view, and everything that decides WHAT a row says is here.
    """

    spec: DeviceSettingSheet
    title: str
    description: str
    category: str
    columns: list
    rows: list
    #: (row index, column index) of every cell holding a value the row's control tests.
    implicated: list
    findings: list
    controls: list
    by_severity: dict
    runs: set
    #: Per row, what a surface needs beyond the cells: the finding's severity, its control's
    #: pk and its subject's appliance pk, or None. A STORED table (`artifacts/stored.py`) has
    #: no finding objects, so the surfaces read these rather than `findings`.
    row_meta: list = field(default_factory=list)

    @property
    def headers(self):
        return [header for header, _width, _wrap in self.columns]


def build_findings_table(spec, *, tested=None, subjects=None) -> FindingsTable:
    """Load a domain's findings and lay them out. No workbook, no request, no template.

    `tested` is how a surface asks for more than the spec's tab carries - see `tested_cells`.
    `subjects` is the build's subject cache - see `load`.
    """
    controls, findings = load(spec, subjects)
    settings = setting_columns(spec, controls)
    check_every_tested_field_is_presented(spec, controls, settings)
    rows, implicated = build_rows(spec, findings, controls, settings, tested)

    by_severity = defaultdict(int)
    for finding in findings:
        by_severity[finding.severity] += 1

    # The reference document presents every finding OF THE CONTROLS THIS TABLE CARRIES. That no
    # control falls off every tab is checked once, for the workbook, in `build_workbook`.
    expected = sum(kind.model.objects.filter(control__in=controls).count()
                   for kind in spec.kinds_for(controls))
    if len(rows) != expected:
        raise ArtifactBuildError(
            f"{spec.sheet_title}: built {len(rows)} rows but {expected} findings exist for its "
            f"controls")

    row_meta = []
    for finding in findings:
        appliance = spec.appliance_of(spec.kind_for(finding.control.control_type).subject_of(finding))
        row_meta.append({"severity": finding.severity, "control": finding.control_id,
                         "appliance": appliance.pk if appliance is not None else None})

    return FindingsTable(
        spec=spec,
        title=spec.sheet_title,
        description=spec.description,
        # From the SPEC's control type rather than from the controls that were loaded: a type
        # whose controls are all inactive loads none, and indexing the empty result raised
        # IndexError instead of drawing an empty tab. Deactivating one control was enough.
        category=spec.category or category_of(
            spec.subject_model(spec.kind_for(spec.control_types[0]))),
        columns=columns_for(spec, settings, tested),
        rows=rows,
        implicated=implicated,
        findings=findings,
        controls=controls,
        by_severity=dict(by_severity),
        runs={f.assessment_run_id for f in findings},
        row_meta=row_meta,
    )


def write_sheet(build, spec) -> SheetInfo:
    workbook = build.workbook
    from ..stored import stored_findings_table

    table = stored_findings_table(spec, subjects=build.subjects,
                                  tested=WORKBOOK_TESTED_COLUMNS,
                                  head=WORKBOOK_HEAD_COLUMNS)
    controls = table.controls
    rows, implicated = table.rows, table.implicated
    columns, title, category = table.columns, table.title, table.category
    by_severity = table.by_severity
    sheet = workbook.add_worksheet(title[:31])

    appliances = scope.appliances_in_scope().count()
    rationales = {c.rationale for c in controls if c.rationale}
    top = write_header_block(build, sheet, title=title, last_col=len(columns) - 1,
        tab_colour=TAB_COLOURS[category],
        count_groups=[
            [(len(controls), plural(len(controls), "active control"), None),
             (appliances, plural(appliances, "appliance"), None),
             (len(rows), plural(len(rows), "finding"), None)],
            severity_group(by_severity),
        ],
        rationale=rationales.pop() if len(rationales) == 1 else None)
    write_table(build, sheet, top=top, name=spec.table_name, columns=columns,
                rows=rows, empty_text="No findings")

    # The value that caused the finding, marked where it sits - one cell per tested setting,
    # among the row's other settings shown for context (Jason, 2026-09-18).
    for row_index, col_index in implicated:
        _header, _width, wrap = columns[col_index]
        sheet.write(top + 1 + row_index, col_index, rows[row_index][col_index],
                    implicated_format(build, wrap))

    headers = [h for h, _, _ in columns]
    # The Control ID cell opens the row for THIS CONTROL AT THIS SEVERITY on the Controls tab,
    # where the queries that grade there, their conditions, their Evidence sentences, the audit
    # path and the remediation are written once instead of down every row (Jason, 2026-11-18).
    #
    # FALLING BACK TO THE CONTROL'S FIRST ROW, which the Controls tab registers for exactly this:
    # a finding's severity is what its run recorded, and a catalog edited since then can leave a
    # grade no active query produces. Measured 2026-11-18 over the lab run, that is 0 of 13,520
    # findings - but the alternative to a fallback is `no control row registered for pk ...` and
    # no workbook at all, which is the trade the Appliance link below already makes.
    control_col = headers.index("Control ID")
    for i, meta in enumerate(table.row_meta):
        key = (meta["control"], meta["severity"])
        if ("control", key) not in build.anchors:
            key = meta["control"]
        write_link(build, sheet, top + 1 + i, control_col, "control", key,
                   rows[i][control_col])

    # The Appliance cell opens that appliance's row on the Appliances tab, where the subject has
    # one appliance to open.
    if "Appliance" in headers:
        appliance_col = headers.index("Appliance")
        for i, meta in enumerate(table.row_meta):
            # ONLY IF THE APPLIANCE HAS A ROW TO OPEN. The Appliances tab lists the firewalls in
            # scope, and a finding read through an enforcement point the estate has since
            # reorganized can name one that is not among them - `artifacts.scope`. Linking it
            # anyway raised `no appliance row registered for pk ...` and the engineer got no
            # workbook at all, which is a worse answer than a hostname that is not a link.
            if meta["appliance"] is not None and ("appliance", meta["appliance"]) in build.anchors:
                write_link(build, sheet, top + 1 + i, appliance_col, "appliance",
                           meta["appliance"], rows[i][appliance_col])

    severity_col = headers.index("Severity")
    for text, colour in SEVERITY_FILL.items():
        fmt = {"bg_color": colour, "bold": True}
        if text == "Critical":
            fmt["font_color"] = "#FFFFFF"
        sheet.conditional_format(top + 1, severity_col, top + len(rows), severity_col, {
            "type": "cell", "criteria": "==", "value": f'"{text}"',
            "format": workbook.add_format(fmt)})

    runs = table.runs
    return SheetInfo(
        title=title,
        description=spec.description,
        count=f"{len(rows)} {plural(len(rows), 'finding')}",
        # "N of N" until 2026-09-25, when the count guard moved into `build_findings_table`
        # and made the two numbers the same by construction rather than by luck.
        report=f"{title}: {len(rows)} findings, {len(controls)} controls, run {sorted(runs)}",
        by_severity=dict(by_severity),
        category=category,
        runs=runs)
