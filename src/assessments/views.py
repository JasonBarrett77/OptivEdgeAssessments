"""Assessment-facing views.

This module owns read-oriented assessment surfaces built on top of normalized
integration data. Keep collector and normalization logic in `integrations`.
"""

import datetime as _dt
import json
import logging
import threading
from urllib.parse import urlencode

from collections import Counter, defaultdict

from assessments.artifacts import (
    ALL_TESTED_COLUMNS,
    ArtifactBuildError,
    stored_findings_table,
)
from assessments import artifact_store
from assessments.artifacts import domains as artifact_domains
from assessments.artifacts.layout import category_of as artifact_category_of
from assessments.environment import get_application_environment
from assessments.forms import ControlForm, ControlQueryForm
from assessments.control_queries import (
    SECURITY_RULE_QUERY_MODEL,
    deciding_calibration,
    default_search_query_for_model,
    default_security_rule_search_query,
    evaluate_control_queries,
    evaluate_queryset_control_queries,
    evaluation_order_key,
    severity_label,
)
from assessments.lifecycle import NO_FINDINGS_RUN
from assessments.finding_run import (
    findings_run_in_progress,
    open_findings_run,
    regenerate_findings,
)
from assessments.controls_catalog.drift import catalog_has_drifted
from assessments.controls_catalog.io.query_import import (
    apply_query_import,
    plan_query_import,
    validate_query_file,
)
from assessments.management_interface_naming import surface_label
from assessments import remediation
from assessments.tables import Column
from assessments import configuration_navigation as config_nav
from assessments import configuration_dashboard
from assessments import configuration_results as config_results
from assessments import configuration_selection as selection_module
from django.contrib.contenttypes.models import ContentType

from assessments.search.security_rules.fields.address_semantic import (
    SUPPORTED_OPERATORS as ADDRESS_SEMANTIC_OPERATORS,
)
from assessments.search.management_interface.fields.services import (
    ADMINISTRATIVE_SERVICES,
    INSECURE_SERVICES,
)
from assessments.search.management_interface.fields.exposure import (
    exposure_by_interface,
)
from assessments.models import (
    AssessmentRun,
    GeneratedArtifact,
    AuthenticationProfileFinding,
    AuthenticationSequenceFinding,
    AdminUserFinding,
    ServerProfileFinding,
    AuthenticationSettingsFinding,
    LoggingSettingsFinding,
    LoginBannerFinding,
    ManagementTlsFinding,
    ManagementSshFinding,
    MasterKeyFinding,
    NtpSettingsFinding,
    SnmpSettingsFinding,
    SystemIdentityFinding,
    PasswordComplexityFinding,
    UpdateServerSettingsFinding,
    PasswordProfileFinding,
    SecurityProfileFinding,
    ApplicationEnvironmentCatalogState,
    Control,
    ControlQuery,
    ConfigurationSearchState,
    CertificateFinding,
    CertificateProfileFinding,
    InterfaceManagementProfileFinding,
    ManagementInterfaceFinding,
    RuleFinding,
    SslTlsServiceProfileFinding,
)
from assessments.search.compiler import (
    apply_search, apply_search_node, compile_predicate, parse_search_payload)
from assessments.search import registry as search_registry
from assessments.search.exceptions import SearchSyntaxError
from assessments.security_rule_queries import (
    build_security_rule_display_queryset,
    get_cached_security_rule_pks,
)
from django.contrib import messages
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import connections
from django.db.models import Count
from django.http import (
    FileResponse, Http404, HttpResponse, HttpResponseRedirect, JsonResponse)
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST
from django.urls import reverse, reverse_lazy
from django.views.generic import DetailView, ListView, TemplateView
from django.views.generic.edit import CreateView, DeleteView, UpdateView
from django.views import View

logger = logging.getLogger(__name__)

from optivedge_integrations.integrations.lifecycle import integration_work_in_progress
from optivedge_integrations.integrations.presentation import (
    entry_device_group_name,
    listed_address_ref_values,
    listed_member_values,
    security_rule_config_source_label,
)
from optivedge_integrations.integrations.models import (
    AdminUser,
    ServerProfile,
    AuthenticationProfile,
    AuthenticationSequence,
    AuthenticationSettings,
    LoggingSettings,
    LoginBanner,
    ManagementTlsBinding,
    ManagementSshSettings,
    MasterKey,
    NtpSettings,
    SnmpSettings,
    SystemIdentity,
    PasswordComplexityPolicy,
    UpdateServerSettings,
    PasswordProfile,
    SecurityProfile,
    Certificate,
    CertificateProfile,
    FieldProvenance,
    InterfaceManagementProfile,
    ManagementInterface,
    SecurityRule,
    SslTlsServiceProfile,
)


PAGE_SIZE = 100

#: The controls this tab is about. Named rather than derived, so an unrelated
#: device-configuration control appearing later does not silently widen the tab.
BANNER_CONTROLS = ("PAN-MGT-007", "PAN-MGT-008")
#: The bound profile and the certificate it carries. Two controls, deliberately: the shipped
#: TLSv1.3_Default profile satisfies the protocol floor and still serves the device's own
#: self-signed certificate, so they pass and fail independently on the same row.
MANAGEMENT_TLS_CONTROLS = ("PAN-MGT-010", "PAN-CRT-006")
#: Ciphers, key exchange and MACs, one row per appliance. 002 fires on an UNRESTRICTED KEX
#: list - nothing weaker than group14-sha1 exists to fire on (measured 2026-09-11).
MANAGEMENT_SSH_CONTROLS = ("PAN-MCR-001", "PAN-MCR-002", "PAN-MCR-003",
                           "PAN-MCR-004", "PAN-MCR-005")
#: Two controls, one object, and they fail independently - the floor and the algorithms. Shown
#: together on one row per profile, because an engineer fixes the profile, not the control.
SSL_TLS_PROFILE_CONTROLS = ("PAN-CRT-005", "PAN-CRT-009")
CERTIFICATE_PROFILE_CONTROLS = ("PAN-CRT-004",)
MASTER_KEY_CONTROLS = ("PAN-CRT-007",)
#: Redundancy and authentication of the time source. They fail independently: a device can have
#: two servers and authenticate neither, or authenticate the one server it has.
NTP_CONTROLS = ("PAN-SVC-001", "PAN-SVC-002")
#: Which SNMP version answers, and whether the community string is a published default. Both are
#: silent on a device with no SNMP configuration at all, which is the compliant state.
SNMP_CONTROLS = ("PAN-SVC-004", "PAN-SVC-005")
#: The management address mode, and the name/time zone the logs are read by. One row, because a
#: device addressed by DHCP can be NAMED by DHCP - the two findings can have one cause.
SYSTEM_IDENTITY_CONTROLS = ("PAN-SVC-007", "PAN-SVC-009", "PAN-SVC-010")
CERTIFICATE_CONTROLS = ("PAN-CRT-002", "PAN-CRT-003")
#: PAN-AUTH-020 is NOT here. It asks whether a second factor governs an ADMINISTRATOR, which
#: is a fact about a person reached through a binding - a profile row cannot say which people
#: are exposed. It reports on the Administrators tab.
#:
#: That is a decision about 019 and 020, NOT a direction of travel for this tab. Jason,
#: 2026-09-09: "it is not a general rule. The other authentication profile controls should stay
#: profile-centric." The test is what the finding NAMES - "this profile has no lockout" is
#: reportable about a profile; "this administrator is reachable by a password alone" is not,
#: because two accounts on one appliance can sit behind different profiles.
AUTHENTICATION_PROFILE_CONTROLS = (
    "PAN-AUTH-018", "PAN-AUTH-025", "PAN-AAA-010", "PAN-AAA-011")
AUTHENTICATION_SEQUENCE_CONTROLS = ("PAN-AAA-012",)
PASSWORD_PROFILE_CONTROLS = ("PAN-AUTH-026",)
SECURITY_PROFILE_CONTROLS = ("PAN-SPY-001", "PAN-VLN-001")
#: All three assess the same account and fail independently, which is the whole reason they
#: share a tab: `admin` on pan-fw-111 fires all three at once.
#:
#: PAN-AUTH-020 was here and is COMPLETE AS AN INTERVIEW QUESTION - not derivable from
#: configuration (Jason, 2026-09-10; marked complete 2026-09-14). An administrator's second
#: factor arrives through RADIUS, SAML or the Cloud Authentication Service, and the firewall
#: records none of the other side's policy; the one factor the configuration does show, the
#: Factors tab, is not enforced for administrators. The question it became is recorded in
#: control-changes.json, and it generates no findings by design.
ADMIN_USER_CONTROLS = ("PAN-AUTH-019", "PAN-AUTH-021", "PAN-AUTH-022")
#: Six kinds on one tab, because they are one object type with one set of questions asked
#: differently. Six tabs would put one profile per page on most estates.
SERVER_PROFILE_CONTROLS = ("PAN-AAA-001", "PAN-AAA-002", "PAN-AAA-004", "PAN-AAA-006",
                           "PAN-AAA-008", "PAN-AAA-009", "PAN-AAA-013")


def build_profile_rows(profiles, severity_by_profile_id=None):
    rows = []
    severity_by_profile_id = severity_by_profile_id or {}
    for profile in profiles:
        rows.append({
            "profile": profile,
            "control_severity": severity_by_profile_id.get(profile.pk),
        })
    return rows


def _default_query_for_control(control):
    """What the create form opens on. ONE starter clause, not none - see
    `control_queries.starter_clause` for why an empty root group had to stop being the default
    (P646a, 2026-12-10)."""
    if control and control.target_model:
        return default_search_query_for_model(control.target_model)
    return default_security_rule_search_query()


def build_query_string_with(request, **params_to_set):
    """The URL as it stands, with these parameters set - the companion to the one below.

    WHAT IT IS FOR: a link that turns something ON without throwing away what identifies the
    page. The builder's own open link was hand-built from `search_state` alone, so arriving by
    `?control_query=<pk>` - which is where the eye icon in a control's Related Queries table
    sends you - produced `?edit_search=1` and opened the builder EMPTY, on a page that was
    showing the query. Jason, 2026-12-07: *"The goal is to start a new query using 6770 as the
    starting point in the query builder view."*

    `page` is dropped because a parameter that opens a panel is not a reason to stay on page 4
    of the rows behind it.
    """
    params = request.GET.copy()
    params.pop("page", None)
    for key, value in params_to_set.items():
        params[key] = value
    encoded = params.urlencode()
    if not encoded:
        return request.path
    return f"{request.path}?{encoded}"


def build_query_string_without(request, *keys_to_remove):
    params = request.GET.copy()
    for key in keys_to_remove:
        params.pop(key, None)
    encoded = params.urlencode()
    if not encoded:
        return request.path
    return f"{request.path}?{encoded}"


def describe_search_node(node):
    if not node:
        return "No search applied"
    if "operator" in node:
        if not node["clauses"]:
            return "Empty search group"
        joiner = f" {node['operator'].upper()} "
        return "(" + joiner.join(describe_search_node(clause) for clause in node["clauses"]) + ")"

    description = f"{node['field']} {node['op']} {node['value']}"
    if node.get("case_sensitive"):
        description += " [case]"
    if node.get("negated"):
        description = f"NOT {description}"
    return description


def build_security_rule_rows(security_rules, severity_by_rule_id=None):
    rows = []
    severity_by_rule_id = severity_by_rule_id or {}
    for security_rule in security_rules:
        profile_groups = [value.value for value in security_rule.securityruleprofilegroups.all()]
        profiles = [
            f"{profile.profile_type}: {profile.value}"
            for profile in security_rule.securityruleprofiles.all()
        ]
        rows.append(
            {
                "security_rule": security_rule,
                "config_source_label": security_rule_config_source_label(security_rule.config_source),
                "device_group_name": entry_device_group_name(security_rule),
                "from_zones": listed_member_values(security_rule, "securityrulefromzones"),
                "to_zones": listed_member_values(security_rule, "securityruletozones"),
                "source_addresses": listed_address_ref_values(
                    security_rule,
                    "source_address_refs",
                ),
                "destination_addresses": listed_address_ref_values(
                    security_rule,
                    "destination_address_refs",
                ),
                "applications": listed_member_values(security_rule, "securityruleapplications"),
                "services": listed_member_values(security_rule, "securityruleservices"),
                "profile_groups": profile_groups,
                "profiles": profiles,
                "control_severity": severity_by_rule_id.get(security_rule.pk),
            }
        )
    return rows


def pagination_range(page_obj, window=2):
    start = max(page_obj.number - window, 1)
    end = min(page_obj.number + window, page_obj.paginator.num_pages)
    return range(start, end + 1)


# --- Findings presentation (security-rules tab) ------------------------------
# Findings are grouped (by control or rule), severity-ranked, and shown with
# semantic badges; heavy per-rule context lives in the detail overlay, not the row.
FINDING_GROUP_PAGE_SIZE = 50

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
_SEVERITY_RANK = {value: rank for rank, value in enumerate(reversed(_SEVERITY_ORDER))}
_SEVERITY_LABELS = {value: label for value, label in Control.Severity.choices}
#: Column headings, where the label has to fit a numeric column. Only one severity needs it:
#: "INFORMATIONAL" measures 97.6px at the header's size against "LOW" at 26.7px, so on its own
#: it set the width of every severity column. The full label stays on the cell's `title`, and
#: everywhere that is not a column heading keeps it outright.
_SEVERITY_SHORT_LABELS = {"informational": "Info"}

# One place color lives: severity and status badges. Everything else stays neutral.
_SEVERITY_BADGE_CLASSES = {
    "critical": "text-red-700 bg-red-50 border-red-200",
    "high": "text-orange-700 bg-orange-50 border-orange-200",
    "medium": "text-amber-700 bg-amber-50 border-amber-200",
    "low": "text-slate-600 bg-slate-100 border-slate-300",
    "informational": "text-slate-500 bg-slate-50 border-slate-200",
}
_SEVERITY_SWATCH_CLASSES = {
    "critical": "bg-red-500",
    "high": "bg-orange-500",
    "medium": "bg-amber-500",
    "low": "bg-slate-400",
    "informational": "bg-slate-300",
}
_STATUS_BADGE = {
    "open": ("text-slate-700", "bg-orange-500"),
    "suppressed": ("text-slate-400", "bg-slate-300"),
    "resolved": ("text-emerald-700", "bg-emerald-500"),
}


def _severity_rank(value):
    return _SEVERITY_RANK.get(value, -1)


def build_finding_querystring(*, group, severities, hide_suppressed, page=None, finding=None):
    """Canonical query string for the findings (security-rules tab) view, so grouping,
    filters, pagination, and the selected finding round-trip together."""
    params = [("tab", "security-rules"), ("group", group)]
    for severity in severities:
        params.append(("severity", severity))
    if hide_suppressed:
        params.append(("hide_suppressed", "1"))
    if page:
        params.append(("page", str(page)))
    if finding:
        params.append(("finding", str(finding)))
    return "?" + urlencode(params, doseq=True)


def _finding_scope_label(security_rule):
    enforcement_point = security_rule.enforcement_point
    if enforcement_point is None:
        return str(security_rule.management_station)
    scope = enforcement_point.vsys_name
    if enforcement_point.vsys_display_name:
        scope = f"{scope} · {enforcement_point.vsys_display_name}"
    return scope


def _finding_rule_config(rule_row):
    """The rulebase-style config (zones/source/destination/app/service/action) shown on an
    expanded finding row, pulled from a build_security_rule_rows() row."""
    security_rule = rule_row["security_rule"]
    return {
        "from_zones": rule_row["from_zones"],
        "to_zones": rule_row["to_zones"],
        "source_addresses": rule_row["source_addresses"],
        "destination_addresses": rule_row["destination_addresses"],
        "applications": rule_row["applications"],
        "services": rule_row["services"],
        "action": security_rule.action,
        "negate_source": security_rule.negate_source,
        "negate_destination": security_rule.negate_destination,
    }


def get_control_list_queryset():
    return Control.objects.annotate(
        query_count=Count("queries", distinct=True),
    ).order_by("control_id")


def build_control_detail_context(control):
    """The control's queries, each carrying WHERE its results can be read.

    The destination is derived from the query's own model. It used to be hard-coded to the
    security rules page for every control, so opening the results of a certificate or NTP query
    landed on a builder that refused it - "This query targets integrations.NtpSettings and
    cannot be applied to security rules" - which reads as the query being broken rather than the
    link being wrong. Annotated onto the instances rather than resolved in the template, because
    the choice needs `scope` (see `configuration_results.object_for_canonical_query`).
    """
    # IN THE ORDER THEY ARE CHECKED IN, basis last - `control_queries.evaluation_order_key`,
    # the same key the evaluator uses. The page has to read in evaluation order now that the
    # FIRST matching calibration sets the severity: a list sorted any other way would show the
    # author an order that is not the one deciding their grades.
    control_queries = sorted(control.queries.all(), key=evaluation_order_key)
    for control_query in control_queries:
        control_query.results_url = config_results.query_results_url(
            control_query.canonical_query, control_query_pk=control_query.pk)
    #: The control-level button applies the WHOLE control - the union of its active queries,
    #: each row graded by the first calibration that matches it, which is what a finding is and
    #: what a single query cannot show. It goes to the same place the per-query links do, chosen
    #: from the BASELINE query because that is the one guaranteed to name the control's own
    #: object.
    baseline = next((q for q in control_queries if q.is_baseline), None)
    return {
        "control_queries": control_queries,
        "control_results_url": config_results.control_results_url(
            control.target_model,
            baseline.canonical_query if baseline else None,
            control_pk=control.pk),
    }


class RightOverlayMixin:
    overlay_close_url = None
    overlay_panel_class = "w-[32rem] max-w-[calc(100vw-15rem)]"

    def get_overlay_close_url(self):
        return self.overlay_close_url

    def get_overlay_panel_class(self):
        return self.overlay_panel_class

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["overlay_is_open"] = True
        context["overlay_close_url"] = self.get_overlay_close_url()
        context["overlay_panel_class"] = self.get_overlay_panel_class()
        return context


class ControlListBackgroundMixin:
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["controls"] = get_control_list_queryset()
        return context


class ControlDetailBackgroundMixin:
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        control = context["control"]
        context.update(build_control_detail_context(control))
        return context


class ControlListView(ListView):
    model = Control
    context_object_name = "controls"
    template_name = "assessments/control_list.html"

    def get_queryset(self):
        return get_control_list_queryset()

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        from assessments.environment import get_application_environment as _get_env_safe
        application_environment = _get_env_safe()
        current_catalog_state = None
        if application_environment is not None:
            current_catalog_state = (
                ApplicationEnvironmentCatalogState.objects.filter(
                    application_environment=application_environment,
                )
                .select_related("current_catalog")
                .first()
            )
        drifted = False
        if current_catalog_state and current_catalog_state.current_catalog:
            drifted = catalog_has_drifted(current_catalog_state.current_catalog.payload)
        context["current_catalog_state"] = current_catalog_state
        context["catalog_drifted"] = drifted
        #: Drives the banner and the self-refresh. None means idle, and the page then carries no
        #: reload script at all - an idle page that reloads itself loses whatever the reader was
        #: in the middle of.
        context["findings_run"] = findings_run_in_progress()
        #: What the last run did, read off the run itself. The view that STARTS a run no longer
        #: waits for it, so there is no request left to write a message from.
        context["latest_findings_run"] = (
            AssessmentRun.objects.exclude(notes="").order_by("-started_at").first())
        return context


class SystemView(TemplateView):
    template_name = "assessments/system.html"


def _entry_provenance(instances, field_name: str = "__entry__") -> dict[int, str]:
    """{pk: source name} for objects carrying a provenance row for `field_name`.

    One query for a whole page rather than a lookup per row. A missing entry means either
    the value was written locally or PAN-OS defaulted it - both render blank - and the two
    are distinguishable in the data (a local value HAS a row, typed local, with no name)
    even though the page does not yet use the difference.
    """
    instances = [i for i in instances if i is not None]
    if not instances:
        return {}
    content_type = ContentType.objects.get_for_model(type(instances[0]))
    return {
        row.object_id: row.raw_value
        for row in FieldProvenance.objects.filter(
            content_type=content_type,
            object_id__in=[i.pk for i in instances],
            field_name=field_name,
        )
        if row.raw_value
    }


def _administrative_service_cells(surface, sources_by_pk):
    """One cell per administrative service, in a fixed order so columns line up.

    All five administrative services exist on both management planes - they fall inside the
    nine names the deviceconfig planes and interface management profiles share - so no cell
    is ever "not applicable" and the column set does not vary by row. The six services that
    differ between planes are all non-administrative, and none of them gets a column.
    """
    by_name = {service.name: service for service in surface.services.all()}
    return [
        {
            "name": name,
            "enabled": by_name[name].enabled if name in by_name else False,
            "insecure": name in INSECURE_SERVICES,
            "provenance": sources_by_pk.get(by_name[name].pk, "") if name in by_name else "",
        }
        for name in ADMINISTRATIVE_SERVICES
    ]


def report_finding_run(request, message: str, *, skipped_queries: int) -> None:
    """Report a findings run, escalating to a warning when a query was dropped.

    A skipped query is one that no longer compiles - a field it names has been removed or
    renamed. The control then contributes nothing, so if it was the control's only query
    the run reports zero findings for it, which reads exactly like a clean result. The
    count has always been in the message; success styling was burying it.
    """
    if skipped_queries:
        messages.warning(request, message)
    else:
        messages.success(request, message)


def _run_findings_in_background(assessment_run_pk: int) -> None:
    """Thread entry point for ControlRunFindingsView.

    Takes a primary key rather than the instance: the thread has its own database connection
    and reads its own row. Nothing it raises reaches a user, so it is logged - and
    `regenerate_findings` already marks the run FAILED before re-raising, which is what the
    page reports. The connection is closed either way, or the thread leaves one open for the
    life of the process.

    Mirrors `optivedge_integrations.integrations.views._run_station_collection_in_background`
    deliberately, down to the shape of the guard: the two are the same problem.
    """
    try:
        regenerate_findings(AssessmentRun.objects.get(pk=assessment_run_pk))
    except Exception:
        logger.exception("Background findings run %s failed", assessment_run_pk)
    finally:
        connections.close_all()


class ControlRunFindingsView(View):
    """Every active control, policy and device alike, in one run - see assessments.finding_run.

    ON A BACKGROUND THREAD since 2026-10-06. A run is 24 generators, each deleting and
    recreating every finding of its model, and holding that in the request meant the browser
    waited for all of it - so it ran into any proxy or server timeout, and on SQLite it was the
    longest window in which a concurrent reader could collide with the writer. Jason, 2026-10-06:
    "make Run Findings run in the background... so that browsing away from the page doesn't
    interrupt Run Findings."
    """

    def post(self, request, *args, **kwargs):
        control_list_url = reverse("assessment_control_list")

        # Two runs at once would interleave their delete-and-recreate writes on the same
        # finding tables, and the reference allocator assumes one run fills at a time.
        if findings_run_in_progress() is not None:
            messages.error(request, "A findings run is already in progress.")
            return HttpResponseRedirect(control_list_url)
        # The other half of `artifact_store`'s rule: a run replacing findings under a build
        # in progress would give the workbook tabs from two different runs.
        if artifact_store.build_in_progress() is not None:
            messages.error(
                request,
                "A workbook is being built from the current findings. Run findings once it "
                "finishes - see Downloads.")
            return HttpResponseRedirect(control_list_url)
        # Collection and renormalize rewrite the configuration a run reads - see lifecycle.py.
        if integration_work_in_progress():
            messages.error(
                request,
                "A collection or normalization is running. Run findings once it finishes - "
                "until then the configuration is being replaced.")
            return HttpResponseRedirect(control_list_url)

        # Opened HERE, not on the thread: the page this redirects to has to find the run
        # already in progress, or it renders as idle and never refreshes.
        assessment_run = open_findings_run()
        threading.Thread(
            target=_run_findings_in_background,
            args=(assessment_run.pk,),
            name=f"findings-run-{assessment_run.pk}",
            daemon=True,
        ).start()

        messages.success(
            request,
            "Findings run started in the background. This page refreshes itself until it "
            "finishes, and you can browse away without stopping it.",
        )
        return HttpResponseRedirect(control_list_url)


class ControlRunFindingsStatusView(View):
    """`{"run": <pk>}` while a findings run is in progress, `{"run": null}` when none is.

    What the controls page polls instead of reloading itself. It reloaded every five seconds
    until 2026-10-14, and a reload that hit a 500 - SQLite's "database is locked" while the
    run held the write lock - replaced the page with an error page that carried no reload
    script, so the refresh stopped for good on one bad response. A poll that fails is just
    tried again; the page reloads once, when the run it is showing has finished.
    """

    def get(self, request, *args, **kwargs):
        run = findings_run_in_progress()
        return JsonResponse({"run": run.pk if run is not None else None})


class ControlDetailView(DetailView):
    model = Control
    context_object_name = "control"
    pk_url_kwarg = "pk"
    template_name = "assessments/control_detail.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context.update(build_control_detail_context(self.object))
        return context


class ControlCreateView(RightOverlayMixin, ControlListBackgroundMixin, CreateView):
    form_class = ControlForm
    model = Control
    template_name = "assessments/control_form.html"
    overlay_close_url = "/assessments/controls/"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["form_mode"] = "create"
        return context

    def get_success_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.pk})


class ControlUpdateView(RightOverlayMixin, ControlDetailBackgroundMixin, UpdateView):
    form_class = ControlForm
    model = Control
    context_object_name = "control"
    pk_url_kwarg = "pk"
    template_name = "assessments/control_form.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["form_mode"] = "update"
        return context

    def get_success_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.pk})

    def get_overlay_close_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.pk})


class ControlDeleteView(RightOverlayMixin, ControlDetailBackgroundMixin, DeleteView):
    model = Control
    context_object_name = "control"
    pk_url_kwarg = "pk"
    template_name = "assessments/control_confirm_delete.html"
    success_url = reverse_lazy("assessment_control_list")

    def get_overlay_close_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.pk})


class ControlQueryCreateView(RightOverlayMixin, ControlListBackgroundMixin, TemplateView):
    template_name = "assessments/control_query_form.html"
    overlay_close_url = "/assessments/controls/"

    def get_selected_control(self):
        control_id = self.request.GET.get("control") or self.request.POST.get("control")
        if not control_id:
            return None
        return get_object_or_404(Control, pk=control_id)

    def get_initial(self):
        selected_control = self.get_selected_control()
        canonical_query = None
        self._load_search_error = None
        if "load_from_search" in self.request.POST:
            search_payload = self.request.POST.get("search", "").strip()
            if search_payload:
                try:
                    canonical_query = parse_search_payload(search_payload)
                except SearchSyntaxError:
                    canonical_query = _default_query_for_control(selected_control)
                else:
                    if selected_control and isinstance(canonical_query, dict):
                        query_model = canonical_query.get("model")
                        expected = selected_control.target_model or None
                        if expected and query_model != expected:
                            self._load_search_error = (
                                f"The loaded query targets {query_model}, but "
                                f"{selected_control.control_id} is a "
                                f"{selected_control.get_control_type_display()} control "
                                f"({expected} required). The default query has been restored."
                            )
                            canonical_query = _default_query_for_control(selected_control)
        return {
            "control": selected_control.pk if selected_control else None,
            "adjusted_severity": None,
            "canonical_query": canonical_query or _default_query_for_control(selected_control),
            "is_active": True,
        }

    def post(self, request, *args, **kwargs):
        if "load_from_search" in request.POST:
            form = ControlQueryForm(initial=self.get_initial())
            return self.render_to_response(self.get_context_data(form=form))

        form = ControlQueryForm(self.request.POST)
        if form.is_valid():
            control_query = form.save()
            return HttpResponseRedirect(
                reverse("assessment_control_detail", kwargs={"pk": control_query.control.pk})
            )
        return self.render_to_response(self.get_context_data(form=form))

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        selected_control = self.get_selected_control()
        form = kwargs.get("form") or ControlQueryForm(initial=self.get_initial())
        context["selected_control"] = selected_control
        if selected_control:
            context["control"] = selected_control
            context.update(build_control_detail_context(selected_control))
        else:
            context["control"] = None
            context["control_queries"] = []
        context["form"] = form
        context["load_search_error"] = getattr(self, "_load_search_error", None)
        context["control_query_close_url"] = (
            reverse("assessment_control_detail", kwargs={"pk": selected_control.pk})
            if selected_control
            else reverse("assessment_control_list")
        )
        return context


class ControlQueryUpdateView(RightOverlayMixin, ControlDetailBackgroundMixin, UpdateView):
    form_class = ControlQueryForm
    model = ControlQuery
    context_object_name = "control_query"
    pk_url_kwarg = "query_pk"
    template_name = "assessments/control_query_form.html"

    def get_object(self, queryset=None):
        return get_object_or_404(
            ControlQuery.objects.select_related("control"),
            pk=self.kwargs["query_pk"],
            control_id=self.kwargs["pk"],
        )

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["control"] = self.object.control
        return kwargs

    def get_context_data(self, **kwargs):
        control = self.object.control
        context = super().get_context_data(control=control, **kwargs)
        context["control"] = control
        context.update(build_control_detail_context(control))
        context["form_mode"] = "update"
        context["form_title"] = "Edit Query"
        context["submit_label"] = "Save Query"
        context["control_query_close_url"] = reverse(
            "assessment_control_detail",
            kwargs={"pk": control.pk},
        )
        return context

    def get_success_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.control.pk})

    def get_overlay_close_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.control.pk})


class ControlQueryDeleteView(RightOverlayMixin, ControlDetailBackgroundMixin, DeleteView):
    model = ControlQuery
    context_object_name = "control_query"
    pk_url_kwarg = "query_pk"
    template_name = "assessments/control_query_confirm_delete.html"

    def get_object(self, queryset=None):
        return get_object_or_404(
            ControlQuery.objects.select_related("control"),
            pk=self.kwargs["query_pk"],
            control_id=self.kwargs["pk"],
        )

    def get_context_data(self, **kwargs):
        control_query = self.object
        control = control_query.control
        context = super().get_context_data(control=control, **kwargs)
        context["control"] = control
        context.update(build_control_detail_context(control))
        context["control_query_close_url"] = reverse(
            "assessment_control_detail",
            kwargs={"pk": control.pk},
        )
        return context

    def get_success_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.control.pk})

    def get_overlay_close_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.object.control.pk})


class ControlQueryImportView(RightOverlayMixin, ControlDetailBackgroundMixin, TemplateView):
    """Replace a control's queries from a file: choose it, read what would change, confirm.

    The validated file rides in the preview form rather than in the session, so two tabs cannot
    apply each other's file, and it is validated again when it comes back.
    """

    template_name = "assessments/control_query_import.html"
    overlay_panel_class = "w-[44rem] max-w-[calc(100vw-15rem)]"
    #: Under Django's 2.5 MB limit on a form post, because the preview sends the file back as one.
    MAX_FILE_BYTES = 2 * 1024 * 1024

    def get_overlay_close_url(self):
        return reverse("assessment_control_detail", kwargs={"pk": self.kwargs["pk"]})

    def get_context_data(self, **kwargs):
        kwargs.setdefault("control", get_object_or_404(Control, pk=self.kwargs["pk"]))
        return super().get_context_data(**kwargs)

    def _render(self, **context):
        return self.render_to_response(self.get_context_data(**context))

    def post(self, request, *args, **kwargs):
        control = get_object_or_404(Control, pk=self.kwargs["pk"])
        confirmed = "payload" in request.POST
        try:
            if confirmed:
                text = request.POST["payload"]
            else:
                upload = request.FILES.get("query_file")
                if upload is None:
                    raise ValidationError("Choose a query file to import.")
                if upload.size > self.MAX_FILE_BYTES:
                    raise ValidationError("That file is over 2 MB, which is too big to import.")
                text = upload.read().decode("utf-8-sig")
            payload = json.loads(text)
            queries = validate_query_file(control, payload)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._render(control=control, import_error="That file is not valid JSON.")
        except ValidationError as exc:
            return self._render(control=control, import_error=" ".join(exc.messages))

        if not confirmed:
            changes = plan_query_import(control, queries)
            return self._render(
                control=control, changes=changes,
                change_counts=Counter(change.change for change in changes).items(),
                run_count=AssessmentRun.objects.count(),
                payload=json.dumps(payload, separators=(",", ":")))

        # The same three refusals Run Findings makes: each is reading the queries or the
        # findings this is about to replace.
        if findings_run_in_progress() is not None:
            blocked = "A findings run is in progress. Import once it finishes."
        elif artifact_store.build_in_progress() is not None:
            blocked = "A workbook is being built. Import once it finishes - see Downloads."
        elif integration_work_in_progress():
            blocked = "A collection or normalization is running. Import once it finishes."
        else:
            blocked = None
        if blocked:
            return self._render(control=control, import_error=blocked)

        runs = apply_query_import(control, queries)
        messages.success(
            request,
            f"Imported {len(queries)} queries into {control.control_id}."
            + (" Existing findings were removed." if runs else "")
            + " Run Findings to grade with them.")
        return redirect(self.get_overlay_close_url())


@require_POST
def control_query_move(request, pk, query_pk, direction):
    """Move one calibration up or down its control's order, by swapping with its neighbour.

    SWAPS TWO NUMBERS rather than renumbering the control. Renumbering would rewrite every row
    on every click, and `precedence` is in the drift fingerprint - so a reorder of one query
    would show up as the whole control having drifted from its catalogue, and the real change
    would be lost in the noise.

    A SWAP, NOT AN INCREMENT, because the numbers are spaced by ten and an author can also type
    any value they like into the Order field. Adding or subtracting ten would land on an
    occupied number, or skip past a query placed between two others, depending on what the
    author had done by hand. Finding the actual neighbour in evaluation order and trading places
    with it is correct whatever the numbers are.

    A BASELINE CANNOT MOVE. Its position is structural - evaluation sorts on `is_baseline` before
    `precedence`, so it is last whatever it holds - and reaching it is what "no calibration
    matched" means. The buttons are not rendered for it; this refuses it anyway, because a URL
    is reachable without the button that offers it.
    """
    control_query = get_object_or_404(
        ControlQuery.objects.select_related("control"), pk=query_pk, control_id=pk)
    detail_url = reverse("assessment_control_detail", kwargs={"pk": pk})
    if control_query.is_baseline or direction not in ("up", "down"):
        return redirect(detail_url)

    ordered = sorted(
        ControlQuery.objects.filter(control_id=pk, is_baseline=False),
        key=evaluation_order_key)
    position = next(
        (index for index, query in enumerate(ordered) if query.pk == control_query.pk), None)
    if position is None:
        return redirect(detail_url)
    neighbour_position = position - 1 if direction == "up" else position + 1
    if not 0 <= neighbour_position < len(ordered):
        # Already at the end it was asked to move towards. Nothing to report: the page it lands
        # on shows the order, so the absence of a change is visible there.
        return redirect(detail_url)

    neighbour = ordered[neighbour_position]
    mine, theirs = control_query.precedence, neighbour.precedence
    if mine == theirs:
        # Tied, so the tie-break decided their order and swapping equal numbers would change
        # nothing. Give this one a number that lands it on the right side of its neighbour.
        mine = theirs - 1 if direction == "up" else theirs + 1
        ControlQuery.objects.filter(pk=control_query.pk).update(precedence=mine)
        return redirect(detail_url)
    # `update` rather than `save`, deliberately: `save` calls `full_clean`, which revalidates
    # `canonical_query` against a catalogue that may have moved on since the query was written -
    # so reordering a control could fail on a query nobody was editing.
    ControlQuery.objects.filter(pk=control_query.pk).update(precedence=theirs)
    ControlQuery.objects.filter(pk=neighbour.pk).update(precedence=mine)
    return redirect(detail_url)


PASSWORD_COMPLEXITY_CONTROLS = tuple(f"PAN-AUTH-{n:03d}" for n in range(1, 14))
AUTHENTICATION_SETTINGS_CONTROLS = ("PAN-AUTH-014", "PAN-AUTH-015", "PAN-AUTH-016",
                                    "PAN-AUTH-017")

#: Each cell: (field, label, kind). `kind` drives rendering only - the verdict never comes from
#: here. "unassessed" marks the three keys PAN-OS accepts that no corpus control reads; they are
#: shown because collecting a value and then hiding it is how a page starts lying about what was
#: looked at, and they are styled apart so nobody mistakes one for a passing check.
#: Field names carry no `password_` prefix since the subject became `PasswordComplexityPolicy`
#: on 2026-09-10: on a model that IS the password policy the prefix said nothing. The three
#: `unassessed_*` cells are values PAN-OS accepts that no corpus control reads.
PASSWORD_COMPLEXITY_GROUPS = (
    ("Composition", (
        ("minimum_length", "Length", "length"),
        ("minimum_uppercase", "Uppercase", "int"),
        ("minimum_lowercase", "Lowercase", "int"),
        ("minimum_numeric", "Numeric", "int"),
        ("minimum_special", "Special", "int"),
        ("block_username_inclusion", "Blocks username", "bool"),
        ("block_repeated_characters", "Repeated chars", "unassessed_int"),
    )),
    ("Reuse", (
        ("new_differs_by_characters", "Differs by", "int"),
        ("history_count", "History", "int"),
    )),
    ("Expiry", (
        ("expiration_period", "Period", "days_never"),
        ("expiration_warning_period", "Warning", "int"),
    )),
    ("Password change", (
        ("post_expiration_admin_login_count", "Post-expiry logins", "int"),
        ("post_expiration_grace_period", "Grace period", "int"),
        ("change_on_first_login", "On first login", "unassessed_bool"),
        ("change_period_block", "Period block", "unassessed_int"),
    )),
)


def _fields_by_control(control_ids) -> dict[str, set[str]]:
    """{control_id: fields its baseline query reads}, taken from the query itself.

    DERIVED rather than written down, because a hand-kept map would be a second place where
    the relationship between a control and a column lives, and the two would drift the first
    time a threshold moved. It also means the page never restates a threshold: which cell a
    finding lights up comes from the query, and WHETHER it lights up comes from the finding.
    """
    mapping: dict[str, set[str]] = {}
    for control in Control.objects.filter(control_id__in=control_ids).prefetch_related(
            "queries"):
        fields: set[str] = set()
        for query in control.queries.all():
            canonical = query.canonical_query or {}
            for clause in canonical.get("clauses") or []:
                field = clause.get("field")
                if field:
                    fields.add(field)
        mapping[control.control_id] = fields
    return mapping


# --------------------------------------------------------------------------------------------
# Findings: the same tables the workbook ships, on screen
# --------------------------------------------------------------------------------------------

class FindingsSummaryView(TemplateView):
    """What the workbook opens on: how much, how bad, and where to look.

    Counted rather than built - `severity_counts` is one query per finding model, where
    building all twenty-two tables to total them would do the whole job of every page to draw
    one page.
    """

    template_name = "assessments/findings/summary.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        counts = artifact_domains.severity_counts()

        categories = []
        for category in config_nav.CATEGORIES:
            domains = []
            for domain in artifact_domains.DOMAINS:
                if findings_domain_category(domain) != category:
                    continue
                by_severity = counts[domain.slug]
                domains.append({
                    "slug": domain.slug,
                    "title": domain.title,
                    "description": domain.description,
                    "total": sum(by_severity.values()),
                    "cells": severity_cells(by_severity),
                })
            if domains:
                categories.append({
                    "label": category,
                    "domains": domains,
                    "total": sum(d["total"] for d in domains),
                })

        totals = defaultdict(int)
        for by_severity in counts.values():
            for severity, count in by_severity.items():
                totals[severity] += count

        context["environment"] = get_application_environment()
        context["categories"] = categories
        context["total"] = sum(totals.values())
        context["severities"] = severity_breakdown(totals)
        # The column headers, which are the severities themselves - so a domain's counts and
        # the heading above them cannot fall out of step.
        context["severity_headers"] = severity_cells({})
        context["run"] = AssessmentRun.objects.order_by("-pk").first()
        context["no_findings_run"] = (
            NO_FINDINGS_RUN if artifact_store.findings_run_of_record() is None else "")
        return context


#: Rows per findings page. Enough that most domains are one page; few enough that the largest
#: renders without the browser stalling.
FINDINGS_PAGE_SIZE = 500


class FindingsDomainView(TemplateView):
    """One domain's findings, as the workbook lays them out.

    The columns and the rows come from `build_findings_table`, which is the same table
    `write_sheet` draws - so this page and that tab agree by construction. It asks for every
    tested column, because a surface with room for provenance should show it even where the
    workbook's own tab has no space (Jason, 2026-09-25).
    """

    template_name = "assessments/findings/domain.html"

    def get_domain(self):
        domain = artifact_domains.DOMAIN_BY_SLUG.get(self.kwargs.get("slug", ""))
        if domain is None:
            raise Http404(f"no such findings domain: {self.kwargs.get('slug')!r}")
        return domain

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        domain = self.get_domain()
        context["domain"] = domain
        context["domains"] = artifact_domains.DOMAINS
        context["no_findings_run"] = (
            NO_FINDINGS_RUN if artifact_store.findings_run_of_record() is None else "")

        try:
            table = stored_findings_table(domain.spec, tested=ALL_TESTED_COLUMNS)
        except ArtifactBuildError as exc:
            # A guard refused - a control testing a field no column presents, or a row count
            # that does not match the findings. Saying so beats a 500 and beats a page that
            # quietly omits findings, which is the failure this whole surface exists to avoid.
            context["build_error"] = str(exc)
            return context

        control_column = table.headers.index("Control ID")
        severity_column = table.headers.index("Severity")
        controls_by_id = {c.control_id: c for c in table.controls}
        implicated = set(table.implicated)

        # Paged: the anti-spyware domain is 43,805 rows on production, and a page holding all
        # of them is slow in the browser whatever the server does. The counts above the table
        # still cover the whole domain.
        page_obj = Paginator(range(len(table.rows)), FINDINGS_PAGE_SIZE).get_page(
            self.request.GET.get("page"))
        rows = []
        for index in page_obj.object_list:
            row, meta = table.rows[index], table.row_meta[index]
            cells = []
            for column, value in enumerate(row):
                control = controls_by_id.get(value) if column == control_column else None
                cells.append({
                    "value": value,
                    "implicated": (index, column) in implicated,
                    "control_url": (reverse("assessment_control_detail",
                                            kwargs={"pk": control.pk}) if control else ""),
                    "severity_classes": (_SEVERITY_BADGE_CLASSES.get(meta["severity"], "")
                                         if column == severity_column else ""),
                })
            rows.append(cells)

        context["table"] = table
        context["rows"] = rows
        context["finding_count"] = len(table.rows)
        context["page_obj"] = page_obj
        context["page_range"] = pagination_range(page_obj)
        context["severities"] = severity_breakdown(table.by_severity)
        return context


#: What a browser is told an .xlsx is. The long one: the short `application/vnd.ms-excel`
#: names the pre-2007 format, and Excel warns that the file does not match its extension.
XLSX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
DOCX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

#: What to tell the browser a stored deliverable is, BY KIND. It was one constant until
#: 2026-11-05, when the third deliverable stopped being a spreadsheet: a .docx served as
#: `spreadsheetml.sheet` downloads with the right extension and the wrong type, and Excel is
#: what opens it on a machine that trusts the header over the suffix.
CONTENT_TYPES = {
    GeneratedArtifact.Kind.WORKBOOK: XLSX_CONTENT_TYPE,
    GeneratedArtifact.Kind.REMEDIATION: XLSX_CONTENT_TYPE,
    GeneratedArtifact.Kind.HEALTH_CHECK: DOCX_CONTENT_TYPE,
    GeneratedArtifact.Kind.BLOCKS: XLSX_CONTENT_TYPE,
}


#: The checkbox beside Build Health Check Document. Named in one place because the template's
#: `name=` and the view's `request.POST` lookup are the same string, and a typo in either would
#: silently build the shorter document for ever.


class WorkbookBuildView(View):
    """Start building the workbook in the background, then go to Downloads to collect it.

    It was built on the request until 2026-10-14 - 10.2s on the lab, with nothing on screen and
    a second click starting a second build, and slower on the VDI an engagement actually runs
    on. Jason, 2026-10-14: a background process, and a view listing the files to download.
    See `artifact_store` for why a build and a findings run refuse each other.

    SUBCLASSED BY KIND, 2026-11-05: the remediation workbook is a second deliverable built from
    the same findings, and every refusal above applies to it unchanged - a run mid-flight, a
    build already running, a collection in progress, no run at all. Only `kind` differs.
    """

    kind = GeneratedArtifact.Kind.WORKBOOK
    #: What the messages call it. One word rather than `get_kind_display()` so a refusal reads
    #: as a sentence - "A workbook is already being built", not "An Engineer-detail workbook is".
    noun = "workbook"
    #: And what its parts are called, for the refusal that explains the risk. A workbook's
    #: parts are its tabs and the document's are its sections, and the sentence names the thing
    #: the reader would open.
    parts = "tabs"

    def build_options(self, request) -> dict:
        """What the form on the downloads page asked for, beyond "build it".

        Nothing, for both workbooks: they have no content to decide about. Overridden by the
        health check document, whose Control Detail section is a checkbox.
        """
        return {}

    def post(self, request, *args, **kwargs):
        downloads_url = reverse("assessment_downloads")
        try:
            artifact_store.require_media_root()
        except ImproperlyConfigured as exc:
            messages.error(request, str(exc))
            return HttpResponseRedirect(downloads_url)
        if findings_run_in_progress() is not None:
            messages.error(
                request,
                f"A findings run is in progress. Build the {self.noun} once it finishes - "
                f"built now, its {self.parts} could come from two different runs.")
            return HttpResponseRedirect(downloads_url)
        if artifact_store.build_in_progress() is not None:
            messages.error(request, f"A {self.noun} is already being built.")
            return HttpResponseRedirect(downloads_url)
        if integration_work_in_progress():
            messages.error(
                request,
                f"A collection or normalization is running. Build the {self.noun} once it "
                f"finishes, and after running findings on what it collected.")
            return HttpResponseRedirect(downloads_url)
        # Without a run the deliverable would be every domain empty - a clean estate, on a
        # file sent to a client, about one nothing has assessed.
        if artifact_store.findings_run_of_record() is None:
            messages.error(request, NO_FINDINGS_RUN)
            return HttpResponseRedirect(downloads_url)

        # Opened HERE, not on the thread, so the page this redirects to already lists it.
        artifact = artifact_store.open_workbook_build(self.kind, **self.build_options(request))
        threading.Thread(
            target=artifact_store.build_workbook_in_background,
            args=(artifact.pk,),
            name=f"workbook-build-{artifact.pk}",
            daemon=True,
        ).start()
        messages.success(
            request,
            f"Building the {self.noun} in the background. It appears here when it is ready, "
            f"and you can browse away without stopping it.")
        return HttpResponseRedirect(downloads_url)


class RemediationWorkbookBuildView(WorkbookBuildView):
    """The remediation workbook, built the same way and refused under the same conditions.

    `build_in_progress()` covers both kinds, so the two cannot build at once - which is right
    rather than restrictive: each reads every stored table in turn, and a findings run landing
    between them would hand the later tabs a different run's findings.
    """

    kind = GeneratedArtifact.Kind.REMEDIATION
    noun = "remediation workbook"
    parts = "tabs"


class BlockWorkbookBuildView(WorkbookBuildView):
    """The document block workbook, built the same way and refused under the same conditions.

    THE FOURTH DELIVERABLE, 2026-11-18, and the third spreadsheet. It carries the same findings
    as the first one cut by control and severity rather than by settings domain, so a reader
    holding the health check document opens the tab whose number is the block they are on.
    `build_in_progress()` covers every kind, so this cannot run beside a build that would read
    the stored tables from under it.
    """

    kind = GeneratedArtifact.Kind.BLOCKS
    noun = "document block workbook"
    parts = "tabs"


class HealthCheckBuildView(WorkbookBuildView):
    """Optiv's PAN Health Check document, built the same way and refused under the same
    conditions.

    THE THIRD DELIVERABLE, 2026-11-05, and the first that is not a spreadsheet. Every refusal
    the workbook view makes applies to it for the same reasons - a findings run mid-flight would
    give its executive summary and its observation tables two different runs, and `artifacts.
    health_check.check_the_run_is_one_run` refuses that from the other side as well - so only
    `kind` and the word in the messages differ.
    """

    kind = GeneratedArtifact.Kind.HEALTH_CHECK
    noun = "health check document"
    parts = "sections"


class DownloadsView(TemplateView):
    """Every built deliverable, kept until somebody deletes it (Jason, 2026-10-14)."""

    template_name = "assessments/downloads.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        latest_run = (AssessmentRun.objects.filter(status=AssessmentRun.Status.COMPLETED)
                      .order_by("-pk").first())
        rows = []
        for artifact in GeneratedArtifact.objects.select_related("assessment_run"):
            rows.append({
                "artifact": artifact,
                # FLAGGED, not refused (Jason, 2026-10-14). A file from an older run, or from a
                # run a reseed has since discarded, is not what the findings pages now show -
                # which matters most when the file is about to be sent to a client.
                "stale": (artifact.status == GeneratedArtifact.Status.READY
                          and (artifact.assessment_run_id is None
                               or (latest_run is not None
                                   and artifact.assessment_run_id < latest_run.pk))),
            })
        context["rows"] = rows
        context["building"] = artifact_store.build_in_progress()
        return context


class ArtifactDownloadView(View):
    """The stored file, through Django rather than MEDIA_URL.

    These are client-sensitive. A media URL would serve them to anybody who can reach the
    server, and needs the host to configure file serving besides.
    """

    def get(self, request, pk, *args, **kwargs):
        artifact = get_object_or_404(
            GeneratedArtifact, pk=pk, status=GeneratedArtifact.Status.READY)
        if not artifact.file:
            raise Http404("this build has no file")
        try:
            handle = artifact.file.open("rb")
        except FileNotFoundError:
            raise Http404("the file for this build is no longer on disk")
        return FileResponse(handle, as_attachment=True, filename=artifact.filename,
                            content_type=CONTENT_TYPES[artifact.kind])


class ArtifactDeleteView(View):
    """Delete a build and its file. A build still running is refused: its thread would write
    the file after the row was gone, and nothing would list it."""

    def post(self, request, pk, *args, **kwargs):
        artifact = get_object_or_404(GeneratedArtifact, pk=pk)
        if artifact.status == GeneratedArtifact.Status.BUILDING:
            # Not "that workbook": since 2026-11-05 a build can be a document, and the row's
            # own display name says which without this sentence guessing.
            messages.error(request,
                           f"That {artifact.get_kind_display().lower()} is still being built.")
        else:
            artifact.delete()
            messages.success(request, f"Deleted {artifact.filename or 'the build'}.")
        return HttpResponseRedirect(reverse("assessment_downloads"))


class ArtifactBuildStatusView(View):
    """`{"building": <pk>}` while a build is running, `{"building": null}` when none is.

    What Downloads polls, for the reason `ControlRunFindingsStatusView` gives: a page that
    reloads itself on a timer stops for good the first time a reload is answered with an error.
    """

    def get(self, request, *args, **kwargs):
        artifact = artifact_store.build_in_progress()
        return JsonResponse({"building": artifact.pk if artifact is not None else None})


class RemediationIndexView(TemplateView):
    """Every security-rule control, as work rather than as findings.

    The findings surfaces answer what is wrong. This one answers where a change is made and what
    one change clears, which is a different question over the same findings - so a control's row
    here carries its finding count and its worst severity, and the page behind it carries one row
    per rule DEFINITION.
    """

    template_name = "assessments/remediation/index.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        # A GROUP'S CONTROLS ARE ONE ROW HERE. `remediation_index` states both shapes with
        # the same keys, so nothing below needs to know which it is drawing.
        rows = remediation.remediation_index()
        for row in rows:
            row["cells"] = severity_cells(row["by_severity"])
            row["url"] = reverse(row["url_name"], kwargs=row["url_arg"])

        # BY PAN-OS CATEGORY, exactly as `FindingsSummaryView` groups: the product's four
        # categories in the product's own order, a heading each, its rows beneath, and the same
        # severity grid read down the page. Two surfaces over the same findings should not need
        # two reading habits (Jason, 2026-11-04).
        #
        # EVERY category, including the ones with nothing on them. That is the configuration
        # explorer's rule for its category bar - "a reader can see what has not been built yet
        # as well as what has" - and it matters more here than there: this surface answers
        # "where do I make a change", and a silent omission would read as "there is nothing to
        # change in Network", which is not what it means.
        # THE CATEGORY TABS, and which one is open. A category is chosen by its slug in the
        # query string, so the four chips behave as the configuration explorer's do and the
        # unfiltered index stays reachable as `All` - the only view that totals the four
        # against each other.
        wanted = self.request.GET.get("category", "")
        active = next((name for name in config_nav.CATEGORIES
                       if config_nav.category_slug(name) == wanted), "")
        context["active_category"] = active
        context["tabs"] = [{
            "name": name,
            "count": sum(1 for row in rows if row["category"] == name),
            "href": f"?category={config_nav.category_slug(name)}",
            "is_active": name == active,
        } for name in config_nav.CATEGORIES]
        context["pages"] = len(rows)
        # THE DASHBOARD IS WHAT THE UNFILTERED VIEW IS NOW (Jason, 2026-11-04). `All` listed
        # every page of every category, which is a long table nobody reads end to end; the
        # four categories counted and graded is the question that view actually answers.
        if not active:
            dashboard = []
            for name in config_nav.CATEGORIES:
                held = [row for row in rows if row["category"] == name]
                by_severity = defaultdict(int)
                for row in held:
                    for severity, count in row["by_severity"].items():
                        by_severity[severity] += count
                dashboard.append({
                    "label": name,
                    "pages": len(held),
                    "findings": sum(row["findings"] for row in held),
                    "cells": severity_cells(by_severity),
                    "href": f"?category={config_nav.category_slug(name)}" if held else "",
                })
            context["dashboard"] = dashboard
            context["dashboard_total"] = {
                "pages": len(rows),
                "findings": sum(row["findings"] for row in rows),
                "cells": severity_cells({
                    severity: sum(row["by_severity"].get(severity, 0) for row in rows)
                    for severity in {s for row in rows for s in row["by_severity"]}}),
            }

        categories = []
        for name in config_nav.CATEGORIES:
            if active and name != active:
                continue
            held = [row for row in rows if row["category"] == name]
            # ORDERED BY THE PRODUCT'S OWN SCREEN, not headed by it. The heading rows were
            # tried and removed (Jason, 2026-11-04); the order they imposed is kept, so the
            # families of one screen still read together under the category tab.
            screens = [{"label": "", "controls": held,
                        "total": sum(row["findings"] for row in held)}]
            categories.append({
                "label": name,
                # THE CATEGORY HEADING IS THE TAB when one is open, so the row that repeats it
                # inside the table is dropped there and kept on `All`, where it is what tells
                # the four apart.
                "heading": "" if active else name,
                "screens": screens,
                "controls": held,
                "total": sum(row["findings"] for row in held),
            })

        context["categories"] = categories
        context["severity_headers"] = severity_cells({})
        context["environment"] = get_application_environment()
        context["no_findings_run"] = (
            NO_FINDINGS_RUN if artifact_store.findings_run_of_record() is None else "")
        return context


class RemediationGroupView(TemplateView):
    """Several controls over one object kind, folded to one row per object DEFINITION.

    The same table as a control's page and the same template - what differs is that a row can
    carry marked cells from several controls, so each one names the control that marked it.
    """

    template_name = "assessments/remediation/control.html"

    #: A GROUP MAY HAVE ITS OWN TEMPLATE, and the zone page has one: it is the first page built
    #: to the full list of questions a row owes a reader (2026-11-04), and the WHERE and REACH
    #: columns it needs are not the ones the ten policy pages draw. Separate rather than
    #: parameterised, deliberately - the two shapes are being compared on screen, and a shared
    #: template full of branches would make that comparison harder to read than two files.
    TEMPLATES_BY_SLUG = dict.fromkeys(
        # EVERY OBJECT PAGE TAKES ONE SHAPE. Antivirus went first as the pattern (Jason,
        # 2026-11-04) and the other nine followed: `Edit on`, `Authority`, `Location`. The
        # POSTURE families - a virtual system's rulebase, where the finding is that no rule
        # exists - do not fit this shape and are not listed here; they need their own.
        ("antivirus-profile", "anti-spyware-profile", "vulnerability-protection-profile",
         "url-filtering-profile", "decryption-profile", "file-blocking-profile",
         "dos-protection-profile", "custom-url-category", "decryption-rule", "security-rule",
         "zone", "interface", "aaa-server-profile", "authentication-profile",
         "administrator", "management-interface", "interface-management-profile",
         "globalprotect-portal", "password-complexity",
         "globalprotect-portal-authentication", "logging-and-reporting", "management-ssh",
         "ssl-tls-service-profile", "authentication-settings", "content-update-schedule",
         "globalprotect-coverage", "virtual-router", "dhcp-interface", "service-route", "certificate", "certificate-profile", "ssl-decryption-exclusion", "password-profile", "authentication-sequence", "login-banner", "management-tls", "ntp", "dns", "snmp", "system-identity", "master-key", "session-settings", "wildfire-settings", "iot-security", "installed-content", "licenses", "alarm-settings", "log-server-target", "forward-proxy-signing", "management-plane-addressing", "operational-mode", "user-id-agent", "user-id-discovery", "update-server",
         "high-availability", "panorama-settings",
         # Site-to-site VPN, 2026-11-04. Four objects, four pages, all Network.
         "ipsec-tunnel", "ike-gateway", "ike-crypto-profile", "ipsec-crypto-profile"),
        "assessments/remediation/zone.html")

    def get_template_names(self):
        slug = self.kwargs.get("slug", "")
        group = remediation.GROUP_BY_SLUG.get(slug)
        if group is not None and group.shape == "posture":
            return ["assessments/remediation/posture.html"]
        return [self.TEMPLATES_BY_SLUG.get(slug, self.template_name)]

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        group = remediation.GROUP_BY_SLUG.get(self.kwargs["slug"])
        if group is None:
            raise Http404(f"No remediation group {self.kwargs['slug']!r}")
        controls = remediation.group_controls(group)
        # STORED FOR THE RUN, folded only when the store misses - see `stored_group_rows`.
        rows = remediation.stored_group_rows(group)
        for row in rows:
            row["classes"] = _SEVERITY_BADGE_CLASSES.get(row["severity_value"], "")
            for line in row["control_lines"]:
                line["classes"] = _SEVERITY_BADGE_CLASSES.get(line["severity_value"], "")
        # PER CONTROL, NOT PER ROW. A row's badge is the WORST severity on it, so adding the
        # row's whole count there credits every finding to that severity: the antivirus group
        # read `2043 High / 3 Medium / 3 Low` when PAN-AVW-001 has 1,027 high findings and
        # PAN-AVW-002 1,019 medium ones on the same rows. Same mistake the row's own badge and
        # count made before they were split, and the strip has to be fixed with them or the
        # page disagrees with itself.
        by_severity = defaultdict(int)
        for row in rows:
            for counts in row["findings_by_control"].values():
                for severity, count in counts.items():
                    by_severity[severity] += count

        paginator = Paginator(rows, FINDINGS_PAGE_SIZE)
        page_obj = paginator.get_page(self.request.GET.get("page"))

        context["title"] = group.label
        # The object column is headed by the KIND of object the group is over, because
        # "Object" says nothing a reader of one group's page does not already know.
        context["object_heading"] = group.label
        # THE IDS, and on a single-control page its NAME as well: the Control ID and Control
        # name columns are drawn only where a row can carry several controls, so without this a
        # one-control page would state the id and never say what it asks.
        context["subtitle"] = " · ".join(control.control_id for control in controls)
        if len(controls) == 1:
            context["subtitle"] = f"{controls[0].control_id} · {controls[0].name}"
        context["shows_controls"] = len(controls) > 1
        context["rows"] = list(page_obj)
        context["page_obj"] = page_obj
        context["page_range"] = pagination_range(page_obj)
        context["headings"] = [cell["heading"] for cell in rows[0]["cells"]] if rows else []
        # A POSTURE PAGE LAYS ITS CONTROLS OUT AS COLUMNS. One cell per control per row, in the
        # header's order, so a virtual system's posture reads across and a control's reach down.
        if group.shape == "posture":
            context["control_headers"] = [
                {"control_id": control.control_id, "name": control.name}
                for control in controls]
            for row in rows:
                row["control_cells"] = [{
                    "count": sum(row["findings_by_control"].get(control.control_id, {}).values()),
                    "severity": Control.Severity(
                        row["severity_by_control"][control.control_id]).label
                    if control.control_id in row["severity_by_control"] else "",
                    "classes": _SEVERITY_BADGE_CLASSES.get(
                        row["severity_by_control"].get(control.control_id), ""),
                } for control in controls]
            context["column_count"] = len(context["headings"]) + len(controls) + 2
        context["findings"] = sum(row["findings"] for row in rows)
        context["definitions"] = len(rows)
        context["severities"] = severity_breakdown(by_severity)
        context["fold_is_complete"] = remediation.group_fold_is_complete(group, rows)
        # NOTHING WAS COLLECTED ABOUT WHERE ANY OF THESE DEFINITIONS CAME FROM, which is a fact
        # about the estate's collection rather than about the objects - every zone on the lab is
        # in this state - and a column of `not recorded` begs the question unless the page says
        # why. Computed rather than declared, so it disappears the moment provenance arrives.
        for row in rows:
            # Marked on the page: an edit made on the firewall to a definition held in a
            # template or a device group is overwritten at the next push.
            row["pushed"] = row["authority"] in remediation.PUSHED_AUTHORITIES
        context["authority_unrecorded"] = bool(rows) and all(
            row["authority"] == remediation.AUTHORITY_UNRECORDED for row in rows)
        context["environment"] = get_application_environment()
        context["no_findings_run"] = (
            NO_FINDINGS_RUN if artifact_store.findings_run_of_record() is None else "")
        return context


def findings_href_for(config_object) -> str:
    """Where a configuration object's findings are presented, or "" where nothing reports."""
    if not config_object.search_model:
        return ""
    domain = artifact_domains.domain_for_model(config_object.search_model)
    if domain is None:
        return ""
    return reverse("assessment_findings_domain", kwargs={"slug": domain.slug})


def findings_domain_category(domain) -> str:
    """The PAN-OS category a domain belongs to - the same answer the workbook's tab color uses."""
    spec = domain.spec
    # `spec.category` first, for a tab whose subject is not on the configuration rail - see
    # `DeviceSettingSheet.category`. The app and the workbook have to answer this the same
    # way or a domain sorts into one category in the rail and another on the tab strip.
    return spec.category or artifact_category_of(
        spec.subject_model(spec.kind_for(spec.control_types[0])))


def severity_breakdown(by_severity):
    """Counts worst-first, so a reader sees the worst thing before the tally."""
    return [{
        "value": value,
        "label": _SEVERITY_LABELS.get(value, value),
        "count": by_severity.get(value, 0),
        "classes": _SEVERITY_BADGE_CLASSES.get(value, ""),
        "swatch": _SEVERITY_SWATCH_CLASSES.get(value, ""),
    } for value in _SEVERITY_ORDER if by_severity.get(value)]


def severity_cells(by_severity):
    """Every severity, worst first, INCLUDING the ones at zero.

    The difference from `severity_breakdown`, which drops them: a breakdown is a sentence about
    one thing and a column is a place in a grid. The workbook's Summary tab settled this - "a
    column exists even where no sheet has a finding at that severity, and a zero is visible
    rather than a missing column" - and a page whose chips moved from row to row could not be
    read down, which is what made it worth changing.
    """
    cells = []
    for value in _SEVERITY_ORDER:
        label = _SEVERITY_LABELS.get(value, value)
        cells.append({
            "value": value,
            "label": label,
            "short": _SEVERITY_SHORT_LABELS.get(value, label),
            "count": by_severity.get(value, 0),
            "classes": _SEVERITY_BADGE_CLASSES.get(value, ""),
            "swatch": _SEVERITY_SWATCH_CLASSES.get(value, ""),
        })
    return cells



class ConfigurationObjectView(TemplateView):
    """One object in the configuration explorer, inside the PAN-OS-shaped frame.

    What lands here is the pair `/assessments/security-rules/` already has: a query built over
    this object's fields, and the objects that match it. That is a DIFFERENT surface from the
    findings tabs under Device Configuration, which present what the controls found - these
    pages are for asking a question and reading the answer, including trying out a control's
    query before it is a control. Both surfaces stay; each object links to the other.

    Every object routes here for now. The frame is being built before the views that fill it, so
    that the ORGANIZATION - which category an object is in, which rail group, in what order - is
    reviewable while it is still cheap to move things. A rail that is wrong after fifteen views
    are attached to it is fifteen rewrites; a rail that is wrong today is one tuple.

    The category and the object both come from the URL rather than from a class attribute,
    because there is one view and fifteen pages. When a real view replaces the placeholder for an
    object it takes the nav context from here rather than rebuilding it - `nav_context` is the
    part worth sharing, and it is a function so a ListView can use it too.
    """

    def config_object(self):
        category = config_nav.CATEGORY_BY_SLUG.get(self.kwargs.get("category", ""))
        if category is None:
            raise Http404(f"no such configuration category: {self.kwargs.get('category')!r}")
        obj = config_nav.CONFIG_OBJECTS_BY_KEY.get((category, self.kwargs.get("slug", "")))
        if obj is None:
            raise Http404(f"{category} has no object {self.kwargs.get('slug')!r}")
        return obj

    def get_template_names(self):
        return ["assessments/configuration_object_query.html"
                if self.config_object().search_model
                else "assessments/configuration_object_placeholder.html"]

    def post(self, request, *args, **kwargs):
        """Store the built query and redirect to it, rather than rendering the results here.

        A POST that renders leaves the browser on a page that cannot be reloaded, bookmarked or
        sent to anyone, and re-submits on back. The token in the URL is what makes a built query
        a thing you can pass around.
        """
        obj = self.config_object()
        if not obj.search_model:
            raise Http404("this object has no query view")
        here = reverse("assessment_configuration_object",
                       args=[config_nav.category_slug(obj.category), obj.slug])

        if "build_from_selection" in request.POST:
            return self.build_from_selection(request, obj, here)

        payload = (request.POST.get("search") or "").strip()
        if not payload:
            return HttpResponseRedirect(here)
        try:
            node = parse_search_payload(payload)
            compile_predicate(config_results.RESULTS[obj.slug].base_queryset().model, node)
        except SearchSyntaxError as exc:
            context = self.get_context_data(**kwargs)
            context.update({
                "search_error": str(exc),
                "search_payload": payload,
                "edit_search_open": True,
            })
            return self.render_to_response(context)
        state = ConfigurationSearchState.objects.create(
            model_label=obj.search_model,
            query_text=request.POST.get("q", ""),
            canonical_query=node,
        )
        return HttpResponseRedirect(f"{here}?search_state={state.token}")

    def build_from_selection(self, request, obj, here):
        """Turn the ticked rows into a query and open the builder on it.

        Refining ANDs a new group onto the query already applied, which is why the first press
        produces a group too: each press is one thought, and they stack rather than merge.
        """
        spec = config_results.RESULTS[obj.slug]
        pks = [pk for pk in request.POST.getlist("selected") if pk.isdigit()]
        applied = self.request.POST.get("search") or ""
        # WHERE AN UNTICKED PRESS GOES: back to the page as it was. A form with no `action`
        # posts to the current URL, so `request.GET` still holds what was naming the query -
        # `control_query`, `control` or `search_state`. Rebuilding this from `search_state`
        # alone sent a reader who pressed the button too early to a page with no query on it
        # at all (Jason, 2026-12-07).
        back = build_query_string_with(request, **({"search_state": request.POST["search_state"]}
                                                   if request.POST.get("search_state") else {}))
        if not pks:
            return HttpResponseRedirect(back)

        objects = list(spec.base_queryset().filter(pk__in=pks))
        fields = [spec.query_fields[c] for c in spec.columns if c in spec.query_fields]
        group = selection_module.selection_group(
            obj.search_model, objects, fields,
            resolved_addresses=bool(request.POST.get("resolved_addresses")))
        if group is None:
            # Nothing the selected rows agree on survived the compiler. Saying so beats
            # opening an empty builder, which reads as the button having done nothing.
            context = self.get_context_data()
            context["search_error"] = (
                "Those rows have no column values in common, so there is nothing to build a "
                "query from. Try a narrower selection.")
            return self.render_to_response(context)

        try:
            existing = parse_search_payload(applied) if applied else None
        except SearchSyntaxError:
            existing = None
        node = selection_module.combine(obj.search_model, existing, group)
        state = ConfigurationSearchState.objects.create(
            model_label=obj.search_model, canonical_query=node)
        return HttpResponseRedirect(f"{here}?search_state={state.token}&edit_search=1")

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        obj = self.config_object()
        context.update(configuration_nav_context(obj))
        if obj.search_model:
            context.update(self.query_context(obj))
        return context

    def apply_assessment_scope(self, spec, rows):
        """Hide the rows this engagement did not assess, and SAY what was hidden.

        Jason, 2026-12-11: *"Can you add the ability to filter the zone information so only
        in-scope enforcement points are displayed?"* The filter itself is one canonical query on
        the spec - see `ResultsSpec.assessment_scope`, which says why it is a query and not a
        queryset filter. What is here is the two cases where applying it blindly would be worse
        than not applying it at all.

        NOTHING IN SCOPE MEANS DO NOT FILTER. `artifacts.scope.scope_is_declared` distinguishes
        three states, and the middle one - points exist, none ticked - is an operator who has
        not chosen scope yet. The artifacts REFUSE to build there rather than ship an empty
        deliverable that reads as "we found nothing"; this page cannot refuse, and its empty
        state says "Nothing has been normalized yet", which would be a lie about a fully
        normalized estate. So the filter is skipped, and the page says it was skipped.

        AND THE READER CAN LIFT IT, through `?scope=all`. This page is where control queries are
        authored and previewed, and finding generation does not filter by scope - so an assessor
        checking why a control fired needs to be able to see the row it fired on even if that
        row is outside the engagement.

        THE COUNT IS TAKEN BY COMPARING, not by a second filter written here: `Zone` is an
        asserted model and `test_query_service_boundary` allows it to be narrowed only by the
        search service, so "how many did that hide" is the difference between two counts of the
        service's own answers.
        """
        if not spec.assessment_scope:
            return rows, {}
        # Lazily, the way the management commands import it: `artifacts` is the deliverable
        # builder and a page is not one of its callers.
        from assessments.artifacts import scope as assessment_scope_module

        if self.request.GET.get("scope") == "all":
            return rows, {"scope_filter_lifted": True,
                          "scope_in_scope_url": build_query_string_without(self.request, "scope")}
        if not assessment_scope_module.enforcement_points_in_scope().exists():
            return rows, {"scope_not_declared": True}
        narrowed = apply_search_node(rows, spec.assessment_scope)
        hidden = rows.count() - narrowed.count()
        return narrowed, {"scope_hidden_count": hidden,
                          "scope_all_url": build_query_string_with(self.request, scope="all")}

    def query_context(self, obj):
        spec = config_results.RESULTS[obj.slug]
        rows = spec.base_queryset()
        if spec.scope:
            # One kind of a shared model: the split is a query the search service applies,
            # not a filter written here. See ResultsSpec.scope.
            rows = apply_search_node(rows, spec.scope)
        rows, scope_context = self.apply_assessment_scope(spec, rows)
        total = rows.count()
        node = None
        error = ""
        prompt_text = ""
        writer_notes = ""

        token = self.request.GET.get("search_state", "")
        if token:
            try:
                state = ConfigurationSearchState.objects.get(token=token)
            except (ConfigurationSearchState.DoesNotExist, ValidationError, ValueError):
                error = "That query is no longer available. Build it again."
            else:
                # A token from ANOTHER object's page compiles against fields this model does
                # not have. Refusing it by name is the difference between an error and a page
                # that says "0 results" about a question it never asked.
                if state.model_label != obj.search_model:
                    error = (f"That query targets {state.model_label} and cannot be applied to "
                             f"{obj.label}.")
                else:
                    node = state.canonical_query
                    # A state that carries the WORDS that produced it came from the
                    # plain-language page, and the way back to them is this link. Keyed on the
                    # state rather than on the object, so nothing here needs to know which
                    # pages have a plain-language front end.
                    prompt_text = state.query_text
                    # What the AI query writer assumed, when the query came from it. On the
                    # row rather than in a flash message because `base.html` renders none -
                    # see the field's own comment on ConfigurationSearchState.
                    writer_notes = state.writer_notes

        control_query_id = self.request.GET.get("control_query")
        # WHICH CONTROL "SAVE QUERY" SHOULD LAND ON. Held apart from `control_preview`, which
        # means something else entirely - previewing a control evaluates ALL its queries and
        # scopes the rows. Arriving by `?control_query=<pk>` is not that; it is one query
        # applied to the page. But the control is known either way, and leaving it unknown made
        # the save form open with its dropdown unselected on a page that knew the answer.
        saved_query_control_pk = None
        if control_query_id and not error:
            try:
                saved = ControlQuery.objects.select_related("control").get(pk=int(control_query_id))
            except (ControlQuery.DoesNotExist, ValueError, TypeError):
                error = "Saved query could not be found."
            else:
                model = (saved.canonical_query or {}).get("model")
                if model != obj.search_model:
                    error = (f"{saved.control.control_id}'s query targets {model} and cannot be "
                             f"applied to {obj.label}.")
                else:
                    node = saved.canonical_query
                    saved_query_control_pk = saved.control_id

        if node is not None and not error:
            try:
                rows = apply_search_node(rows, node)
            except SearchSyntaxError as exc:
                error, node = str(exc), None

        # A whole CONTROL, which is a different question from a query and the one an assessor
        # actually asks: a finding is the union of a control's active queries, at the severity
        # the FIRST matching one sets. Previewing a single query cannot answer it - a control
        # whose severity comes from a calibration query previews at the wrong severity, or at
        # none - so this path evaluates the control the way finding generation does, through the
        # same function, rather than reimplementing the resolution rule here. That mattered more
        # from 2026-12-11: the rule now depends on the ORDER of a control's queries, which a
        # reimplementation would have to keep in step.
        control_preview = {}
        extra_cells = None
        control_id = self.request.GET.get("control")
        if control_id and not error:
            rows, extra_cells, control_preview, error = self.control_preview(obj, rows, control_id)

        # ONE pagination path for both modes. A page that renders every row is fine over forty
        # certificates and not over the lab's 878 security rules, and two paginators - one per
        # mode - is how the two drift apart.
        paginator = Paginator(rows, PAGE_SIZE)
        page_obj = paginator.get_page(self.request.GET.get("page"))
        page_rows = [
            tuple(spec.row(item)) + (extra_cells(item) if extra_cells else ())
            for item in page_obj.object_list
        ]
        # The pk beside the cells, so a row can be ticked and sent back. Kept ALONGSIDE `rows`
        # rather than folded into it: `rows` is a tuple of cells and several tests read it by
        # column index, which is the right shape for "what does this table say".
        selectable_rows = [{"pk": item.pk, "cells": cells}
                           for item, cells in zip(page_obj.object_list, page_rows)]

        context = {
            "search_model": obj.search_model,
            "search_state_token": token,
            # The builder's field list comes from the COMPILER's registry, so a field the
            # compiler cannot handle is never offered. The security rules builder hard-codes
            # both lists in its template and they are a second copy to keep in step.
            "field_operators": {
                name: sorted(ops)
                for name, ops in sorted(
                    search_registry.get_model_entry(obj.search_model)["field_operators"].items())
                # `spec.fields` scopes the dropdown where several rail items share a model.
                # Empty means the page IS the model and offers everything.
                if not spec.fields or name in spec.fields
            },
            # Which fields honour `include_any`. Only the semantic address fields do - every
            # other compiler carries the flag and ignores it - and the builder had no control
            # for it at all, so `source_address exactly any` was a query a person could build
            # and that could never match: the gate excludes exactly the members being asked
            # for. Derived from the operator set rather than listed, so a new semantic address
            # field arrives with the toggle already.
            "include_any_fields": sorted(
                name for name, ops in
                search_registry.get_model_entry(obj.search_model)["field_operators"].items()
                if set(ops) & ADDRESS_SEMANTIC_OPERATORS),
            "columns": spec.columns + (("Severity", "Matched query") if extra_cells else ()),
            "rows": page_rows,
            "selectable_rows": selectable_rows,
            #: Which columns can seed a query from a ticked row. Empty disables the button
            #: rather than offering one that would build nothing.
            "selection_fields": [spec.query_fields[c] for c in spec.columns
                                 if c in spec.query_fields],
            "selection_addresses": any(
                spec.query_fields.get(c) in selection_module.RESOLVED_ADDRESS_FIELDS
                for c in spec.columns),
            "total_count": total,
            "shown_count": paginator.count,
            "page_obj": page_obj,
            "page_range": pagination_range(page_obj),
            "pager_query": build_query_string_without(self.request, "page"),
            "search_query": node,
            "search_summary": describe_search_node(node),
            "search_payload": json.dumps(node) if node else "",
            # Filled in below from the previewed control, when there is one and no query of
            # the reader's own.
            "search_error": error,
            # EDIT PROMPT comes back with the words that produced this query. ASK AI is the
            # way in when there are none yet. Both carry `?model=`, which is what generalized
            # this from security rules to all 75 searchable objects on 2026-12-10: the page
            # used to be the retired security-rules URL with no model in it, so the button was
            # only ever correct on one page.
            "plain_language_edit_url": (
                f"{reverse('assessment_query_writer')}"
                f"?model={obj.search_model}&search_state={token}"
                if prompt_text else ""),
            # ASK AI CARRIES THE QUERY ON THE PAGE, when there is one. Without this it opened
            # on an empty box and wrote from nothing, so starting from a seeded query - which
            # is how a calibration begins - meant describing in prose conditions that were
            # already written down exactly. Jason asked for this on 2026-12-10.
            #
            # Which parameter depends on how the query got here, and both are the explorer's
            # own: `search_state` for one somebody built, `control_query` for a seeded one
            # opened from a control. A previewed CONTROL carries neither on purpose - it is
            # the union of several queries, each row graded by the first of them that matches
            # it, not a query to edit.
            "query_writer_url": (
                f"{reverse('assessment_query_writer')}?model={obj.search_model}"
                + (f"&search_state={token}" if token and node is not None else "")
                + (f"&control_query={control_query_id}"
                   if control_query_id and not token and node is not None else "")),
            "writer_notes": writer_notes,
            "edit_search_open": self.request.GET.get("edit_search") == "1",
            # OPENING THE BUILDER KEEPS WHATEVER NAMED THE QUERY ON SCREEN. Built from the
            # whole URL rather than from `search_state`, because `control_query` and `control`
            # name a query just as well and the hand-built href dropped both - see
            # `build_query_string_with`. `test_edit_search_can_preload_saved_control_query`
            # has always proved `?control_query=<pk>&edit_search=1` loads the builder; what
            # was missing was a link that goes there.
            # Either half of the calibration path answers this: the control being previewed,
            # or the control that owns the query the page is standing on. `control_preview` wins
            # where both are set, because that is the narrower statement of intent.
            "save_control_pk": (control_preview.get("control_preview") or {}).get("pk")
                               or saved_query_control_pk,
            "edit_search_url": build_query_string_with(self.request, edit_search="1"),
            "edit_search_close_url": build_query_string_without(self.request, "edit_search"),
            "clear_search_url": build_query_string_without(
                self.request, "search_state", "control_query", "control", "edit_search"),
        }
        # What the engagement's scope did to this page. `clear_search_url` above deliberately
        # does NOT drop `scope`: clearing a QUERY is not a reason to re-hide rows the reader
        # asked to see.
        context.update(scope_context)
        context.update(control_preview)
        if not context["search_payload"] and context.get("preview_baseline_payload"):
            context["search_payload"] = context["preview_baseline_payload"]
        return context

    def control_preview(self, obj, rows, control_id):
        """What this control WOULD report against the rows on this page.

        Returns (rows, extra_cells, context, error). `extra_cells` appends the two preview cells
        to each row the caller renders, so the body and the header grow together - a table that
        gains a column in one of them shifts every value after it, silently.
        """
        def unchanged(message=""):
            return rows, None, {}, message

        try:
            control = Control.objects.prefetch_related("queries").get(pk=int(control_id))
        except (Control.DoesNotExist, ValueError, TypeError):
            return unchanged("Control could not be found.")

        baseline = next((q for q in control.queries.all() if q.is_baseline), None)
        destination = config_results.object_for_canonical_query(
            baseline.canonical_query if baseline else None)
        if not control.target_model:
            # Every query would be skipped and the page would report nothing, which reads as
            # "this control finds no problem here" rather than "this control assesses nothing".
            return unchanged(f"{control.control_id} declares no assessment target, so it "
                             f"generates no findings and there is nothing to preview.")
        if control.target_model != obj.search_model:
            return unchanged(f"{control.control_id} targets {control.target_model} and cannot "
                             f"be applied to {obj.label}.")
        if destination is not None and destination.slug != obj.slug:
            # Same model, different page - the anti-spyware / vulnerability split. Scoped rows
            # would return nothing and read as "this control finds no problem here", which is
            # the most misleading answer available.
            return unchanged(f"{control.control_id} is about {destination.label} and cannot be "
                             f"applied to {obj.label}.")

        matched, active_queries, skipped, matched_by_object, severity_by_id = (
            evaluate_queryset_control_queries(rows, control, model_name=obj.search_model))

        def extra_cells(item):
            # One query name per line, like every other multi-value cell (Jason, 2026-09-27),
            # IN EVALUATION ORDER AND WITH THE WINNER NAMED. Under first-match the severity comes
            # from one of these queries and the others are merely also-matched, and nothing on
            # the page said which - so "why is this rule medium" had no answer you could see.
            matched = sorted(matched_by_object[item.pk], key=evaluation_order_key)
            winner = deciding_calibration(matched)
            return (severity_label(severity_by_id[item.pk]),
                    "\n".join(
                        f"{q.name} - sets the severity" if q is winner else q.name
                        for q in matched))

        note = ""
        if skipped:
            # Silence here would under-report and look like a clean result.
            note = (f"{skipped} of {len(active_queries)} active queries could not be applied to "
                    f"{obj.label} and were not counted.")
        return matched, extra_cells, {
            "control_preview": {
                # `pk` so "Save Query" can carry the control being previewed back to the
                # control-query form. That is the calibration path: open a control here, adjust
                # its query against real data, save it onto the same control.
                "pk": control.pk,
                "control_id": control.control_id,
                "name": control.name,
                "href": f"/assessments/controls/{control.pk}/",
                "query_count": len(active_queries),
                "note": note,
            },
            # What the builder opens on when this control is being previewed. Starting EMPTY
            # made calibration mean "rebuild the control's query from scratch before you can
            # adjust it", which is the opposite of what previewing it here is for. The save
            # action creates a NEW query rather than editing this one, so what an operator
            # writes from here is the calibration query, next to the baseline it started from.
            "preview_baseline_payload": (
                json.dumps(baseline.canonical_query) if baseline else ""),
            "search_summary": f"{control.control_id} - what this control would report here",
        }, ""


def configuration_nav_context(active):
    """The category bar and the rail, for whichever object is open.

    Derived from the URL's object rather than passed in per page, for the reason the device tab
    bar derives its active section: a hand-passed active marker is a second thing to keep in
    step, and it goes wrong silently.
    """
    def href(obj):
        return reverse("assessment_configuration_object",
                       args=[config_nav.category_slug(obj.category), obj.slug])

    return {
        "dashboard_is_active": False,
        "categories": [
            {
                "name": name,
                "count": len(config_nav.objects_in(name)),
                # An empty category has nothing to link to. It still renders, greyed, because
                # the point of showing the product's four categories is that a reader can see
                # what has not been built yet as well as what has.
                "href": href(config_nav.first_object(name)) if config_nav.first_object(name) else "",
                "is_active": name == active.category,
            }
            for name in config_nav.CATEGORIES
        ],
        "rail": [
            {
                "heading": heading,
                "objects": [
                    {
                        "label": obj.label,
                        "icon": obj.icon,
                        "href": href(obj),
                        "is_active": obj.slug == active.slug,
                    }
                    for obj in objects
                ],
            }
            for heading, objects in config_nav.groups_in(active.category)
        ],
        "config_object": {
            "label": active.label,
            "where": active.where,
            # Derived from the object's MODEL rather than named beside the rail: the findings
            # page for an object is whichever domain reports on it, and that answer already
            # exists in `artifacts.domains`.
            "findings_href": findings_href_for(active),
        },
    }


class ConfigurationIndexView(TemplateView):
    """`/assessments/configuration/` - what the explorer holds, rather than a redirect into it.

    This used to redirect to the landing object, on the reasoning that a category index would be
    "a fourth thing to design and would be passed through without being read". That holds for a
    category index - a page repeating the four links already in the bar above it. It does not
    hold for this page, which answers what no object page can: every object page sees one
    object, and all of these are comparisons - how much is normalized behind each object, which
    controls read it, which rail items no control reads yet, and which controls have nowhere to
    be previewed.

    The aggregation lives in `configuration_dashboard`; this view supplies the URL builder, so
    that module never reverses a URL or decides where an object lives.
    """

    template_name = "assessments/configuration_dashboard.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)

        def href(obj):
            return reverse("assessment_configuration_object",
                           args=[config_nav.category_slug(obj.category), obj.slug])

        context.update(configuration_dashboard.build(href))
        context["dashboard_is_active"] = True
        # The category bar, with nothing active: the dashboard sits above the categories rather
        # than inside one, and marking a category active here would claim otherwise.
        context["categories"] = [
            {
                "name": name,
                "count": len(config_nav.objects_in(name)),
                "href": href(config_nav.first_object(name)) if config_nav.first_object(name) else "",
                "is_active": False,
            }
            for name in config_nav.CATEGORIES
        ]
        return context
