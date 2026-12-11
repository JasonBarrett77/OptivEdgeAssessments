"""The configuration explorer's query pages: build a query, read what matches.

A different surface from the findings tabs. Those answer "what did the controls find"; these
answer "which objects look like this", which is also how a control's query gets tried out
before it is a control.
"""

from __future__ import annotations

import json
import re

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from assessments import configuration_navigation as config_nav
from assessments import configuration_results as config_results
from assessments.models import ConfigurationSearchState, Control, ControlQuery
from assessments.search.compiler import compile_predicate
from assessments.search.exceptions import SearchSyntaxError
from assessments.search.registry import MODEL_REGISTRY
from optivedge_integrations.integrations.models import (
    Appliance, ApplianceGroup, EnforcementPoint, InterfaceManagementProfile, ManagementStation,
    SecurityRule, SecurityRuleApplication, SecurityRuleFromZone, SecurityRuleService,
    SecurityRuleSourceAddressRef, SecurityRuleToZone, Snapshot)

MODEL = "integrations.InterfaceManagementProfile"


def data_headers(html):
    """The header cells, matching `data_cells`: the selection column is not data either."""
    head = re.search(r"<thead>(.*?)</thead>", html, re.S).group(1)
    headers = re.findall(r"<th[^>]*>(.*?)</th>", head, re.S)
    return [h for h in headers if "sr-only" not in h]


def data_cells(row_html):
    """A row's cells, without the selection checkbox the first column carries.

    The checkbox is a real column on the page - it is how a row gets ticked for the query
    builder - and it is not data, so every test that reads a row by position drops it here
    rather than each of them counting from one.
    """
    cells = re.findall(r"<td[^>]*>(.*?)</td>", row_html, re.S)
    return cells[1:] if 'name="selected"' in row_html else cells




def make_profile(station, group, hostname, name, bound):
    """The model is appliance-scoped and carries its station, group and source snapshot. Every
    one of those is NOT NULL, so a two-field create fails at the database rather than in a way
    that says what is missing."""
    appliance, _ = Appliance.objects.get_or_create(
        management_station=station, serial_number=f"S-{hostname}",
        defaults={"hostname": hostname, "appliance_group": group})
    snapshot = Snapshot.objects.create(
        management_station=station, appliance=appliance,
        source_type="show_merged_config", collected_at=timezone.now(), payload={})
    return InterfaceManagementProfile.objects.create(
        management_station=station, appliance=appliance, appliance_group=group,
        source_snapshot=snapshot, name=name,
        bound_interface_names=[f"ethernet1/{i + 1}" for i in range(bound)],
        bound_interface_count=bound)


class InterfaceManagementProfileQueryTests(TestCase):
    """The first object wired to the frame, and the smallest: four searchable fields."""

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.q")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-q",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        for hostname, name, bound in (("fw-a", "bound", 2), ("fw-a", "orphan", 0),
                                      ("fw-b", "orphan", 1)):
            make_profile(self.station, self.group, hostname, name, bound)
        self.url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])

    def _names(self, response):
        body = re.search(r"<tbody>(.*?)</tbody>", response.content.decode(), re.S)
        if body is None:
            return []
        return [data_cells(row)[1].strip()
                for row in re.findall(r"<tr>(.*?)</tr>", body.group(1), re.S)]

    def _apply(self, node):
        response = self.client.post(self.url, {"search": json.dumps(node)})
        self.assertEqual(response.status_code, 302, response.content[:400])
        return self.client.get(response.headers["Location"])

    def _clause(self, field, op, value, negated=False):
        return {"model": MODEL, "operator": "and",
                "clauses": [{"field": field, "op": op, "value": value, "negated": negated}]}

    def test_the_unqueried_page_lists_everything(self):
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(self._names(response)), 3)

    def test_a_query_filters_the_rows(self):
        self.assertEqual(self._names(self._apply(
            self._clause("binding_count", "eq", 0))), ["orphan"])

    def test_a_negated_clause_inverts_it(self):
        self.assertEqual(sorted(self._names(self._apply(
            self._clause("binding_count", "eq", 0, negated=True)))), ["bound", "orphan"])

    def test_a_group_combines_clauses(self):
        node = {"model": MODEL, "operator": "or", "clauses": [
            {"field": "hostname", "op": "eq", "value": "fw-b", "negated": False},
            {"field": "binding_count", "op": "gt", "value": 1, "negated": False}]}
        self.assertEqual(sorted(self._names(self._apply(node))), ["bound", "orphan"])

    def test_a_nested_group_carries_the_model_only_at_the_root(self):
        """The validator rejects a group with any key but `operator` and `clauses`, so a builder
        that stamped the model on every group could not submit a nested query at all - which is
        what the first one did. Caught by running the builder headlessly, not by a page test."""
        node = {"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "gte", "value": 0, "negated": False},
            {"operator": "or", "clauses": [
                {"field": "hostname", "op": "eq", "value": "fw-b", "negated": False},
                {"field": "binding_count", "op": "gt", "value": 1, "negated": False}]}]}
        self.assertEqual(sorted(self._names(self._apply(node))), ["bound", "orphan"])

        node["clauses"][1]["model"] = MODEL
        response = self.client.post(self.url, {"search": json.dumps(node)})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "must only contain")

    def test_the_query_survives_in_the_url_not_the_session(self):
        """The token is the point: a built query has to be reloadable, bookmarkable and
        pasteable to someone else. A POST that rendered its own results would be none of those."""
        response = self.client.post(self.url, {"search": json.dumps(
            self._clause("binding_count", "eq", 0))})
        token = ConfigurationSearchState.objects.get().token
        self.assertEqual(response.headers["Location"], f"{self.url}?search_state={token}")
        self.assertEqual(self._names(self.client.get(response.headers["Location"])), ["orphan"])

    def test_a_token_for_another_model_is_refused_by_name(self):
        """Not "0 results". A query built somewhere else compiles against fields this model does
        not have, and a page that answered a question it never asked would look like an answer."""
        state = ConfigurationSearchState.objects.create(
            model_label="integrations.SecurityRule", canonical_query={})
        response = self.client.get(f"{self.url}?search_state={state.token}")
        self.assertContains(response, "cannot be applied to")

    def test_an_unknown_token_says_so_and_still_renders(self):
        response = self.client.get(f"{self.url}?search_state=6f1c2e00-0000-4000-8000-000000000000")
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "no longer available")

    def test_a_bad_value_returns_to_the_builder_with_the_reason(self):
        response = self.client.post(self.url, {"search": json.dumps(
            self._clause("binding_count", "eq", "zero"))})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "must be an integer")
        self.assertContains(response, "query-builder-root")

    def test_the_builder_offers_the_compilers_own_fields(self):
        """Rendered from FIELD_OPERATOR_REGISTRY, not typed into the template. The security
        rules builder keeps a second copy of both lists and they can drift apart."""
        response = self.client.get(f"{self.url}?edit_search=1")
        offered = json.loads(re.search(r'id="query-fields"[^>]*>(.*?)</script>',
                                       response.content.decode(), re.S).group(1))
        self.assertEqual(set(offered), set(MODEL_REGISTRY[MODEL]["field_operators"]))
        for field, ops in offered.items():
            self.assertEqual(set(ops), set(MODEL_REGISTRY[MODEL]["field_operators"][field]))


class ResultsSpecTests(TestCase):
    def test_every_row_is_as_wide_as_its_columns(self):
        """The findings tabs have `test_device_tab_tables_are_square` for exactly this. A row
        one cell short shifts every column after it and nothing raises."""
        station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.r")
        group = ApplianceGroup.objects.create(
            management_station=station, name="g-r", group_type=ApplianceGroup.TYPE_STANDALONE)
        make_profile(station, group, "fw-r", "p", 0)
        for label, spec in config_results.RESULTS.items():
            for item in spec.base_queryset():
                self.assertEqual(len(spec.row(item)), len(spec.columns), label)

    def test_every_spec_is_keyed_on_the_model_it_queries(self):
        """The dict key picks the compiler and the spec supplies the rows. Keyed wrongly, a page
        would filter one model and list another - and every row would still be square."""
        by_slug = {o.slug: o for o in config_nav.CONFIG_OBJECTS}
        for slug, spec in config_results.RESULTS.items():
            label = by_slug[slug].search_model
            self.assertIs(spec.base_queryset().model, MODEL_REGISTRY[label]["model_class"], slug)
            self.assertTrue(spec.columns, slug)

    def test_every_wired_page_renders_and_names_its_object_when_empty(self):
        """With no rows there is no table to check, so this checks what IS on the page: that it
        renders at all, and that the empty state names the object rather than saying nothing."""
        for obj in config_nav.CONFIG_OBJECTS:
            if not obj.search_model:
                continue
            url = reverse("assessment_configuration_object",
                          args=[config_nav.category_slug(obj.category), obj.slug])
            response = self.client.get(url)
            self.assertEqual(response.status_code, 200, obj.slug)
            self.assertContains(response, obj.label)

    def test_a_query_the_builder_could_emit_applies_on_every_wired_object(self):
        """Every compiler, through the view, the way the builder actually posts.

        It used to send `hostname contains fw` to all of them, on the observation that every
        wired model had that field. Security rules do not: a rule is scoped by vsys, and its
        appliance is a column on the enforcement point rather than on the rule. So the clause is
        built from what each model OFFERS - the first `contains` field its own registry lists -
        which is also closer to what the builder does, since the builder renders that registry.
        """
        for obj in config_nav.CONFIG_OBJECTS:
            if not obj.search_model:
                continue
            operators = MODEL_REGISTRY[obj.search_model]["field_operators"]
            field = next((name for name in sorted(operators) if "contains" in operators[name]),
                         None)
            self.assertIsNotNone(field, f"{obj.slug} offers no `contains` field to query")
            url = reverse("assessment_configuration_object",
                          args=[config_nav.category_slug(obj.category), obj.slug])
            response = self.client.post(url, {"search": json.dumps({
                "model": obj.search_model, "operator": "and", "clauses": [
                    {"field": field, "op": "contains", "value": "fw",
                     "negated": False}]})})
            self.assertEqual(response.status_code, 302,
                             f"{obj.slug} / {field}: {response.content[:300]}")

    def test_no_field_is_offered_by_two_pages(self):
        """`fields` slices a SHARED model between pages, so a field in two slices is offered
        twice and means different things on each.

        This used to also assert that every searchable field is offered SOMEWHERE. That stopped
        being true on 2026-09-10: five clusters left `DeviceConfigurationProfile` for models of
        their own, the Management page went with them, and what remains on the aggregate -
        permitted-IP count, NTP, HA, hostname, time zone - is read by no completed control and
        so appears on no page. Demanding coverage would demand a page for objects the rule says
        should not have one.
        """
        offered = {}
        for slug, spec in config_results.RESULTS.items():
            for field in spec.fields:
                if field in ("hostname", "serial_number"):
                    continue
                offered.setdefault(field, []).append(slug)
        duplicated = {f: pages for f, pages in offered.items() if len(pages) > 1}
        self.assertEqual(duplicated, {}, f"offered by more than one page: {duplicated}")

    def test_every_object_with_a_search_model_has_a_results_spec(self):
        """Navigation gates the query view on `search_model`. A label with no spec behind it
        renders a table with no columns, which reads as "nothing matched", not "not built"."""
        for obj in config_nav.CONFIG_OBJECTS:
            if obj.search_model:
                self.assertIn(obj.slug, config_results.RESULTS, obj.slug)
                self.assertIn(obj.search_model, MODEL_REGISTRY, obj.slug)


class AdvertisedOperatorTests(TestCase):
    def test_every_compiler_can_serve_the_is_empty_it_advertises(self):
        """`is_empty` is the one text operator whose valid value is the EMPTY string, so a
        compiler that only checks for a non-empty one advertises it and can never serve it.

        Two did - `management_interface` and `interface_management_profile`, both of which took
        the operator set from `scalar_text` without taking its behavior. Invisible until the
        query builder started rendering the registry, because nothing had ever offered those
        operators to a person.
        """
        refused = []
        for label, entry in MODEL_REGISTRY.items():
            for field, ops in entry["field_operators"].items():
                if "is_empty" not in ops:
                    continue
                try:
                    entry["compiler"]({"field": field, "op": "is_empty", "value": "",
                                       "negated": False, "case_sensitive": False})
                except SearchSyntaxError as exc:
                    refused.append(f"{label}.{field}: {exc}")
        self.assertEqual(refused, [])


class ManagementTlsJoinTests(TestCase):
    """The binding reads its floor THROUGH the profile row, and one operator has to know it.

    `min_version is_empty` must match a binding with NO row, or PAN-MGT-010's fourth clause - a
    profile is bound and its floor is empty - stops reporting dangling bindings, the case it was
    written for. A plain lookup does not match a null join, and nothing would fail loudly.
    """

    def setUp(self):
        from optivedge_integrations.integrations.models import (
            ManagementTlsBinding, SslTlsServiceProfile)
        station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.join")
        group = ApplianceGroup.objects.create(
            management_station=station, name="g-join", group_type=ApplianceGroup.TYPE_STANDALONE)

        def binding(hostname, name, profile_min=None):
            appliance = Appliance.objects.create(
                management_station=station, appliance_group=group,
                serial_number=f"S-{hostname}", hostname=hostname)
            snapshot = Snapshot.objects.create(
                management_station=station, appliance=appliance,
                source_type="show_merged_config", collected_at=timezone.now(), payload={})
            common = {"management_station": station, "appliance": appliance,
                      "source_snapshot": snapshot}
            row = None
            if profile_min is not None:
                row = SslTlsServiceProfile.objects.create(
                    name=name, scope="shared", min_version=profile_min, **common)
            return ManagementTlsBinding.objects.create(
                profile_name=name,
                profile_scope="shared" if row else ("unresolved" if name else ""),
                ssl_tls_service_profile=row, **common)

        self.Binding = ManagementTlsBinding
        binding("fw-good", "hard", "tls1-2")
        binding("fw-silent", "bare", "")
        binding("fw-dangling", "missing")
        binding("fw-unbound", "")

    def _match(self, node):
        from assessments.search.compiler import apply_search_node
        rows = apply_search_node(self.Binding.objects.all(),
                                 {"model": "integrations.ManagementTlsBinding", **node})
        return sorted(rows.values_list("appliance__hostname", flat=True))

    def test_is_empty_on_a_joined_field_includes_the_missing_row(self):
        self.assertEqual(
            self._match({"operator": "and", "clauses": [
                {"field": "min_version", "op": "is_empty", "value": ""}]}),
            ["fw-dangling", "fw-silent", "fw-unbound"])

    def test_pan_mgt_010s_fourth_clause_catches_the_dangling_binding(self):
        """Bound, and no floor to read - silent profile and dangling name alike."""
        self.assertEqual(
            self._match({"operator": "and", "clauses": [
                {"field": "profile_name", "op": "is_empty", "value": "", "negated": True},
                {"field": "min_version", "op": "is_empty", "value": ""}]}),
            ["fw-dangling", "fw-silent"])

    def test_eq_on_a_joined_field_never_matches_a_missing_row(self):
        self.assertEqual(
            self._match({"operator": "and", "clauses": [
                {"field": "min_version", "op": "eq", "value": "tls1-2"}]}),
            ["fw-good"])


class ControlPreviewTests(TestCase):
    """Applying a whole CONTROL to an object page: what it would report, and at what severity.

    The page answered "which objects look like this" and stopped there, which is half of what it
    is for. A finding is the union of a control's active queries at the severity the worst
    matching one sets, so a single-query preview cannot show it - a control graded by a
    calibration query previews at the wrong severity, or at none - and the only page that could
    apply a whole control was the security rules one.

    Evaluated through `evaluate_queryset_control_queries`, the same function finding generation
    uses. A second implementation of the resolution rule here would be a second thing to be
    wrong - more so from 2026-12-11, when it became first-match and so began to depend on the
    ORDER of a control's queries.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.preview")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-preview",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        for hostname, name, bound in (("fw-a", "orphan", 0), ("fw-a", "lonely", 1),
                                      ("fw-a", "busy", 4)):
            make_profile(self.station, self.group, hostname, name, bound)
        self.url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])
        self.control = Control.objects.create(
            control_id="PAN-TEST-001", name="Profiles should be bound",
            control_type=Control.ControlType.INTERFACE_MANAGEMENT_PROFILE,
            description="Prototype.", default_severity=Control.Severity.MEDIUM)
        ControlQuery.objects.create(
            control=self.control, name="Baseline", is_baseline=True, is_active=True,
            canonical_query={"model": MODEL, "operator": "and", "clauses": [
                {"field": "binding_count", "op": "lt", "value": 2}]})

    def _preview(self, control=None):
        return self.client.get(f"{self.url}?control={(control or self.control).pk}")

    def _body_rows(self, response):
        body = re.search(r"<tbody>(.*?)</tbody>", response.content.decode(), re.S)
        return [data_cells(row)
                for row in re.findall(r"<tr>(.*?)</tr>", body.group(1), re.S)] if body else []

    def test_it_shows_the_rows_the_control_would_report_and_no_others(self):
        rows = self._body_rows(self._preview())
        self.assertEqual({cells[1].strip() for cells in rows}, {"orphan", "lonely"})

    def test_the_table_stays_square_when_the_preview_adds_columns(self):
        """The body grows two cells; the header has to grow the same two. A table that gains a
        column in one of them shifts every value after it, silently."""
        response = self._preview()
        html = response.content.decode()
        headers = data_headers(html)
        self.assertEqual(headers[-2:], ["Severity", "Matched query"])
        for cells in self._body_rows(response):
            self.assertEqual(len(cells), len(headers))

    def test_the_worst_matching_query_sets_the_severity(self):
        """The whole reason a control preview is not a query preview."""
        ControlQuery.objects.create(
            control=self.control, name="Unbound entirely", is_baseline=False, is_active=True,
            adjusted_severity=Control.Severity.CRITICAL,
            canonical_query={"model": MODEL, "operator": "and", "clauses": [
                {"field": "binding_count", "op": "eq", "value": 0}]})
        by_name = {cells[1].strip(): cells for cells in self._body_rows(self._preview())}
        self.assertEqual(by_name["orphan"][-2].strip(), "Critical")
        self.assertEqual(by_name["lonely"][-2].strip(), "Medium")
        self.assertIn("Unbound entirely", by_name["orphan"][-1])
        self.assertIn("Baseline", by_name["lonely"][-1])

    def test_it_names_the_control_rather_than_describing_a_query(self):
        html = self._preview().content.decode()
        self.assertIn("PAN-TEST-001", html)
        self.assertIn("what this control would report here", html)

    def test_a_control_for_another_object_is_refused_rather_than_answered_emptily(self):
        """Applied to the wrong page it would match nothing, and "nothing" reads as the control
        finding no problem - the most misleading answer available."""
        other = Control.objects.create(
            control_id="PAN-TEST-002", name="Elsewhere",
            control_type=Control.ControlType.NTP_SETTINGS,
            description="Prototype.", default_severity=Control.Severity.LOW)
        html = self._preview(other).content.decode()
        self.assertIn("cannot be applied to", html)
        self.assertIn("PAN-TEST-002", html)

    def test_a_control_with_no_declared_target_says_so(self):
        self.control.control_type = Control.ControlType.CONFIG
        self.control.save()
        self.assertIn("declares no assessment target", self._preview().content.decode())

    def test_queries_that_could_not_be_applied_are_counted_out_loud(self):
        """Silence here would under-report and look like a clean result.

        Written with `update()` because `ControlQuery.clean()` refuses a wrong-model query at
        creation - which is right, and is also why this state only ever arrives as STORED DRIFT:
        a control whose type was changed after its queries were written, or a seed that moved.
        `apply_controls_catalog` exists for the same class of staleness. The evaluator skips
        such a query silently, so the page has to not.
        """
        stale = ControlQuery.objects.create(
            control=self.control, name="Stale", is_baseline=False, is_active=True,
            adjusted_severity=Control.Severity.HIGH,
            canonical_query={"model": MODEL, "operator": "and", "clauses": [
                {"field": "binding_count", "op": "eq", "value": 0}]})
        ControlQuery.objects.filter(pk=stale.pk).update(
            canonical_query={"model": "integrations.NtpSettings", "operator": "and", "clauses": [
                {"field": "server_count", "op": "eq", "value": 0}]})
        html = self._preview().content.decode()
        self.assertIn("could not be applied", html)
        self.assertIn("1 of 2 active queries", html)

    def test_a_control_that_reports_nothing_says_which_control_and_over_how_many_rows(self):
        self.control.queries.update(canonical_query={
            "model": MODEL, "operator": "and",
            "clauses": [{"field": "name", "op": "eq", "value": "no-such-profile"}]})
        html = self._preview().content.decode()
        self.assertIn("PAN-TEST-001 reports nothing against 3", html)


class SecurityRulePageTests(TestCase):
    """Policies > Security - the last empty category filled, 2026-09-18.

    Rules are the first object here whose row count is a different order of magnitude: the lab
    holds 878 of them against a few dozen of anything else, which is why the page pages.
    """

    URL_ARGS = ["policies", "security"]

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.rules")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-rules",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        self.point = EnforcementPoint.objects.create(
            management_station=self.station, appliance_group=self.group,
            vsys_name="vsys1", vsys_display_name="vsys1")
        self.snapshot = Snapshot.objects.create(
            management_station=self.station, enforcement_point=self.point,
            source_type="test", collected_at=timezone.now())
        self.url = reverse("assessment_configuration_object", args=self.URL_ARGS)

    def _rule(self, name, *, order, services=("application-default",), action="allow",
              disabled=False, config_source=SecurityRule.SOURCE_LOCAL):
        rule = SecurityRule.objects.create(
            management_station=self.station, enforcement_point=self.point,
            source_snapshot=self.snapshot, config_source=config_source,
            effective_order=order, rule_position=order, name=name, action=action,
            disabled=disabled, rule_type="universal")
        for position, value in enumerate(services, start=1):
            SecurityRuleService.objects.create(
                security_rule=rule, value=value, prov="test", position=position)
        return rule

    #: The security rules page's own column order, from its second header row. `vsys` and the
    #: two address pairs are grouped there under a first header row; this frame has one header
    #: row, so the grouping moves into the labels and the ORDER is what has to match.
    RULES_PAGE_COLUMNS = (
        "Station", "Appliance", "vsys id", "vsys name", "Order", "Config Source", "Device Group",
        "Rule", "Source Zone", "Source Address", "Destination Zone", "Destination Address",
        "Application", "Service", "Action", "Log Start", "Log End", "Log Profile", "Profiles")

    def test_the_columns_are_the_security_rules_pages_columns(self):
        """Jason, 2026-09-18: this page "needs to look like /assessments/security-rules/ in
        terms of columns and values". Two tables over one object that disagree about what a rule
        looks like make a reader check which page they are on before reading a row."""
        self.assertEqual(config_results.RESULTS["security"].columns, self.RULES_PAGE_COLUMNS)

    def test_every_value_the_rules_page_shows_for_a_rule_this_page_shows_too(self):
        """The column names matching is half of it; the cells have to agree as well."""
        rule = self._rule("allow-any-any", order=1, services=("tcp-8443", "tcp-9443"))
        SecurityRuleFromZone.objects.create(
            security_rule=rule, value="untrust", prov="test", position=1)
        SecurityRuleToZone.objects.create(
            security_rule=rule, value="dmz", prov="test", position=1)
        SecurityRuleApplication.objects.create(
            security_rule=rule, value="web-browsing", prov="test", position=1)
        rule.log_setting = "default-forwarding"
        rule.save()

        here = self.client.get(self.url).content.decode()
        for value in ("allow-any-any", "untrust", "dmz", "web-browsing", "tcp-8443", "tcp-9443",
                      "default-forwarding", "vsys1", "allow"):
            self.assertIn(value, here, value)

    def test_each_address_cell_carries_the_side_s_breadth(self):
        """PAN-POL-002's audit step promises it: "The rule's own row carries the resolved host
        count for each side". In the address cell rather than a column of its own, because the
        member names and their size are one fact - a list of names says nothing about how much
        space it covers, and one name can be a /8."""
        rule = self._rule("sized", order=1)
        rule.source_num_hosts = 16_384
        rule.destination_num_hosts = 1
        rule.save()

        html = self.client.get(self.url).content.decode()

        self.assertIn("(16,384 addresses)", html)
        self.assertIn("(1 address)", html)

    def test_an_unmeasurable_side_reads_Unknown_and_never_zero(self):
        """Zero is the narrowest value there is, so printing it would make the rule nobody
        could measure read as the tightest rule on the page."""
        rule = self._rule("unsized", order=1)
        rule.source_num_hosts = None
        rule.destination_num_hosts = 256
        rule.save()

        html = self.client.get(self.url).content.decode()

        self.assertIn("(Unknown addresses)", html)
        self.assertNotIn("(0 addresses)", html)

    def test_the_breadth_did_not_add_a_column(self):
        """It is a line inside an existing cell, so the agreement with the rules page's column
        set - asserted above - still holds."""
        self.assertEqual(config_results.RESULTS["security"].columns, self.RULES_PAGE_COLUMNS)

    def test_a_multi_value_cell_renders_one_value_per_line(self):
        """Joined with commas, four zones and five addresses wrap into a paragraph. The rules
        page gives each member its own line and so does this one."""
        rule = self._rule("multi", order=1, services=("tcp-80", "tcp-443"))
        html = self.client.get(self.url).content.decode()
        self.assertIn("tcp-80<br>tcp-443", html)

    def test_an_empty_cell_reads_as_a_dash_the_way_the_rules_page_writes_it(self):
        """The two predefined defaults carry no service, and a blank cell there is
        indistinguishable from a column that failed to render."""
        self._rule("intrazone-default", order=9, services=(),
                   config_source=SecurityRule.SOURCE_DEFAULT)
        body = re.search(r"<tbody>(.*?)</tbody>",
                         self.client.get(self.url).content.decode(), re.S).group(1)
        self.assertIn(">-</td>", body.replace("\n", "").replace(" ", ""))

    def test_a_negated_address_list_says_so_rather_than_listing_what_it_excludes(self):
        """`negate-source` inverts the whole list - the rule matches everything EXCEPT these -
        so a cell showing the addresses without the marker states the opposite of the rule."""
        rule = self._rule("negated", order=1, services=("any",))
        rule.negate_source = True
        rule.save()
        # REGION is the one ref shape the model's check constraint lets stand alone - every
        # other kind, `any` included, requires its resolved object row. What this test is about
        # is the marker, not what the rule excludes.
        SecurityRuleSourceAddressRef.objects.create(
            security_rule=rule, raw_value="us-east", position=1,
            ref_type=SecurityRuleSourceAddressRef.RefType.REGION)
        self.assertIn("NOT", self.client.get(self.url).content.decode())

    def test_applying_pan_pol_004_shows_what_it_would_report_here(self):
        """The capability that made the move worth making: the standalone rules page could apply
        a whole control and the explorer could not, so moving rules in before that would have
        lost the one thing rules had."""
        from assessments.tests._seed import seed_control, seed_specs
        control = seed_control(seed_specs()["PAN-POL-004"])
        self._rule("allow-any-any", order=1, services=("any",))
        self._rule("tight", order=2, services=("application-default",))
        html = self.client.get(f"{self.url}?control={control.pk}").content.decode()
        body = re.search(r"<tbody>(.*?)</tbody>", html, re.S).group(1)
        self.assertIn("allow-any-any", body)
        self.assertNotIn("tight", body)
        self.assertIn("High", body)
        self.assertIn("PAN-POL-004", html)

    def test_the_page_pages_rather_than_rendering_every_rule(self):
        for index in range(105):
            self._rule(f"rule-{index:03d}", order=index + 1, services=("any",))
        first = self.client.get(self.url)
        self.assertEqual(first.context["page_obj"].paginator.count, 105)
        self.assertEqual(len(first.context["rows"]), 100)
        second = self.client.get(f"{self.url}?page=2")
        self.assertEqual(len(second.context["rows"]), 5)
        self.assertIn("rule-104", second.content.decode())

    def test_the_pager_carries_the_applied_control_with_it(self):
        """A page link that drops the query returns the reader to the unfiltered listing while
        still saying page 2."""
        from assessments.tests._seed import seed_control, seed_specs
        control = seed_control(seed_specs()["PAN-POL-004"])
        for index in range(105):
            self._rule(f"rule-{index:03d}", order=index + 1, services=("any",))
        html = self.client.get(f"{self.url}?control={control.pk}").content.decode()
        self.assertIn(f"control={control.pk}&amp;page=2", html)


class ConfigurationDashboardTests(TestCase):
    """`/assessments/configuration/` - what the explorer holds.

    Every number on it is a comparison an object page cannot make, and each is derived from the
    same places the pages themselves are: the rail, the results specs, and the destination
    resolver. A control counted against an object here is a control whose "view query results"
    link lands there - two implementations of that would disagree eventually, invisibly.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.dash")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-dash",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        self.url = reverse("assessment_configuration_index")

    def _profile_control(self):
        control = Control.objects.create(
            control_id="PAN-DASH-001", name="Profiles should be bound",
            control_type=Control.ControlType.INTERFACE_MANAGEMENT_PROFILE,
            description="Prototype.", default_severity=Control.Severity.MEDIUM)
        ControlQuery.objects.create(
            control=control, name="Baseline", is_baseline=True, is_active=True,
            canonical_query={"model": "integrations.InterfaceManagementProfile",
                             "operator": "and", "clauses": [
                                 {"field": "binding_count", "op": "eq", "value": 0}]})
        return control

    def test_it_renders_every_object_in_the_rail(self):
        html = self.client.get(self.url).content.decode()
        for obj in config_nav.CONFIG_OBJECTS:
            self.assertIn(obj.label, html, obj.slug)

    def test_a_control_is_counted_against_the_object_its_link_would_open(self):
        control = self._profile_control()
        response = self.client.get(self.url)
        summaries = {s.config_object.slug: s
                     for entry in response.context["categories_detail"]
                     for s in entry["objects"]}
        self.assertEqual([c.control_id for c in summaries["interface-mgmt"].controls],
                         ["PAN-DASH-001"])
        self.assertEqual(summaries["interface-mgmt"].query_count, 1)
        self.assertEqual(summaries["certificates"].controls, [])
        # and the link goes to that control's PREVIEW, which is the question being asked here
        self.assertIn(f"?control={control.pk}", response.content.decode())

    def test_rows_are_counted_after_the_pages_own_scope(self):
        """Anti-spyware and vulnerability protection share a model and split it with a scope
        query. Counting the model would report the same total on both rows."""
        make_profile(self.station, self.group, "fw-dash", "p1", 0)
        summaries = {s.config_object.slug: s
                     for entry in self.client.get(self.url).context["categories_detail"]
                     for s in entry["objects"]}
        self.assertEqual(summaries["interface-mgmt"].row_count, 1)
        self.assertEqual(summaries["anti-spyware"].row_count, 0)

    def test_an_object_no_control_reads_is_named(self):
        """The standing rule is that such an object comes out of the view until a control
        defines it, so the page showing the rail should show when that is not holding."""
        self._profile_control()
        response = self.client.get(self.url)
        listed = {s.config_object.slug for s in response.context["objects_without_controls"]}
        self.assertNotIn("interface-mgmt", listed)
        self.assertIn("certificates", listed)

    def test_a_control_with_nowhere_to_be_previewed_is_called_out(self):
        control = Control.objects.create(
            control_id="PAN-DASH-002", name="Zones",
            control_type=Control.ControlType.CONFIG,
            description="Prototype.", default_severity=Control.Severity.LOW)
        response = self.client.get(self.url)
        self.assertIn(control, list(response.context["unplaced_controls"]))
        self.assertIn("cannot be previewed anywhere", response.content.decode())

    def test_an_inactive_control_is_not_counted(self):
        control = self._profile_control()
        control.is_active = False
        control.save()
        summaries = {s.config_object.slug: s
                     for entry in self.client.get(self.url).context["categories_detail"]
                     for s in entry["objects"]}
        self.assertEqual(summaries["interface-mgmt"].controls, [])

    def test_a_built_query_can_be_found_again_from_here(self):
        """The token is the whole point of a parked query and also the whole problem: it existed
        in one address bar. These rows already exist; listing them costs nothing."""
        state = ConfigurationSearchState.objects.create(
            model_label="integrations.InterfaceManagementProfile",
            query_text="unbound profiles",
            canonical_query={"model": "integrations.InterfaceManagementProfile",
                             "operator": "and", "clauses": [
                                 {"field": "binding_count", "op": "eq", "value": 0}]})
        html = self.client.get(self.url).content.decode()
        self.assertIn("unbound profiles", html)
        self.assertIn(f"search_state={state.token}", html)

    def test_the_totals_add_up_to_what_the_table_shows(self):
        self._profile_control()
        make_profile(self.station, self.group, "fw-dash", "p1", 0)
        response = self.client.get(self.url)
        totals = dict(response.context["totals"])
        summaries = [s for entry in response.context["categories_detail"] for s in entry["objects"]]
        self.assertEqual(totals["Objects"], len(summaries))
        self.assertEqual(totals["Controls"], sum(s.control_count for s in summaries))
        self.assertEqual(totals["Active queries"], sum(s.query_count for s in summaries))
        self.assertEqual(totals["Rows normalized"], sum(s.row_count for s in summaries))


class DashboardChipTests(TestCase):
    """The Dashboard chip in the category bar.

    Rendered by the shared nav partial rather than added to `CATEGORIES`, because it is not a
    category: no objects, no rail, and every derivation over categories treats one as a set of
    objects. The tests are here rather than in `test_navigation` because what they guard is the
    bar's behavior on these pages - that the chip is reachable from every object page, and that
    exactly one thing in the bar reads as active at a time.
    """

    ACTIVE = 'bg-slate-800 text-white'

    def _bar(self, url):
        html = self.client.get(url).content.decode()
        bar = re.search(r'<div class="flex shrink-0 items-center gap-1 border-b(.*?)</div>',
                        html, re.S)
        self.assertIsNotNone(bar, url)
        return bar.group(1)

    def test_the_chip_leads_the_bar_on_the_dashboard_itself(self):
        """PAN-OS runs Dashboard, ACC, Monitor, Policies, Objects, Network, Device - Dashboard
        is leftmost there too, so the order is the vendor's rather than ours."""
        bar = self._bar(reverse("assessment_configuration_index"))
        self.assertLess(bar.index("Dashboard"), bar.index("Policies"))

    def test_it_is_reachable_from_every_object_page(self):
        index = reverse("assessment_configuration_index")
        for obj in config_nav.CONFIG_OBJECTS:
            url = reverse("assessment_configuration_object",
                          args=[config_nav.category_slug(obj.category), obj.slug])
            with self.subTest(obj.slug):
                self.assertIn(f'href="{index}"', self._bar(url))

    def test_exactly_one_chip_reads_as_active_on_each_page(self):
        """Two solid chips would claim the reader is in two places; none would claim nowhere."""
        bar = self._bar(reverse("assessment_configuration_index"))
        self.assertEqual(bar.count(self.ACTIVE), 1)
        self.assertLess(bar.index(self.ACTIVE), bar.index("Policies"))

        obj = config_nav.CONFIG_OBJECTS[0]
        bar = self._bar(reverse("assessment_configuration_object",
                                args=[config_nav.category_slug(obj.category), obj.slug]))
        self.assertEqual(bar.count(self.ACTIVE), 1)
        self.assertGreater(bar.index(self.ACTIVE), bar.index("Dashboard"))

    def test_the_chip_carries_no_count(self):
        """Every category chip shows how many objects it holds. Dashboard holds none, and `0`
        there would read as an empty category rather than as a page."""
        bar = self._bar(reverse("assessment_configuration_index"))
        dashboard_chip = bar[bar.index("Dashboard"):bar.index("Policies")]
        self.assertNotIn("text-[10px] font-normal", dashboard_chip)


class SaveQueryOntoAControlTests(TestCase):
    """The other half of discovery: a query that answered something here becomes a control's.

    Until 2026-09-25 this existed on ONE page. `load_from_search` - the POST that carries a
    built query into the control-query form - was offered only by
    `templates/assessments/security_rule_list.html`, so an operator could discover on any of
    the explorer's objects and could only keep the result if the object happened to be a
    security rule. The receiving view was always generic; nothing but a button was missing.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.save")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-save",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        for hostname, name, bound in (("fw-a", "orphan", 0), ("fw-a", "busy", 4)):
            make_profile(self.station, self.group, hostname, name, bound)
        self.url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])
        self.query = {"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "eq", "value": 0}]}
        self.control = Control.objects.create(
            control_id="PAN-TEST-002", name="Profiles should be bound",
            control_type=Control.ControlType.INTERFACE_MANAGEMENT_PROFILE,
            description="Prototype.", default_severity=Control.Severity.MEDIUM,
            target_model=MODEL)
        ControlQuery.objects.create(
            control=self.control, name="Baseline", is_baseline=True, is_active=True,
            canonical_query=self.query)

    def _applied(self):
        """The page with a query applied, which is where the action appears."""
        return self.client.post(self.url, {"search": json.dumps(self.query)}, follow=True)

    def test_the_action_is_offered_once_a_query_is_applied(self):
        html = self._applied().content.decode()

        self.assertIn(reverse("assessment_control_query_create"), html)
        self.assertIn("load_from_search", html)

    def test_an_unqueried_page_does_not_offer_it(self):
        """There is nothing to save, and a button that saves an empty query is a trap."""
        html = self.client.get(self.url).content.decode()

        self.assertNotIn("load_from_search", html)

    def test_the_builder_offers_it_too(self):
        """A query being edited can be saved without applying it first."""
        html = self.client.get(f"{self.url}?edit_search=1").content.decode()

        self.assertIn("load_from_search", html)

    def test_saving_carries_the_query_into_the_control_query_form(self):
        response = self.client.post(
            reverse("assessment_control_query_create"),
            {"search": json.dumps(self.query), "load_from_search": "1"})

        self.assertEqual(response.status_code, 200)
        loaded = response.context["form"].initial["canonical_query"]
        # Compared field by field: parsing fills each clause's defaults - `negated`,
        # `case_sensitive`, `include_any` - so what arrives is the same query, spelled in full.
        self.assertEqual(loaded["model"], MODEL)
        self.assertEqual(
            [(c["field"], c["op"], c["value"]) for c in loaded["clauses"]],
            [("binding_count", "eq", 0)])

    def test_previewing_a_control_carries_that_control_into_the_builder(self):
        """The calibration case: open a control on its object's page, adjust its query against
        real data, save it back onto the SAME control rather than picking it out of a list."""
        html = self.client.get(
            f"{self.url}?control={self.control.pk}&edit_search=1").content.decode()

        self.assertIn(f'name="control" value="{self.control.pk}"', html)

    def test_a_query_for_another_object_is_refused_rather_than_saved(self):
        """The risk the button adds: this action now exists on twenty-four object pages, so a
        query built on one of them can be aimed at a control of another type. The form restores
        the control's default and says why, rather than storing a query that can never match."""
        banner = Control.objects.create(
            control_id="PAN-TEST-003", name="Banner configured",
            control_type=Control.ControlType.LOGIN_BANNER, description="Prototype.",
            default_severity=Control.Severity.LOW, target_model="integrations.LoginBanner")

        response = self.client.post(
            reverse("assessment_control_query_create"),
            {"search": json.dumps(self.query), "load_from_search": "1", "control": banner.pk})

        self.assertEqual(response.status_code, 200)
        self.assertIn("targets integrations.InterfaceManagementProfile",
                      response.context["load_search_error"])
        self.assertNotEqual(response.context["form"].initial["canonical_query"], self.query)

    def test_the_saved_query_lands_on_the_control(self):
        """End to end: the form the action opens saves, and the operator arrives at the
        control that now carries the query."""
        response = self.client.post(reverse("assessment_control_query_create"), {
            "control": self.control.pk,
            "name": "Unbound entirely",
            "canonical_query": json.dumps(self.query),
            "adjusted_severity": Control.Severity.CRITICAL,
            "is_active": "on",
        })

        self.assertRedirects(
            response, reverse("assessment_control_detail", kwargs={"pk": self.control.pk}))
        saved = ControlQuery.objects.get(control=self.control, name="Unbound entirely")
        self.assertEqual(saved.canonical_query, self.query)

    def test_the_builder_opens_on_the_previewed_controls_baseline(self):
        """Calibration starts from what the control already asks, not from a blank builder.

        Opening it empty meant rebuilding the control's query by hand before any adjustment
        could be made, which is the opposite of what previewing the control here is for.
        """
        response = self.client.get(f"{self.url}?control={self.control.pk}&edit_search=1")

        payload = json.loads(response.context["search_payload"])
        self.assertEqual(payload["model"], MODEL)
        self.assertEqual(
            [(c["field"], c["op"], c["value"]) for c in payload["clauses"]],
            [("binding_count", "eq", 0)])

    def test_a_query_of_the_readers_own_wins_over_the_baseline(self):
        """Seeding is a starting point, never an override: what is on screen is what saves."""
        mine = {"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "gt", "value": 2}]}
        applied = self.client.post(self.url, {"search": json.dumps(mine)}, follow=True)
        token = applied.context["search_state_token"]

        response = self.client.get(
            f"{self.url}?search_state={token}&control={self.control.pk}&edit_search=1")

        payload = json.loads(response.context["search_payload"])
        self.assertEqual(
            [(c["field"], c["op"], c["value"]) for c in payload["clauses"]],
            [("binding_count", "gt", 2)])


class StartFromASavedQueryTests(TestCase):
    """Open a control's saved query here, then use it as the starting point for another one.

    THE ROUTE AN ASSESSOR TAKES TO CALIBRATE: the eye icon in a control's Related Queries table
    sends them to `?control_query=<pk>`, which applies that query to real rows; from there the
    next press should open the builder ON it. Jason, 2026-12-07: *"From here, clicking Edit
    query or refine from selected rows just starts a new, blank query. The goal is to start a
    new query using 6770 as the starting point in the query builder view."*

    The builder could always LOAD a saved query - `?control_query=<pk>&edit_search=1` has worked
    since the parameter existed - so what these pin is the LINK, which was hand-built from
    `search_state` alone and dropped the only parameter naming the query on screen.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.start")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-start",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        for hostname, name, bound in (("fw-a", "orphan", 0), ("fw-a", "busy", 4)):
            make_profile(self.station, self.group, hostname, name, bound)
        self.url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])
        self.query = {"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "eq", "value": 0}]}
        self.control = Control.objects.create(
            control_id="PAN-TEST-004", name="Profiles should be bound",
            control_type=Control.ControlType.INTERFACE_MANAGEMENT_PROFILE,
            description="Prototype.", default_severity=Control.Severity.MEDIUM,
            target_model=MODEL)
        self.baseline = ControlQuery.objects.create(
            control=self.control, name="Baseline", is_baseline=True, is_active=True,
            canonical_query=self.query)

    def test_the_builder_link_keeps_the_query_the_page_is_showing(self):
        """The defect itself: the href rendered as a bare `?edit_search=1`, so the press threw
        away the query it was standing on."""
        response = self.client.get(f"{self.url}?control_query={self.baseline.pk}")

        self.assertEqual(response.status_code, 200)
        link = response.context["edit_search_url"]
        self.assertIn(f"control_query={self.baseline.pk}", link)
        self.assertIn("edit_search=1", link)
        # Asserted on the RENDERED href as well, because the context value is no use to a
        # reader if the button stops reading it: `&` is escaped in an attribute.
        self.assertIn(f'href="{link.replace("&", "&amp;")}"', response.content.decode())

    def test_following_that_link_opens_the_builder_on_the_saved_query(self):
        """End to end, as a reader does it: land on the query, press the button, and the
        builder is holding the clauses rather than nothing."""
        link = self.client.get(
            f"{self.url}?control_query={self.baseline.pk}").context["edit_search_url"]

        response = self.client.get(link)

        self.assertTrue(response.context["edit_search_open"])
        payload = json.loads(response.context["search_payload"])
        self.assertEqual(
            [(c["field"], c["op"], c["value"]) for c in payload["clauses"]],
            [("binding_count", "eq", 0)])

    def test_a_previewed_control_is_kept_by_the_link_too(self):
        """`?control=<pk>` names a query the same way, and carries the control that the save
        action needs - so dropping it cost the control as well as the clauses."""
        response = self.client.get(f"{self.url}?control={self.control.pk}")

        self.assertIn(f"control={self.control.pk}", response.context["edit_search_url"])

    def test_the_page_number_is_not_carried_into_the_builder(self):
        """A parameter that opens a panel is not a reason to stay on page 4 of the rows."""
        response = self.client.get(f"{self.url}?control_query={self.baseline.pk}&page=1")

        self.assertNotIn("page=", response.context["edit_search_url"])

    def test_refining_with_nothing_ticked_returns_to_the_page_as_it_was(self):
        """The same loss by another door: `build_from_selection` rebuilt the way back from
        `search_state` alone, so an early press on a `?control_query=` page landed on a bare
        page with no query on it."""
        response = self.client.post(self.url, {
            "build_from_selection": "1",
            "search": json.dumps(self.query),
            "search_state": "",
        }, QUERY_STRING=f"control_query={self.baseline.pk}")

        self.assertEqual(response.status_code, 302)
        self.assertIn(f"control_query={self.baseline.pk}", response["Location"])


class BuildQueryFromSelectionTests(TestCase):
    """Tick rows, press the button, get a query those rows satisfy.

    Jason, 2026-09-26: "this is a convenience feature, not particularly intelligent... But
    having it all filled in is the time saver." So what is worth pinning is that the query it
    fills in is TRUE of the rows it came from, and that refining stacks rather than merges.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.sel")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-sel",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        self.bound = make_profile(self.station, self.group, "fw-a", "bound", 2)
        self.orphan_a = make_profile(self.station, self.group, "fw-a", "orphan", 0)
        self.orphan_b = make_profile(self.station, self.group, "fw-b", "orphan", 0)
        self.url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])

    def _build(self, objects, **extra):
        data = {"build_from_selection": "1", "selected": [str(o.pk) for o in objects]}
        data.update(extra)
        response = self.client.post(self.url, data)
        self.assertEqual(response.status_code, 302, response.content[:300])
        applied = self.client.get(response.headers["Location"])
        return applied, applied.context["search_query"]

    def test_one_row_fills_the_builder_with_that_row(self):
        _applied, node = self._build([self.orphan_a])

        clauses = node["clauses"][0]["clauses"] if "clauses" in node["clauses"][0] else node["clauses"]
        by_field = {c["field"]: c["value"] for c in clauses}
        self.assertEqual(by_field["name"], "orphan")
        self.assertEqual(by_field["binding_count"], 0)
        self.assertEqual(by_field["hostname"], "fw-a")

    def test_the_query_selects_the_rows_it_came_from(self):
        """The whole point, and the thing a reader/compiler disagreement would break."""
        applied, _node = self._build([self.orphan_a, self.orphan_b])
        shown = {row[1].strip() for row in
                 [data_cells(r) for r in re.findall(
                     r"<tr>(.*?)</tr>",
                     re.search(r"<tbody>(.*?)</tbody>", applied.content.decode(), re.S).group(1),
                     re.S)]}

        self.assertEqual(shown, {"orphan"})

    def test_only_what_the_rows_agree_on_is_asked(self):
        """Two orphans on different appliances: the name and the count are shared, the
        hostname is not, so the hostname is left out rather than turned into an OR."""
        _applied, node = self._build([self.orphan_a, self.orphan_b])
        fields = {c["field"] for c in node["clauses"]}

        self.assertEqual(fields, {"name", "binding_count"})

    def test_refining_adds_a_group_rather_than_merging(self):
        """Each press is one thought. Groups stack with AND; flattening them would ask for a
        row that is two things at once."""
        first = {"model": MODEL, "operator": "and",
                 "clauses": [{"field": "binding_count", "op": "eq", "value": 0}]}
        response = self.client.post(self.url, {
            "build_from_selection": "1",
            "selected": [str(self.orphan_a.pk)],
            "search": json.dumps(first),
        })
        node = self.client.get(response.headers["Location"]).context["search_query"]

        self.assertEqual(node["operator"], "and")
        self.assertEqual(len(node["clauses"]), 2)
        for group in node["clauses"]:
            self.assertIn("clauses", group, "each press is its own group")
            self.assertNotIn("model", group, "only the root carries the model")

    def test_a_selection_with_nothing_in_common_says_so(self):
        response = self.client.post(self.url, {
            "build_from_selection": "1",
            "selected": [str(self.bound.pk), str(self.orphan_b.pk)]})

        self.assertEqual(response.status_code, 200)
        self.assertIn("no column values in common", response.context["search_error"])

    def test_ticking_nothing_changes_nothing(self):
        response = self.client.post(self.url, {"build_from_selection": "1"})

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], self.url)

    def test_the_page_offers_the_checkbox_and_the_button(self):
        html = self.client.get(self.url).content.decode()

        self.assertIn('name="selected"', html)
        self.assertIn('name="build_from_selection"', html)

    def test_a_clause_the_compiler_disagrees_with_is_dropped(self):
        """Build by reader, verify by compiler. A field whose value cannot be expressed as a
        query it satisfies is left out rather than shipped, because a query that excludes the
        row it was read from is the one failure nobody would notice."""
        from assessments.configuration_selection import keep_clauses_that_hold

        good = {"field": "name", "op": "eq", "value": "orphan"}
        wrong = {"field": "name", "op": "eq", "value": "something-else"}

        kept = keep_clauses_that_hold(MODEL, [good, wrong], [self.orphan_a])

        self.assertEqual(kept, [good])


class SelectionFieldMappingTests(TestCase):
    """`query_fields` maps a column to a field, and both halves can be wrong quietly.

    A field that is not QUERYABLE would raise when the built query compiled. A field that is
    not READABLE produces no clause at all, which looks exactly like a field the selected rows
    disagreed on - that is how `binding_count` and `configured_hostname` were both mapped to
    names the model does not carry and nothing said so.
    """

    def test_every_query_page_can_seed_a_query_from_a_row(self):
        """All twenty-four as of 2026-09-27. A page with no mapping shows no checkboxes, which
        is correct only if every one of its columns really is a composite - so a new page has
        to answer this question rather than quietly ship without the button."""
        without = [slug for slug, spec in config_results.RESULTS.items()
                   if not spec.query_fields]

        self.assertEqual(without, [])

    def test_every_mapped_column_exists_on_its_page(self):
        for slug, spec in config_results.RESULTS.items():
            for column in spec.query_fields:
                with self.subTest(f"{slug}.{column}"):
                    self.assertIn(column, spec.columns)

    def test_every_mapped_field_is_queryable(self):
        for slug, spec in config_results.RESULTS.items():
            if not spec.query_fields:
                continue
            label = spec.base_queryset().model._meta.label
            available = set(MODEL_REGISTRY[label]["field_operators"])
            for column, field in spec.query_fields.items():
                with self.subTest(f"{slug}.{column}"):
                    self.assertIn(field, available)

    def test_every_mapped_field_can_be_read_off_an_object(self):
        from assessments.configuration_selection import (
            MEMBER_RELATIONS, read_value, _MISSING)

        for slug, spec in config_results.RESULTS.items():
            if not spec.query_fields:
                continue
            sample = spec.base_queryset().first()
            if sample is None:
                continue
            for column, field in spec.query_fields.items():
                if field in MEMBER_RELATIONS:
                    continue
                with self.subTest(f"{slug}.{column}"):
                    # Read from a real object rather than checked against a list of names: a
                    # path can be right in the map and wrong on the model, and only reading it
                    # tells the difference.
                    self.assertIsNot(
                        read_value(sample, field), _MISSING,
                        f"{field} is queryable but cannot be read off {slug}; add a path to "
                        f"FIELD_PATHS or MODEL_FIELD_PATHS in configuration_selection")


class IncludeAnyTests(TestCase):
    """`any` is opt-in on the semantic address fields, and forgetting it matches nothing.

    `supported_member_query` excludes `is_any` members unless a clause asks for them, which is
    right for a query about 10.0.0.0/8 - `any` members would swamp it - and self-defeating for
    a query about `any` itself: the gate excludes exactly the members being asked for.

    Jason, 2026-09-27, on a query built from one selected rule: "when I click Apply Query
    without changing any of the criteria, it shows only 'No Security matches this query'." The
    build was right and the re-apply was not, because the builder's `serialise` rebuilt each
    clause from field/op/value/negated and dropped the flag on the way out.
    """

    def test_a_clause_for_any_opts_in(self):
        from assessments.configuration_selection import clause

        self.assertTrue(clause("source_address", "includes", "any")["include_any"])
        self.assertTrue(clause("source_address", "includes", "ANY")["include_any"])
        self.assertFalse(clause("source_address", "includes", "10.0.0.0/8")["include_any"])

    def test_the_builder_carries_the_flag_back_out(self):
        """A proxy for the JS: `serialise` builds a fresh clause object, so a key it does not
        name is lost the moment the query is re-applied. Asserted on the template because that
        is where the round trip lives; the behavior itself was checked against the lab."""
        from pathlib import Path

        import assessments

        template = (Path(assessments.__file__).parent / "templates" / "assessments"
                    / "configuration_object_query.html").read_text(encoding="utf-8")

        self.assertIn("if (node.include_any) { clause.include_any = true; }", template)

    def test_the_builder_offers_the_toggle_only_where_it_means_something(self):
        """Every compiler but the semantic address one carries `include_any` and ignores it, so
        a toggle on those fields would promise a behavior they do not have."""
        response = self.client.get(
            reverse("assessment_configuration_object", args=["policies", "security"]))
        offered = set(response.context["include_any_fields"])

        self.assertEqual(offered, {"source_address", "destination_address"})

    def test_no_toggle_on_a_page_with_no_address_fields(self):
        response = self.client.get(
            reverse("assessment_configuration_object", args=["device", "ntp"]))

        self.assertEqual(response.context["include_any_fields"], [])

    def test_a_query_carrying_the_flag_survives_the_server_round_trip(self):
        """Build a query, park it, load it back: the flag has to be in what the builder is
        handed, or the JS has nothing to preserve."""
        node = {"model": MODEL, "operator": "and", "clauses": [
            {"field": "name", "op": "eq", "value": "x", "include_any": True}]}
        url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])

        response = self.client.post(url, {"search": json.dumps(node)})
        loaded = self.client.get(response.headers["Location"])

        self.assertTrue(loaded.context["search_query"]["clauses"][0]["include_any"])
        self.assertIn("include_any", loaded.context["search_payload"])


class PastedQueryJsonTests(TestCase):
    """JSON goes INTO the builder now, not just out of it - and is checked on the way to the row.

    Jason, 2026-12-07: *"some of the queries can get complicated, and I plan to use an AI
    session to write queries. It would be advantageous if I had the ability to edit the query
    json directly, so I can copy/paste between the chat session and the query editor."* The
    panel existed and was `readonly`, so the copy worked one way.

    THE FORM WAS THE RISK, NOT THE TEXTAREA. `canonical_query` is a JSONField, so Django turns
    pasted text into a dict before `clean_canonical_query` runs, and the `isinstance(value,
    dict)` branch returned it UNTOUCHED - no field name checked, no operator checked, no model
    checked - while the string branch went through `parse_search_payload`, which validates. The
    path an operator actually uses was the unvalidated one. Measured 2026-12-09 by POSTing to
    the form: a made-up field, a made-up operator, an empty clause list and a nested group
    carrying its own `model` key all saved clean, and a query saved that way contributes
    nothing to a run while looking accepted - the run reports only HOW MANY queries failed to
    compile, never which.
    """

    def setUp(self):
        self.control = Control.objects.create(
            control_id="PAN-TEST-010", name="Profiles should be bound",
            control_type=Control.ControlType.INTERFACE_MANAGEMENT_PROFILE,
            description="Prototype.", default_severity=Control.Severity.MEDIUM,
            target_model=MODEL)
        self.url = reverse("assessment_control_query_create")

    def _post(self, query, **overrides):
        payload = {
            "control": self.control.pk,
            "name": "Pasted",
            "short_description": "From a chat session.",
            "canonical_query": json.dumps(query),
            "is_active": "on",
        }
        payload.update(overrides)
        return self.client.post(self.url, payload)

    def _form_errors(self, response):
        form = response.context["form"]
        return [str(e) for errors in form.errors.values() for e in errors]

    def test_a_well_formed_pasted_query_still_saves(self):
        """The control case. Without it every assertion below could pass on a form that
        refuses everything."""
        response = self._post({"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "eq", "value": 0}]})

        self.assertEqual(response.status_code, 302)
        saved = ControlQuery.objects.get(name="Pasted")
        self.assertEqual(saved.canonical_query["clauses"][0]["field"], "binding_count")

    def test_a_field_the_model_does_not_have_is_refused(self):
        """The one that matters most for an AI-written query: a plausible-looking field name
        that this model has never had. It used to save clean and match nothing."""
        response = self._post({"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_kount", "op": "eq", "value": 0}]})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())
        self.assertTrue(any("binding_kount" in e for e in self._form_errors(response)),
                        self._form_errors(response))

    def test_an_operator_the_field_does_not_offer_is_refused(self):
        response = self._post({"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "sorta_like", "value": 0}]})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())
        self.assertTrue(any("sorta_like" in e for e in self._form_errors(response)),
                        self._form_errors(response))

    def test_a_nested_group_carrying_its_own_model_is_refused(self):
        """`model` belongs to the root only, and a nested one is the single easiest mistake to
        make when writing this JSON by hand or by prompt."""
        response = self._post({"model": MODEL, "operator": "and", "clauses": [
            {"model": MODEL, "operator": "or", "clauses": [
                {"field": "binding_count", "op": "eq", "value": 0}]}]})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())

    def test_an_unsupported_clause_key_is_refused(self):
        response = self._post({"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "eq", "value": 0, "comment": "why"}]})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())
        self.assertTrue(any("comment" in e for e in self._form_errors(response)),
                        self._form_errors(response))

    def test_the_payload_is_stored_exactly_as_it_arrived(self):
        """VALIDATED FOR THE SIDE EFFECT, NOT FOR ITS RETURN VALUE.
        `validate_search_payload` hands back a normalized copy spelling out `negated`,
        `case_sensitive` and `include_any` on every clause, and storing that copy would be
        wrong: `controls_catalog/drift.py` hashes `canonical_query` raw through
        `json.dumps(..., sort_keys=True)`, and the shipped catalogue stores clauses compactly -
        so a query saved verbosely here would hash differently from the identical query in
        `seed.json` and report drift that does not exist."""
        given = {"model": MODEL, "operator": "and", "clauses": [
            {"field": "binding_count", "op": "eq", "value": 0}]}
        self._post(given)

        self.assertEqual(ControlQuery.objects.get(name="Pasted").canonical_query, given)

    def test_a_clause_less_query_is_refused(self):
        """P646a, Jason 2026-12-10. The compiler reads an empty `and` group as NO CONSTRAINT, so
        this query matches every object of its model and makes each one a finding at the
        control's severity - the cheapest route to a page of false findings, which `rules.md`
        ranks as the worst outcome here. It was allowed for one release only because the create
        form opened on exactly this state; the default now carries a starter clause instead."""
        response = self._post({"model": MODEL, "operator": "and", "clauses": []})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())

    def test_the_create_forms_own_default_can_be_saved(self):
        """THE REASON THE RULE ABOVE COULD NOT BE TURNED ON BEFORE. Refusing a clause-less query
        is only safe if what the form OPENS with is not one - otherwise a new query cannot be
        saved before its first clause exists. Asserted against the real producer rather than a
        copy of its output, so the two cannot drift apart."""
        from assessments.views import _default_query_for_control

        response = self._post(_default_query_for_control(self.control))

        self.assertEqual(response.status_code, 302)
        clauses = ControlQuery.objects.get(name="Pasted").canonical_query["clauses"]
        self.assertEqual(len(clauses), 1)
        self.assertEqual(clauses[0]["value"], "")

    def test_the_starter_clause_is_the_same_one_the_visual_builder_makes(self):
        """Both surfaces must agree, or the Python default would be refused by the JS builder
        or vice versa. The builder's `newClause()` takes the model's FIRST declared field and
        that field's first operator with an empty value; this is that, with `sorted` standing
        in for the JSON array order the browser is handed."""
        from assessments.control_queries import starter_clause
        from assessments.search.registry import get_model_entry

        field_operators = get_model_entry(MODEL)["field_operators"]
        expected_field = next(iter(field_operators))

        clause = starter_clause(MODEL)

        self.assertEqual(clause["field"], expected_field)
        self.assertEqual(clause["op"], sorted(field_operators[expected_field])[0])
        self.assertEqual(clause["value"], "")
        self.assertIs(clause["negated"], False)

    def test_the_starter_operator_does_not_move_between_processes(self):
        """`field_operators` maps a field to a SET, and set iteration order over strings varies
        per process under hash randomization - measured 2026-12-10, three runs of the same
        expression gave `startswith`, `startswith`, `gt`. Picked by iteration order, the default
        query for a new control would differ by server process."""
        from assessments.control_queries import starter_clause

        self.assertEqual(starter_clause(MODEL), starter_clause(MODEL))
        self.assertEqual(
            [starter_clause(m)["op"] for m in (MODEL, MODEL, MODEL)],
            [starter_clause(MODEL)["op"]] * 3)

    def test_no_models_default_can_quietly_match_anything(self):
        """WHAT MAKES A STARTER CLAUSE SAFER AND NOT MERELY DIFFERENT, across all 75 models.

        The empty value is refused by the compiler - "value must not be empty" for a text
        field, "must be an integer" for a numeric one - so a default query that reaches a run
        contributes NOTHING and is counted in that run's failed-to-compile tally, rather than
        matching every row in silence the way the clause-less version did.

        Walked over the whole registry rather than one model, because the starter operator is
        the field's lowest-sorted one and a field whose operators begin with something that
        ACCEPTS an empty value would compile and then silently filter. `is_empty` is exactly
        such an operator and six shipped queries use it legitimately; none is a model's first
        field's first operator today, and this test is what notices if that changes.
        """
        from assessments.control_queries import default_search_query_for_model
        from assessments.search.registry import MODEL_REGISTRY

        compiling = []
        for model_name, entry in MODEL_REGISTRY.items():
            query = default_search_query_for_model(model_name)
            try:
                compile_predicate(entry["model_class"], query)
            except SearchSyntaxError:
                continue
            compiling.append((model_name, query["clauses"][0]))

        self.assertEqual(
            compiling, [],
            "a model's opening query compiles, so pressing Save on an untouched new query "
            "would store something that silently filters rows nobody asked about")

    def test_a_nested_empty_group_is_refused(self):
        """The same reason as the root case, one level down: a group constraining nothing."""
        response = self._post({"model": MODEL, "operator": "and", "clauses": [
            {"operator": "or", "clauses": []}]})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())

    def test_a_query_naming_a_model_nobody_has_heard_of_is_refused(self):
        response = self._post({"model": "integrations.NotAThing", "operator": "and", "clauses": [
            {"field": "binding_count", "op": "eq", "value": 0}]})

        self.assertEqual(response.status_code, 200)
        self.assertFalse(ControlQuery.objects.filter(name="Pasted").exists())

    def test_case_sensitive_survives_the_save(self):
        """The third optional clause key, and the only one the visual builder has no control
        for - so it was dropped on every round trip through `serialise`. Nothing shipped uses
        it, which is why this was latent rather than live, but a pasted query that sets it
        would have lost it between the paste and the row."""
        self._post({"model": MODEL, "operator": "and", "clauses": [
            {"field": "name", "op": "contains", "value": "Mgmt", "case_sensitive": True}]})

        clause = ControlQuery.objects.get(name="Pasted").canonical_query["clauses"][0]
        self.assertEqual(clause["case_sensitive"], True)

    def test_the_json_panel_is_editable(self):
        """The textarea itself. It carried `readonly`, which is what made the paste impossible,
        and a reader cannot tell from the context that the attribute is gone."""
        station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.paste")
        group = ApplianceGroup.objects.create(
            management_station=station, name="g-paste",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        make_profile(station, group, "fw-p", "p1", 0)
        url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])

        body = self.client.get(f"{url}?edit_search=1").content.decode()

        panel = re.search(r'<textarea\s+id="query-json-preview".*?>', body, re.S)
        self.assertIsNotNone(panel, "the JSON panel is not on the page")
        self.assertNotIn("readonly", panel.group(0))


class SaveLandsOnTheControlTests(TestCase):
    """Which control "Save Query" opens with selected, on both halves of the calibration path.

    The hidden `control` field is what `ControlQueryCreateView.get_selected_control` reads, and
    it used to be emitted only when a control was being PREVIEWED (`?control=<pk>`). Arriving by
    `?control_query=<pk>` - where the eye icon in a control's Related Queries table sends you,
    and the route the 2026-12-09 link fix opened - left it unset, so the save form opened with
    its dropdown blank on a page that knew the answer, and an operator had to find the control
    among 218.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.land")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-land",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        make_profile(self.station, self.group, "fw-l", "orphan", 0)
        self.url = reverse("assessment_configuration_object", args=["network", "interface-mgmt"])
        self.control = Control.objects.create(
            control_id="PAN-TEST-011", name="Profiles should be bound",
            control_type=Control.ControlType.INTERFACE_MANAGEMENT_PROFILE,
            description="Prototype.", default_severity=Control.Severity.MEDIUM,
            target_model=MODEL)
        self.baseline = ControlQuery.objects.create(
            control=self.control, name="Baseline", is_baseline=True, is_active=True,
            canonical_query={"model": MODEL, "operator": "and", "clauses": [
                {"field": "binding_count", "op": "eq", "value": 0}]})

    def test_arriving_by_a_saved_query_knows_its_control(self):
        response = self.client.get(
            f"{self.url}?control_query={self.baseline.pk}&edit_search=1")

        self.assertEqual(response.context["save_control_pk"], self.control.pk)
        self.assertIn(f'name="control" value="{self.control.pk}"',
                      response.content.decode())

    def test_previewing_a_control_still_knows_it(self):
        response = self.client.get(f"{self.url}?control={self.control.pk}&edit_search=1")

        self.assertEqual(response.context["save_control_pk"], self.control.pk)

    def test_a_page_standing_on_neither_offers_no_control(self):
        """A query written from scratch on a bare page has no control to land on, and guessing
        one would attach it to something nobody chose."""
        response = self.client.get(f"{self.url}?edit_search=1")

        self.assertIsNone(response.context["save_control_pk"])
        self.assertNotIn('name="control" value=', response.content.decode())

    def test_the_create_form_opens_with_that_control_selected(self):
        """End to end: the hidden field is only worth emitting if the form reads it."""
        response = self.client.post(reverse("assessment_control_query_create"), {
            "load_from_search": "1",
            "control": self.control.pk,
            "search": json.dumps(self.baseline.canonical_query),
        })

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["form"].initial["control"], self.control.pk)
