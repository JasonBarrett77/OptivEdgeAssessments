"""The Zones page shows the zones of the enforcement points this engagement assessed.

Jason, 2026-12-11: *"Can you add the ability to filter the zone information so only in-scope
enforcement points are displayed?"*

WHY THE PAGE NEEDED IT. The Zones page leads with Appliance and Vsys read off
`Zone.enforcement_point`, ordered appliance then vsys then zone name, so it is the one surface
that answers "which zones does each enforcement point have". It answered it for every point the
INVENTORY holds: normalizing `show managed devices` creates a point per vsys Panorama observes
with `in_scope` defaulting False, so a firewall nobody put in the engagement still has rows.
`artifacts.scope` fixed the same defect in the deliverables on 2026-11-07 - *"an out-of-scope
firewall should vanish from Reviewed Devices"* - and the web pages were never part of that.

WHY IT IS A QUERY AND NOT A QUERYSET FILTER. `Zone` is an asserted model, so
`test_query_service_boundary` allows a field lookup on it only inside `assessments/search/`.
The filter is therefore a canonical query on the spec, compiled by the service like any other -
which is the mechanism `ResultsSpec.scope` already documents - and the field it clauses on is
registered on the zone compiler, so an assessor can also write it by hand.

AND WHY IT IS SWITCHABLE AND NEVER SILENT. Two states make a blind filter worse than none:
an estate with points and NONE ticked reads as empty, and this page is where control queries are
authored and previewed while finding generation does not filter by scope at all. Both are tested
below, because both produce a page that looks right and says something false.
"""
from __future__ import annotations

import re

from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from optivedge_integrations.integrations.models import (
    Appliance, ApplianceGroup, EnforcementNode, EnforcementPoint, ManagementStation, Snapshot,
    Zone)

from assessments import configuration_results as cr
from assessments.search.compiler import apply_search_node
from assessments.search.registry import MODEL_REGISTRY

ZONES_URL = reverse("assessment_configuration_object", args=["network", "zones"])


class ZoneScopeFilterTests(TestCase):
    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.scope")
        # A GROUP EACH, because `EnforcementPoint` is unique on `(appliance_group, vsys_name)`
        # and both firewalls below host `vsys1`. That is the estate's own shape too: two
        # separately managed devices, one in the engagement and one not.
        self.appliance, self.group = self._firewall("fw-inside", "013201009001", "g-inside")
        self.other_appliance, self.other_group = self._firewall(
            "fw-outside", "013201009002", "g-outside")
        self.snapshot = Snapshot.objects.create(
            management_station=self.station, appliance=self.appliance,
            source_type="show_merged_config", collected_at=timezone.now(), payload={})

        self.inside = self._point(self.appliance, self.group, "vsys1", in_scope=True)
        self.outside = self._point(
            self.other_appliance, self.other_group, "vsys1", in_scope=False)
        self.assessed = [self._zone(self.inside, "trust"), self._zone(self.inside, "untrust")]
        self.unassessed = self._zone(self.outside, "lab-only")

    def _firewall(self, hostname, serial, group_name):
        group = ApplianceGroup.objects.create(
            management_station=self.station, name=group_name,
            group_type=ApplianceGroup.TYPE_STANDALONE)
        appliance = Appliance.objects.create(
            management_station=self.station, appliance_group=group,
            serial_number=serial, hostname=hostname)
        return appliance, group

    def _point(self, appliance, group, vsys, *, in_scope, owned_by_group=False):
        """One enforcement point, owned by the appliance or by its group.

        BOTH OWNERS EXIST AND THE UNIQUE CONSTRAINTS ARE PER OWNER: a point is unique on
        `(appliance, vsys_name)` when it names an appliance and on `(appliance_group,
        vsys_name)` when it names a group. A retired point and its replacement therefore cannot
        both name the same appliance and vsys, which is why `owned_by_group` exists - that is
        the shape retirement actually leaves behind, a group-owned row reaching the appliance
        through its node.
        """
        point = EnforcementPoint.objects.create(
            management_station=self.station, appliance_group=group,
            appliance=None if owned_by_group else appliance,
            vsys_name=vsys, vsys_display_name=vsys, in_scope=in_scope)
        EnforcementNode.objects.create(management_station=self.station,
                                       enforcement_point=point, appliance=appliance)
        return point

    def _zone(self, point, name):
        return Zone.objects.create(
            management_station=self.station, enforcement_point=point,
            source_snapshot=self.snapshot, name=name, zone_type=Zone.TYPE_LAYER3)

    def _page(self, query=""):
        return self.client.get(f"{ZONES_URL}{query}").content.decode()

    # ---------------------------------------------------------------- the filter itself

    def test_the_page_shows_only_zones_on_in_scope_enforcement_points(self):
        html = self._page()
        for zone in self.assessed:
            self.assertIn(zone.name, html)
        self.assertNotIn(self.unassessed.name, html)

    def test_the_page_scope_is_exactly_one_clause_on_the_scope_field(self):
        """Nothing looser. A clause on anything else here would be a second definition of scope,
        and `artifacts.scope` is emphatic that scope is resolved once - the enforcement point's
        own `in_scope`, which is what decided whether the device was collected at all."""
        scope = cr.RESULTS["zones"].assessment_scope
        self.assertIsNotNone(scope)
        self.assertEqual("integrations.Zone", scope["model"])
        self.assertEqual(1, len(scope["clauses"]))
        clause = scope["clauses"][0]
        self.assertEqual("enforcement_point_in_scope", clause["field"])
        self.assertIs(True, clause["value"])
        self.assertFalse(clause["negated"])

    def test_the_field_is_registered_so_an_assessor_can_clause_on_it(self):
        """The page's default is one use of it; a calibration query is the other. Registering it
        on the compiler is what makes both possible, and it is the same lookup either way."""
        available = MODEL_REGISTRY["integrations.Zone"]["field_operators"]
        self.assertIn("enforcement_point_in_scope", available)
        self.assertEqual({"eq"}, set(available["enforcement_point_in_scope"]))

    def test_the_clause_compiles_to_the_same_set_the_page_shows(self):
        """Through the service, not a filter written in the test: if the compiled predicate and
        the page ever disagree, the page is reading something the query language cannot say."""
        rows = apply_search_node(Zone.objects.all(), cr.RESULTS["zones"].assessment_scope)
        self.assertEqual({z.pk for z in self.assessed}, {z.pk for z in rows})

    # ---------------------------------------------------------------- and it is never silent

    def test_it_says_how_many_rows_it_hid(self):
        """A count, because the hidden rows are the ones an assessor would otherwise go looking
        for. Finding generation does NOT filter by scope - the artifacts drop out-of-scope rows
        at build time instead - so a control previewed here can fire on a row this page is not
        showing, and the reader has to be told the population was narrowed."""
        html = self._page()
        self.assertIn("In scope only:", html)
        said = re.search(r"In scope only:\s*(\d+) row", html)
        self.assertIsNotNone(said, "the banner does not report a count")
        self.assertEqual(1, int(said.group(1)))

    def test_show_all_lifts_the_filter_and_says_that_too(self):
        html = self._page("?scope=all")
        self.assertIn(self.unassessed.name, html)
        self.assertIn("Showing every row", html)
        self.assertNotIn("In scope only:", html)

    def test_nothing_in_scope_hides_nothing_and_the_page_says_why(self):
        """THE STATE THE ARTIFACTS REFUSE TO BUILD IN. `artifacts.scope.scope_is_declared` calls
        points-exist-none-ticked an operator who has not chosen scope yet, and refuses rather
        than ship a deliverable that reads as "we found nothing". A page cannot refuse; filtering
        here would empty it and its empty state would blame normalization."""
        EnforcementPoint.objects.all().update(in_scope=False)
        html = self._page()
        for zone in self.assessed + [self.unassessed]:
            self.assertIn(zone.name, html)
        self.assertIn("No enforcement point is marked in scope", html)
        self.assertNotIn("In scope only:", html)

    def test_hiding_every_row_is_not_reported_as_nothing_normalized(self):
        """The empty state said "Nothing has been normalized yet", which about a fully normalized
        estate whose every zone sits outside the engagement is a lie about the collection rather
        than a statement about scope. One point stays in scope so the filter still applies."""
        self._point(self.appliance, self.group, "vsys9", in_scope=True)  # in scope, no zone
        EnforcementPoint.objects.filter(pk=self.inside.pk).update(in_scope=False)
        html = self._page()
        self.assertNotIn("Nothing has been normalized yet", html)
        self.assertIn("outside this", html)

    def test_the_scope_choice_survives_clearing_a_query(self):
        """`clear_search_url` drops the QUERY parameters and keeps `scope`: clearing a query is
        not a reason to re-hide rows the reader asked to see."""
        # The CONTEXT value rather than the rendered link: the Clear button only appears
        # when a query is applied, and the claim here is about what Clear would drop.
        response = self.client.get(f"{ZONES_URL}?scope=all")
        self.assertEqual(f"{ZONES_URL}?scope=all", response.context["clear_search_url"])

    # ---------------------------------------------------------------- the known limit, pinned

    def test_a_zone_left_on_a_retired_point_is_hidden_and_counted(self):
        """THE FALSE NEGATIVE, WRITTEN DOWN RATHER THAN DISCOVERED LATER. When an HA pair comes
        up `retire_superseded_enforcement_points` clears `in_scope` on the standalone rows left
        behind and carries scope to the pair's new point, so a zone still hanging off a retired
        row is outside this filter while its vsys is in scope through the replacement -
        `artifacts.scope.snapshots_out_of_scope` forgives exactly that for a snapshot. Measured
        on the lab 2026-12-11: nine retired points and zero zones on any of them, so it cannot
        bite there today. It is why the page reports what it hid instead of hiding it quietly.
        """
        # The RETIRED row's own group: retirement happens when a pair comes up and the
        # standalone groups built by the first sync are left behind, so the superseded point
        # hangs off a different group with the SAME vsys name - which is exactly what
        # `retire_superseded_enforcement_points` matches on.
        _, retired_group = self._firewall("fw-inside-b", "013201009003", "g-inside-retired")
        retired = self._point(self.appliance, retired_group, "vsys1", in_scope=False,
                              owned_by_group=True)
        stranded = self._zone(retired, "edge")
        replacement = EnforcementPoint.objects.filter(
            vsys_name="vsys1", in_scope=True, management_station=self.station)
        self.assertTrue(replacement.exists(), "the vsys is still in scope through another row")

        html = self._page()
        self.assertNotIn(stranded.name, html)
        self.assertIn("In scope only:", html)
