""""View query results" must open the page that can ANSWER the query.

It was hard-coded to the security rules page for every control on the control detail page, so a
certificate, NTP or password-complexity query opened a builder that then refused it: "This query
targets integrations.NtpSettings and cannot be applied to security rules." The query was fine;
the link was wrong, and the page said it in a way that blamed the query.

The destination follows the query's own model. Where one model has two pages - anti-spyware and
vulnerability protection over SecurityProfile, because PAN-OS lists them separately - the page is
the one whose `scope` the query already carries, and a query naming neither gets no link at all
rather than a plausible wrong one.
"""

from __future__ import annotations

from pathlib import Path

from django.test import TestCase
from django.urls import reverse

from assessments import configuration_navigation as config_nav
from assessments.configuration_results import (
    AWAITING_PRESENTATION,
    LEGACY_SURFACE,
    RESULTS,
    object_for_canonical_query,
    query_results_url,
)
from assessments.controls_catalog.registry import load_seed_payload
from assessments.models import Control
from assessments.tests._seed import seed_control, seed_specs


def _seeded_controls():
    return [c for cat in load_seed_payload()["catalogs"] for c in cat["controls"]]


def _awaiting(control_id):
    """The stage 9 artifact that owes this control a page, or "" if nothing does.

    See `configuration_results.AWAITING_PRESENTATION`. The pipeline builds the control and its
    page in separate stages, so between the two a homeless query is the correct state of a domain
    in flight rather than a defect - and the debt is declared with the artifact that clears it.
    """
    for prefix, artifact in AWAITING_PRESENTATION.items():
        if str(control_id).startswith(prefix):
            return artifact
    return ""


class QueryDestinationTests(TestCase):
    def test_every_query_in_the_shipped_catalog_has_somewhere_to_go(self):
        """The whole point. A control whose link goes nowhere is one an assessor cannot check."""
        homeless = [
            f'{control["control_id"]} / {query["name"]}'
            for control in _seeded_controls()
            for query in control["queries"]
            if not query_results_url(query["canonical_query"])
            and not _awaiting(control["control_id"])
        ]
        self.assertEqual(homeless, [], f"queries with no results page: {homeless}")

    def test_the_destination_queries_the_same_model_as_the_query(self):
        """A link that resolves is not enough - it has to resolve to a page over the right
        object, which is the failure this replaced."""
        for control in _seeded_controls():
            for query in control["queries"]:
                model = query["canonical_query"]["model"]
                obj = object_for_canonical_query(query["canonical_query"])
                with self.subTest(control=control["control_id"], query=query["name"]):
                    if obj is None:
                        # Two ways to fall through, and no third. An object with no rail item yet
                        # goes to the page presenting it in the meantime; a control whose domain
                        # is between stage 8 and stage 9 is OWED a page and says which artifact
                        # clears the debt.
                        if _awaiting(control["control_id"]):
                            continue
                        self.assertIn(model, LEGACY_SURFACE)
                    else:
                        self.assertEqual(obj.search_model, model)

    def test_no_prefix_outlives_its_stage_9_artifact(self):
        """An exemption that survives the work it was waiting for is a permanent hole.

        Each entry names the stage 9 artifact that removes it. Once that artifact exists the
        domain has been presented, so the entry has to go - and this fails until it does. The
        artifacts live in OptivEdgeProbe, which this repo does not depend on, so a missing
        checkout is not a failure: the check runs where it can and says nothing where it cannot.
        """
        artifacts = (Path(__file__).resolve().parents[4]
                     / "OptivEdgeProbe" / "pipeline" / "artifacts")
        if not artifacts.is_dir():
            self.skipTest("OptivEdgeProbe is not beside this checkout")
        stale = [f"{prefix} -> {name}" for prefix, name in AWAITING_PRESENTATION.items()
                 if (artifacts / name).exists()]
        self.assertEqual(stale, [], f"presented, so the exemption must be removed: {stale}")

    def test_every_awaiting_prefix_names_a_stage_9_artifact(self):
        """A debt with no named artifact is a waiver. The value is the thing that clears it."""
        for prefix, name in AWAITING_PRESENTATION.items():
            with self.subTest(prefix=prefix):
                self.assertTrue(name.startswith("stage9-") and name.endswith(".json"))

    def test_the_two_security_profile_pages_each_take_their_own_query(self):
        """One model, two rail items, split by `kind` - the case that makes this a rule rather
        than a lookup. Sent to the wrong one the page returns nothing, because the scope filters
        the rows before the query does, and empty reads as "no profile is like this".

        CONSTRUCTED QUERIES rather than seeded ones since 2026-10-12: the anti-spyware and
        vulnerability controls became rule-based, so no shipped control queries SecurityProfile
        with a `kind` clause any more. The routing rule they exercised is still live - every
        profile page link depends on it - so it is still tested, just not through a control."""
        for kind, expected_slug in (("spyware", "anti-spyware"),
                                    ("vulnerability", "vulnerability-protection")):
            query = {"model": "integrations.SecurityProfile", "operator": "and",
                     "clauses": [{"field": "kind", "op": "eq", "value": kind},
                                 {"field": "critical_blocked", "op": "eq", "value": False}]}
            self.assertEqual(object_for_canonical_query(query).slug, expected_slug, kind)

    def test_an_ambiguous_query_gets_no_link_rather_than_a_plausible_one(self):
        shared = {"model": "integrations.SecurityProfile", "operator": "and",
                  "clauses": [{"field": "name", "op": "contains", "value": "x"}]}
        self.assertIsNone(object_for_canonical_query(shared))
        self.assertEqual(query_results_url(shared), "")

    def test_a_model_no_page_presents_gets_no_link(self):
        """`integrations.MonitorProfile`, which is the DURABLE example rather than merely the
        next model waiting for a page.

        This held `integrations.Zone` until 2026-11-02, when stage 9 of `device-id-iot` gave Zone
        the shared `zones` rail item and this test went red - correctly, because the example had
        become false. Repointing it at another `AWAITING_PRESENTATION` model would only move the
        same breakage to that domain's stage 9 run.

        A monitor profile cannot stop being the example. It is stored and normalized and NO
        SHIPPED QUERY NAMES IT, so by the rail's own rule - written into
        `configuration_navigation` beside the Network Profiles entry it is the counter-example to
        - it has not earned an item and should not be given one. A model with no page because
        nothing asks about it is a permanent state; a model with no page YET is a debt with a
        name on it, and `AWAITING_PRESENTATION` is where those live.
        """
        self.assertEqual(query_results_url(
            {"model": "integrations.MonitorProfile", "operator": "and", "clauses": []}), "")

    def test_security_rule_queries_reach_the_policies_page(self):
        """They went to the standalone rules page through a documented fallback until
        `Policies > Security` landed on 2026-09-18. The fallback map is empty now, and this is
        the test that says so - an entry left in it would route an object PAST its own page."""
        from assessments.configuration_results import LEGACY_SURFACE
        self.assertEqual(LEGACY_SURFACE, {})
        query = {"model": "integrations.SecurityRule", "operator": "and",
                 "clauses": [{"field": "action", "op": "eq", "value": "allow"}]}
        expected = reverse("assessment_configuration_object", args=["policies", "security"])
        self.assertEqual(query_results_url(query, control_query_pk=7),
                         f"{expected}?control_query=7")

    def test_a_scoped_page_is_only_chosen_when_the_scope_matches_exactly(self):
        """`negated` is part of a clause's identity: "kind is spyware" and "kind is NOT spyware"
        must not resolve to the same page."""
        negated = {"model": "integrations.SecurityProfile", "operator": "and",
                   "clauses": [{"field": "kind", "op": "eq", "value": "spyware", "negated": True}]}
        self.assertIsNone(object_for_canonical_query(negated))

    def test_every_rail_item_with_a_model_can_be_reached_by_a_query_over_it(self):
        """The reverse direction: a page nothing routes to is a page nobody arrives at."""
        for obj in config_nav.CONFIG_OBJECTS:
            if not obj.search_model:
                continue
            scope = RESULTS[obj.slug].scope
            query = {"model": obj.search_model, "operator": "and",
                     "clauses": list(scope["clauses"]) if scope else
                     [{"field": "name", "op": "contains", "value": ""}]}
            with self.subTest(obj.slug):
                self.assertEqual(object_for_canonical_query(query).slug, obj.slug)


class ControlDetailLinkTests(TestCase):
    """The page the defect was seen on.

    `_baseline` RATHER THAN `control.queries.get()`, changed 2026-11-01. These tests use
    PAN-SVC-010 as an ordinary non-rule control and asserted on its ONE query, which stopped
    being one when stage 8 of `device-services` gave that control its grading's calibrations -
    `get()` then raised `MultipleObjectsReturned` and the tests failed for a reason that has
    nothing to do with the link they exist to check. Selecting the baseline keeps the control,
    keeps the assertion and keeps the branch under test; pinning a different control would move
    the assertion onto a control that happens not to be graded yet, which is a shrinking set.
    """

    def _control(self, control_id):
        return seed_control(seed_specs()[control_id])

    def _baseline(self, control):
        return control.queries.get(is_baseline=True)

    def test_a_non_rule_control_links_to_its_own_object_page(self):
        control = self._control("PAN-SVC-010")
        html = self.client.get(f"/assessments/controls/{control.pk}/").content.decode()
        expected = reverse("assessment_configuration_object", args=["device", "system-identity"])
        query = self._baseline(control)
        self.assertIn(f'href="{expected}?control_query={query.pk}"', html)
        self.assertNotIn("/assessments/security-rules/?control_query=", html)

    def test_a_rule_control_links_to_its_object_page_like_every_other(self):
        control = self._control("PAN-POL-004")
        html = self.client.get(f"/assessments/controls/{control.pk}/").content.decode()
        query = control.queries.get()
        expected = reverse("assessment_configuration_object", args=["policies", "security"])
        self.assertIn(f'href="{expected}?control_query={query.pk}"', html)

    def test_the_control_level_button_goes_to_the_controls_own_object(self):
        """It applies the WHOLE control - the union of its queries, each row graded by the first
        of them that matches it - which
        every object page can now do, not the rules page alone."""
        rule_control = self._control("PAN-POL-004")
        html = self.client.get(f"/assessments/controls/{rule_control.pk}/").content.decode()
        policies = reverse("assessment_configuration_object", args=["policies", "security"])
        self.assertIn(f'href="{policies}?control={rule_control.pk}"', html)

        other = self._control("PAN-SVC-010")
        html = self.client.get(f"/assessments/controls/{other.pk}/").content.decode()
        expected = reverse("assessment_configuration_object", args=["device", "system-identity"])
        self.assertIn(f'href="{expected}?control={other.pk}"', html)

    def test_a_control_that_declares_no_target_offers_no_preview(self):
        """It generates no findings - findings are made per control TYPE - so "what would this
        report" has no answer. Keyed on the declared target, not on the query's model, which is
        the one place those two must not be treated as the same thing."""
        control = self._control("PAN-SVC-010")
        control.control_type = Control.ControlType.CONFIG
        control.save()
        html = self.client.get(f"/assessments/controls/{control.pk}/").content.decode()
        self.assertNotIn(f"?control={control.pk}", html)
        # The per-query link still works: a query is previewable wherever it can run.
        self.assertIn(f"?control_query={self._baseline(control).pk}", html)

    def test_a_query_with_no_destination_renders_a_disabled_marker_not_a_gap(self):
        """THE SECOND TEST IN THIS FILE THAT NEEDS A MODEL NO PAGE PRESENTS, and the second to be
        repointed for the same reason - see
        `test_a_model_no_page_presents_gets_no_link` above, which carries the full argument. Both
        held `integrations.Zone` until 2026-11-02, when stage 9 of `device-id-iot` gave Zone a
        rail item and both went red. `integrations.MonitorProfile` is the durable stand-in: it is
        stored and normalized and no shipped query names it, so by the rail's own rule it has not
        earned a page and cannot stop being the example."""
        control = self._control("PAN-SVC-010")
        control.queries.update(canonical_query={
            "model": "integrations.MonitorProfile", "operator": "and",
            "clauses": [{"field": "name", "op": "eq", "value": "oep-ips6-m01"}]})
        html = self.client.get(f"/assessments/controls/{control.pk}/").content.decode()
        self.assertIn("No query view for this object yet", html)


class SecurityProfileKindClauseTests(TestCase):
    """Every query over `integrations.SecurityProfile` must say which KIND it means.

    WHY THIS IS A TEST AND NOT A COMMENT. The model's own docstring warns, in capitals, that
    "ADDING A KIND MAKES EVERY CONTROL ALREADY ON THIS MODEL SEE THE NEW ROWS, and nothing
    downstream enforces the `kind` clause that keeps them off - no catalog schema check, no
    compiler check, no lint, no generic test". Ten kinds now share this model, the tenth being
    `hip-profiles`, added 2026-12-13 to carry PAN-GPG-005's profile layer; it answers no question
    any of the other kinds' controls ask, and a query that forgot its `kind` clause would start
    grading HIP profiles against anti-spyware severity rules the day it shipped.

    IT WAS TRUE WHEN WRITTEN AND THAT IS NOT A GUARANTEE. All 70 queries on this model carried a
    `kind` clause when the HIP kind was added, measured rather than assumed - so this test
    changes nothing today and exists so the next kind cannot be added quietly into a catalog that
    has drifted. `_subject` in `security_profile_findings.py` records the same trap from the
    other side: four kinds have needed an explicit guard there to stop a profile falling through
    to "blocks critical and high threats", each one found by measurement after it shipped.
    """

    MODEL = "integrations.SecurityProfile"

    def _clauses(self, node):
        """Every clause in a canonical query, however deeply the groups nest."""
        if isinstance(node, dict):
            if "field" in node:
                yield node
            for value in node.values():
                yield from self._clauses(value)
        elif isinstance(node, list):
            for value in node:
                yield from self._clauses(value)

    def test_every_security_profile_query_clauses_on_kind(self):
        naked = []
        total = 0
        for control in _seeded_controls():
            for query in control["queries"]:
                canonical = query["canonical_query"]
                if canonical.get("model") != self.MODEL:
                    continue
                total += 1
                if not any(c.get("field") == "kind" for c in self._clauses(canonical)):
                    naked.append(f'{control["control_id"]} / {query["name"]}')
        # The count is asserted too: a refactor that stopped finding these queries at all would
        # otherwise pass this test by scanning nothing.
        self.assertGreater(total, 0, "no queries over SecurityProfile were found to check")
        self.assertEqual(naked, [], f"SecurityProfile queries with no kind clause: {naked}")
