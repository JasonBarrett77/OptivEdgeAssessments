"""Severity assignment: one mechanism, and how it behaves.

A control has ONE baseline query, and `Control.default_severity` is the severity a finding
reports when only that matched. A non-baseline query carrying `adjusted_severity` is an operator
statement about a condition; when several match, THE FIRST ONE IN THE CONTROL'S ORDER wins, and
it overrides the baseline tier - including downward, which is how a consultant relaxes a
finding.

FIRST MATCH REPLACED "THE WORST WINS" on 2026-12-11 (Jason), with `ControlQuery.precedence`
added to carry the order. Worst-wins could only ever raise a grade: a calibration saying "this
case is less bad than it looks" was discarded the moment anything harsher also matched, so a
relaxation was expressible only where no other calibration touched the row. With the
security-rule calibration count about to grow that was the wrong rule to author against.

THE SWITCH MOVED NO GRADE. Migration 0070 numbered the existing calibrations worst-first, and
first-match over that order picks the same query the `max` did. Measured against the lab
beforehand: of 17,598 findings 4,944 were graded by a calibration, 416 matched two or more
graded calibrations and 305 of those disagreed about severity - and all 4,944 kept the severity
they already had.

A second mechanism - declarative severity bands on the Control - existed until 2026-09-09 and
was removed. It was seed-only, reachable from no form, capped so it could never escalate, and
produced every severity defect this project had: a null band on a firing value reporting at the
default, a query threshold disagreeing with its bands, a measure field of the wrong type, and
the bands silently outranking an operator query. The ten scaled controls were converted to the
queries below by `OptivEdgeProbe/scratch/convert_severity_scales.py`, which refused to write
until the before/after severity of every value in every control's domain was identical.
"""

from __future__ import annotations

from django.test import TestCase
from django.utils import timezone

from assessments.admin_user_findings import generate_admin_user_findings
from assessments.controls_catalog.drift import hash_live_controls
from assessments.controls_catalog.io.exporters import export_control_catalog
from assessments.controls_catalog.registry import load_seed_payload
from assessments.models import AdminUserFinding, AssessmentRun, Control, ControlQuery
from optivedge_integrations.integrations.models import (
    AdminUser, Appliance, ApplianceGroup, ManagementStation, Snapshot)


class SeededSeverityTests(TestCase):
    def test_no_control_carries_a_severity_scale(self):
        """The removed mechanism must not come back in a seed - nothing reads it any more, so
        a scale in the catalog would be silently ignored rather than rejected."""
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                with self.subTest(control=control["control_id"]):
                    self.assertNotIn("severity_scale", control)
                    self.assertNotIn("measure_field", control)

    def test_every_control_has_exactly_one_baseline_query(self):
        """The single-baseline rule is what lets `default_severity` be the baseline-tier
        severity: with one baseline, "severity on the query" and "severity on the control" are
        the same number."""
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                with self.subTest(control=control["control_id"]):
                    baselines = [q for q in control["queries"] if q["is_baseline"]]
                    self.assertEqual(len(baselines), 1)

    def test_a_baseline_query_never_carries_a_severity(self):
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                for query in control["queries"]:
                    if not query["is_baseline"]:
                        continue
                    with self.subTest(control=control["control_id"]):
                        self.assertIn(query["adjusted_severity"], (None, ""))

    def test_every_non_baseline_query_carries_one(self):
        """A non-baseline query with no severity would match, contribute nothing, and leave the
        finding at the default - indistinguishable from the query not existing.

        THAT REASON DOES NOT COVER EVERY NON-BASELINE QUERY, and the rule holds anyway. A
        control stated as two halves over one model carries a second query whose job is to
        widen the POPULATION rather than to calibrate: the union over a control's active
        queries decides what fires, so such a query is distinguishable from not existing even
        though its severity equals the control's default. PAN-COV-001's name-based half is one,
        from 2026-10-31. It carries `medium` explicitly - the tier the pipeline's stage 5
        record for that half declares - so the invariant stays mechanical and no reader has to
        infer a tier from an absence.
        """
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                for query in control["queries"]:
                    if query["is_baseline"]:
                        continue
                    with self.subTest(control=control["control_id"], query=query["name"]):
                        self.assertIn(query["adjusted_severity"],
                                      [s for s, _ in Control.Severity.choices])


class SeededPrecedenceTests(TestCase):
    """The shipped catalogue's own ordering, and the claim that made the 2026-12-11 switch safe.

    Migration 0070 numbered the live database and `seed.json` was numbered the same way. If a
    fresh install's ordering were not worst-first, that install would grade differently from
    every existing one on exactly the rows where two calibrations overlap - and nothing else
    would say so.
    """

    def test_the_shipped_catalogue_is_numbered_worst_first(self):
        """So first-match over it reproduces the rule it replaced, on a fresh install too."""
        rank = {value: index for index, value in enumerate(
            ["informational", "low", "medium", "high", "critical"])}
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                placed = sorted(
                    (q for q in control["queries"]
                     if not q["is_baseline"] and q.get("precedence") is not None),
                    key=lambda q: q["precedence"])
                severities = [rank[q["adjusted_severity"]] for q in placed]
                with self.subTest(control=control["control_id"]):
                    self.assertEqual(
                        severities, sorted(severities, reverse=True),
                        f"{control['control_id']} is not numbered worst-first; first-match over "
                        f"this order would grade differently from the worst-matched rule it "
                        f"replaced")

    def test_every_calibration_in_the_catalogue_is_placed(self):
        """An unplaced pair ties, and a tie falls back to `name` - the alphabetical precedence
        the field exists to abolish. A catalogue that shipped them unplaced would put it back."""
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                for query in control["queries"]:
                    if query["is_baseline"]:
                        continue
                    with self.subTest(control=control["control_id"], query=query["name"]):
                        self.assertIsNotNone(query.get("precedence"))

    def test_no_two_calibrations_on_one_control_share_a_number(self):
        """A shared number is a tie, and the tie-break is `name`. Legal, and not something the
        shipped catalogue should rely on."""
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                numbers = [q["precedence"] for q in control["queries"]
                           if not q["is_baseline"] and q.get("precedence") is not None]
                with self.subTest(control=control["control_id"]):
                    self.assertEqual(len(numbers), len(set(numbers)))

    def test_a_baseline_in_the_catalogue_carries_no_number(self):
        for cat in load_seed_payload()["catalogs"]:
            for control in cat["controls"]:
                for query in control["queries"]:
                    if not query["is_baseline"]:
                        continue
                    with self.subTest(control=control["control_id"]):
                        self.assertIsNone(query.get("precedence"))


class CalibrationQueryTests(TestCase):
    """Jason, 2026-09-09: "One query may say value < 5 is high severity, and a second query may
    say value < 3 is critical severity. In this case, the object with a value of 2 would
    technically generate 2 findings, but the code should only keep the more critical of the two."

    That is the design, and nothing exercised it until this: every seeded control carried a
    baseline query alone, so the removed scale had been deciding graded severities unopposed.

    HOW THAT QUOTE READS AFTER 2026-12-11. "Keep the more critical of the two" is still what
    happens to the pair Jason describes, and it is now a consequence of the ORDER the two
    queries sit in rather than a comparison of their severities: the critical band is placed
    before the high one, so it is the first to match. The fixture below places them that way on
    purpose, which is also how migration 0070 numbered every calibration that already existed.
    """

    def setUp(self):
        self.station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA, hostname="pano.cal")
        self.group = ApplianceGroup.objects.create(
            management_station=self.station, name="g-cal",
            group_type=ApplianceGroup.TYPE_STANDALONE)
        self.appliance = Appliance.objects.create(
            management_station=self.station, appliance_group=self.group,
            serial_number="S-CAL", hostname="fw-cal")
        self.snapshot = Snapshot.objects.create(
            management_station=self.station, appliance=self.appliance,
            source_type="show_merged_config", collected_at=timezone.now(), payload={})
        self.run = AssessmentRun.objects.create(
            name="run", status=AssessmentRun.Status.RUNNING, started_at=timezone.now())

    def _control(self, baseline_above=1):
        control = Control.objects.create(
            control_id="PAN-TEST-CAL", name="Superuser count",
            control_type=Control.ControlType.ADMIN_USER,
            description="d", default_severity="high",
            target_model="integrations.AdminUser")

        def query(name, value, severity, baseline=False, precedence=None):
            return ControlQuery.objects.create(
                control=control, name=name, is_baseline=baseline, is_active=True,
                adjusted_severity=severity, precedence=precedence,
                canonical_query={"model": "integrations.AdminUser", "operator": "or",
                                 "clauses": [{"field": "superuser_cohort_size",
                                              "op": "gt", "value": value}]})

        # PLACED WORST-FIRST, EXPLICITLY, the way migration 0070 numbered the real catalogue.
        # Left unplaced these would be numbered in creation order instead, and the order is the
        # mechanism now - a fixture that let it fall out of creation order would be asserting
        # something about this file rather than about the rule.
        query("Baseline", baseline_above, None, baseline=True)
        query("Operator: above 3", 3, "critical", precedence=10)
        query("Operator: above 1", 1, "high", precedence=20)
        return control

    def _user(self, cohort):
        return AdminUser.objects.create(
            management_station=self.station, appliance=self.appliance,
            appliance_group=self.group, source_snapshot=self.snapshot,
            name=f"u{cohort}", is_superuser=True, superuser_cohort_size=cohort)

    def _findings(self):
        generate_admin_user_findings(self.run)
        return AdminUserFinding.objects.filter(control__control_id="PAN-TEST-CAL")

    def test_the_order_survives_a_catalogue_round_trip(self):
        """THE PATH THAT WOULD HAVE PUT ALPHABETICAL ORDER BACK. A catalogue that did not carry
        `precedence` would re-create every query unplaced on the next apply, an unplaced set
        ties, and a tie falls back to `name` - on a fresh install, which is the one place nobody
        is watching a grade change."""
        control = self._control()
        payload = export_control_catalog(
            key="round-trip", label="Round trip", version="v1", description="d")
        exported = next(c for c in payload["controls"]
                        if c["control_id"] == control.control_id)
        placed = {q["name"]: q["precedence"] for q in exported["queries"]}
        self.assertEqual(placed["Operator: above 3"], 10)
        self.assertEqual(placed["Operator: above 1"], 20)
        self.assertIsNone(placed["Baseline"])
        # And in evaluation order, basis last, so the file reads the way the page does.
        self.assertEqual([q["name"] for q in exported["queries"]],
                         ["Operator: above 3", "Operator: above 1", "Baseline"])

    def test_reordering_a_control_counts_as_drift(self):
        """`precedence` decides a customer's severity as directly as `adjusted_severity` does,
        so a control reordered in the UI and not in its catalogue has drifted in the only sense
        that hash is for."""
        control = self._control()
        before = hash_live_controls()
        control.queries.filter(name="Operator: above 3").update(precedence=20)
        control.queries.filter(name="Operator: above 1").update(precedence=10)
        self.assertNotEqual(before, hash_live_controls())

    def test_matching_two_queries_makes_ONE_finding(self):
        self._control()
        self._user(4)
        self.assertEqual(self._findings().count(), 1)

    def test_the_first_matching_calibration_sets_the_severity(self):
        """4 matches both "> 3" (critical, first) and "> 1" (high, second). Critical is kept."""
        self._control()
        self._user(4)
        self.assertEqual(self._findings().get().severity, "critical")

    def test_the_ORDER_decides_and_not_the_severity(self):
        """The same two queries, swapped, grade the same cohort differently.

        THE TEST THAT SAYS THE MECHANISM IS REAL. Under worst-wins this assertion was
        impossible to write: critical beat high whichever way round they sat, so there was no
        experiment that could tell the two rules apart. If `precedence` ever stops being read,
        this is the test that notices - the one above would keep passing on the severity
        comparison alone.
        """
        control = self._control()
        control.queries.filter(name="Operator: above 3").update(precedence=20)
        control.queries.filter(name="Operator: above 1").update(precedence=10)
        self._user(4)
        self.assertEqual(self._findings().get().severity, "high")

    def test_an_exception_placed_FIRST_relaxes_a_row_a_harsher_query_also_matches(self):
        """What Jason asked for, and what worst-wins could not express.

        "If the destination zone is internet, reduce severity to low" is a real calibration he
        was writing on 2026-12-10. Under worst-wins it had no effect on any row that a harsher
        calibration also matched - which is most of the rows worth excepting. Placed first, it
        now decides.
        """
        control = self._control()
        ControlQuery.objects.create(
            control=control, name="Operator: acceptable in this estate", is_baseline=False,
            is_active=True, adjusted_severity="low", precedence=5,
            canonical_query={"model": "integrations.AdminUser", "operator": "or",
                             "clauses": [{"field": "superuser_cohort_size",
                                          "op": "gt", "value": 1}]})
        self._user(4)
        finding = self._findings().get()
        self.assertEqual(finding.severity, "low")
        # And it is still ONE finding naming every query that matched - the exception changes
        # the grade, not what the row is reported for.
        self.assertEqual(self._findings().count(), 1)
        self.assertIn("Operator: above 3", finding.matched_query_names)

    def test_a_calibration_saved_without_an_order_goes_LAST(self):
        """The safe end. A new calibration cannot take a row away from one already placed, so
        adding a query can never quietly lower a grade that was already being reported. It is
        where a new rule goes when you add it to a rulebase."""
        control = self._control()
        added = ControlQuery.objects.create(
            control=control, name="Operator: added later", is_baseline=False,
            is_active=True, adjusted_severity="informational",
            canonical_query={"model": "integrations.AdminUser", "operator": "or",
                             "clauses": [{"field": "superuser_cohort_size",
                                          "op": "gt", "value": 1}]})
        self.assertEqual(added.precedence, 30)
        self._user(4)
        self.assertEqual(self._findings().get().severity, "critical")

    def test_the_basis_query_is_checked_last_whatever_number_it_carries(self):
        """Reaching the basis is what "no calibration matched" means, so it cannot be reachable
        earlier. Its stored precedence is NULL and evaluation sorts on `is_baseline` first."""
        control = self._control()
        baseline = control.queries.get(is_baseline=True)
        self.assertIsNone(baseline.precedence)
        # Even forced to the front of the numbers, it must not grade anything.
        control.queries.filter(pk=baseline.pk).update(precedence=-100)
        self._user(4)
        self.assertEqual(self._findings().get().severity, "critical")

    def test_matching_only_the_gentler_query_keeps_its_severity(self):
        self._control()
        self._user(2)
        self.assertEqual(self._findings().get().severity, "high")

    def test_an_operator_query_overrides_the_baseline_tier_DOWNWARD_too(self):
        """The consultant relaxing a finding - the direction that matters most in the field,
        and the one a capped mechanism could not express."""
        control = self._control()
        control.queries.filter(is_baseline=False).delete()
        ControlQuery.objects.create(
            control=control, name="Operator: acceptable here", is_baseline=False,
            is_active=True, adjusted_severity="low",
            canonical_query={"model": "integrations.AdminUser", "operator": "or",
                             "clauses": [{"field": "superuser_cohort_size",
                                          "op": "gt", "value": 1}]})
        self._user(4)
        self.assertEqual(self._findings().get().severity, "low")

    def test_an_operator_query_can_fire_outside_the_baseline(self):
        """An operator captures findings we do not, at their own severity.

        Cohort 3 is below the baseline's `> 5`, so nothing we ship reports it. The operator's
        `> 1` query does, and its severity is the one recorded.
        """
        control = self._control(baseline_above=5)
        control.queries.filter(name="Operator: above 3").delete()
        self._user(3)
        finding = self._findings().get()
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.matched_query_names, ["Operator: above 1"])

    def test_only_the_baseline_matching_reports_the_control_default(self):
        control = self._control(baseline_above=1)
        control.queries.filter(is_baseline=False).delete()
        self._user(4)
        self.assertEqual(self._findings().get().severity, "high")
