"""Importing one control's queries from a file, on the control detail page."""

import json
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from assessments.controls_catalog.schemas import CONTROL_QUERIES_TYPE, SUPPORTED_SCHEMA_VERSION
from assessments.models import AssessmentRun, Control, ControlQuery

MODEL = "integrations.SecurityRule"


def query(name, *, severity=None, precedence=None, baseline=False, field="name", value="x"):
    return {
        "name": name, "short_description": "", "is_baseline": baseline, "is_active": True,
        "adjusted_severity": severity, "precedence": precedence, "asserted_fields": ["name"],
        "canonical_query": {"model": MODEL, "operator": "and", "clauses": [
            {"field": field, "op": "eq", "value": value}]},
    }


class QueryImportTests(TestCase):
    def setUp(self):
        self.control = Control.objects.create(
            control_id="PAN-POL-900", name="Test", description="Test", target_model=MODEL,
            control_type=Control.ControlType.SECURITY_RULE)
        for spec in (query("Baseline", baseline=True), query("Old", severity="high")):
            ControlQuery.objects.create(control=self.control, **spec)
        self.url = reverse("assessment_control_query_import", kwargs={"pk": self.control.pk})
        self.queries = [query("First", severity="critical", precedence=10),
                        query("Second", severity="low", precedence=20),
                        query("Baseline", baseline=True, value="y")]

    def payload(self, **changes):
        return {"type": CONTROL_QUERIES_TYPE, "schema_version": SUPPORTED_SCHEMA_VERSION,
                "control_id": "PAN-POL-900", "queries": self.queries, **changes}

    def upload(self, payload):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return self.client.post(self.url, {"query_file": SimpleUploadedFile("q.json", raw)})

    def names(self):
        return list(self.control.queries.values_list("name", flat=True))

    def test_the_control_page_offers_the_import(self):
        page = self.client.get(reverse("assessment_control_detail", args=[self.control.pk]))
        self.assertContains(page, self.url)
        self.assertContains(self.client.get(self.url), 'type="file"')

    def test_preview_names_every_change_and_saves_nothing(self):
        AssessmentRun.objects.create(name="run")
        page = self.upload(self.payload())
        self.assertEqual(
            [("New", "First"), ("New", "Second"), ("Changed", "Baseline"), ("Removed", "Old")],
            [(change.change, change.name) for change in page.context["changes"]])
        self.assertContains(page, "removes the current findings")
        self.assertEqual(["Old", "Baseline"], self.names())
        self.assertEqual(1, AssessmentRun.objects.count())

    def test_confirming_replaces_the_set_and_discards_the_run(self):
        AssessmentRun.objects.create(name="run")
        # The payload the preview page itself carries, so the two steps are tested as one.
        carried = self.upload(self.payload()).context["payload"]
        response = self.client.post(self.url, {"payload": carried})
        self.assertRedirects(
            response, reverse("assessment_control_detail", args=[self.control.pk]))
        self.assertEqual(["First", "Second", "Baseline"], self.names())
        first = self.control.queries.get(name="First")
        self.assertEqual(("critical", 10, ["name"]),
                         (first.adjusted_severity, first.precedence, first.asserted_fields))
        self.assertFalse(AssessmentRun.objects.exists())
        again = self.upload(self.payload())
        self.assertEqual({"Unchanged"}, {c.change for c in again.context["changes"]})

    def test_a_bad_file_is_refused_with_the_reason(self):
        wrong_field = [query("Bad", severity="low", field="no_such_field"), self.queries[-1]]
        # Valid field and operator, unusable value: only the compiler refuses it.
        wrong_value = [query("Bad", severity="low", field="source_num_hosts", value="many"),
                       self.queries[-1]]
        wrong_model = [query("Bad", severity="low"), self.queries[-1]]
        wrong_model[0]["canonical_query"] = {
            "model": "integrations.Zone", "operator": "and",
            "clauses": [{"field": "name", "op": "eq", "value": "x"}]}
        for payload, reason in (
                (b"not json", "not valid JSON"),
                (b"[]", "must be a JSON object"),
                (self.payload(control_id="PAN-POL-001"), "This file is for PAN-POL-001"),
                (self.payload(type="other"), "type must be"),
                (self.payload(queries=self.queries[:2]), "exactly one active baseline"),
                (self.payload(queries=self.queries + self.queries[:1]), "duplicate query name"),
                (self.payload(queries=wrong_field), "no_such_field"),
                (self.payload(queries=wrong_value), "must be an integer"),
                (self.payload(queries=wrong_model), "integrations.Zone")):
            with self.subTest(reason=reason):
                self.assertContains(self.upload(payload), reason)
        self.assertEqual(["Old", "Baseline"], self.names())

    def test_import_is_refused_while_the_queries_or_findings_are_in_use(self):
        for busy in ("findings_run_in_progress", "artifact_store.build_in_progress",
                     "integration_work_in_progress"):
            with self.subTest(busy=busy), mock.patch(f"assessments.views.{busy}",
                                                     return_value=True):
                page = self.client.post(self.url, {"payload": json.dumps(self.payload())})
                self.assertContains(page, "Import once it finishes")
        self.assertEqual(["Old", "Baseline"], self.names())
