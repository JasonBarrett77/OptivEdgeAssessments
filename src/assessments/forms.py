"""Forms for assessment-facing CRUD surfaces."""

from django import forms

from assessments.models import Control, ControlQuery
from assessments.search.compiler import parse_search_payload
from assessments.search.exceptions import SearchSyntaxError
from assessments.search.syntax import validate_search_payload


FORM_CONTROL_CLASS = (
    "border border-slate-200 bg-white px-3 text-sm text-slate-800 "
    "placeholder:text-slate-400 focus:border-blue-300 focus:outline-none "
    "focus:ring-2 focus:ring-blue-500/20"
)


class ControlForm(forms.ModelForm):
    class Meta:
        model = Control
        fields = [
            "control_id",
            "name",
            "control_type",
            "description",
            "rationale",
            "audit",
            "remediation",
            "default_severity",
            "implementation_version",
            "is_active",
        ]
        widgets = {
            "control_id": forms.TextInput(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS} font-mono",
                }
            ),
            "name": forms.TextInput(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "control_type": forms.Select(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "description": forms.Textarea(
                attrs={
                    "class": f"min-h-24 py-2 {FORM_CONTROL_CLASS}",
                }
            ),
            "rationale": forms.Textarea(
                attrs={
                    "class": f"min-h-24 py-2 {FORM_CONTROL_CLASS}",
                }
            ),
            "audit": forms.Textarea(
                attrs={
                    "class": f"min-h-28 py-2 {FORM_CONTROL_CLASS}",
                }
            ),
            "remediation": forms.Textarea(
                attrs={
                    "class": f"min-h-28 py-2 {FORM_CONTROL_CLASS}",
                }
            ),
            "default_severity": forms.Select(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "implementation_version": forms.TextInput(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
        }
        labels = {
            "control_type": "Control Category",
        }


class ControlQueryForm(forms.ModelForm):
    class Meta:
        model = ControlQuery
        fields = [
            "control",
            "name",
            "short_description",
            "is_baseline",
            "adjusted_severity",
            # AFTER the severity, because that is the order the author thinks in: what grade does
            # this condition deserve, then where does it sit among the conditions already there.
            "precedence",
            "is_active",
            "canonical_query",
        ]
        widgets = {
            "control": forms.Select(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "name": forms.TextInput(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "short_description": forms.TextInput(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "adjusted_severity": forms.Select(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                }
            ),
            "precedence": forms.NumberInput(
                attrs={
                    "class": f"h-8 {FORM_CONTROL_CLASS}",
                    # Ten, matching the spacing migration 0070 seeded, so stepping the control
                    # lands between existing queries instead of colliding with one.
                    "step": "10",
                }
            ),
            "canonical_query": forms.Textarea(
                attrs={
                    "class": "min-h-72 w-full border border-slate-300 bg-white px-3 py-2 "
                    "font-mono text-[12px] text-slate-900 focus-visible:outline-hidden "
                    "focus-visible:ring-2 focus-visible:ring-blue-500/20",
                    "rows": 18,
                }
            ),
        }

    def __init__(self, *args, control=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.control = control
        self.fields["short_description"].label = "Description"
        self.fields["adjusted_severity"].required = False
        self.fields["precedence"].label = "Order"
        # NOT REQUIRED, AND LAST BY DEFAULT. `precedence` is a plain IntegerField on the model, so
        # leaving it required would have refused every POST that predates it - measured, six
        # tests and every saved query in any script or automation that posts this form. More
        # importantly it would make an author choose a position before they know whether the
        # query overlaps anything. Omitted, `clean` puts the query at the END of its control's
        # order, which is the safe end: a new calibration cannot take rows away from one that is
        # already there and cannot quietly lower a grade. It is the same place a new rule goes
        # when you add it to a rulebase.
        self.fields["precedence"].required = False

    def clean_canonical_query(self):
        """Validate the payload WHATEVER SHAPE IT ARRIVES IN.

        `canonical_query` is a JSONField, so Django has already turned pasted text into a dict
        by the time this runs and the `isinstance` branch below always won for a paste. That
        branch used to return the dict untouched - no field names checked, no operators checked,
        no model checked - while the string branch went through `parse_search_payload`, which
        validates. So the two paths disagreed about whether a query had to be well formed, and
        the one an operator actually uses was the one that did not.

        MEASURED 2026-12-09 by POSTing to the form: a made-up field name, a made-up operator, an
        empty clause list and a nested group carrying its own `model` key ALL SAVED CLEAN. A
        query saved that way looks accepted and then contributes nothing, because the run reports
        only HOW MANY queries failed to compile and never which - so the first sign of trouble is
        a control that quietly under-reports.

        That gap mattered more from 2026-12-10, when the builder's JSON panel became editable so
        that a query written in a chat session can be pasted straight in (Jason: *"I plan to use
        an AI session to write queries"*). Pasting is now the normal way a complex query arrives,
        and unvalidated paste is the one path where a wrong field name is invisible.

        VALIDATED FOR THE SIDE EFFECT, AND STORED AS GIVEN. `validate_search_payload` returns a
        normalized copy that spells out `negated`, `case_sensitive` and `include_any` on every
        clause, and storing that copy would have been wrong: `controls_catalog/drift.py` hashes
        `canonical_query` RAW, through `json.dumps(..., sort_keys=True)`, while the shipped
        catalogue stores clauses compactly. A query saved here in its verbose form would hash
        differently from the identical query in `seed.json` and report drift that does not
        exist. So the payload goes to the row exactly as it arrived.

        A CLAUSE-LESS ROOT GROUP IS REFUSED TOO, which it was not when this validation first
        landed. The compiler reads an empty `and` group as NO CONSTRAINT, so such a query
        matches every object of its model and turns each one into a finding at the control's
        severity - the cheapest route to a page of false findings, and `rules.md` ranks a false
        finding as the worst outcome here. It was allowed for one release because
        `views._default_query_for_control` OPENED the create form on exactly that state, so
        refusing it broke creating a query at all. Jason settled it 2026-12-10 (P646a): the
        default now carries one starter clause, the same one the visual builder makes, so both
        surfaces refuse a query that constrains nothing and creating one still works.
        """
        value = self.cleaned_data["canonical_query"]
        try:
            if isinstance(value, dict):
                validate_search_payload(value)
                payload = value
            else:
                payload = parse_search_payload(value)
        except SearchSyntaxError as exc:
            raise forms.ValidationError(str(exc)) from exc

        if payload is None:
            raise forms.ValidationError("Canonical query JSON is required.")
        return payload

    def clean(self):
        cleaned_data = super().clean()
        if cleaned_data.get("is_baseline"):
            cleaned_data["adjusted_severity"] = None

        # AN OMITTED ORDER IS LEFT AS None DELIBERATELY. `ControlQuery.save` places an unplaced
        # calibration at the end of its control's order, and doing it there rather than here is
        # what makes the catalogue importer, a test and this form behave the same way. Placing
        # it here as well would mean two rules to keep in step.
        control = cleaned_data.get("control")
        canonical_query = cleaned_data.get("canonical_query")
        if control and isinstance(canonical_query, dict):
            query_model = canonical_query.get("model")
            expected = control.target_model or None
            if expected and query_model != expected:
                self.add_error(
                    "canonical_query",
                    f"A {control.get_control_type_display()} control requires a "
                    f"{expected} query, but this query targets {query_model}.",
                )

        return cleaned_data


class CatalogCreateForm(forms.Form):
    label = forms.CharField(
        max_length=255,
        widget=forms.TextInput(
            attrs={
                "class": f"h-8 {FORM_CONTROL_CLASS}",
            }
        ),
    )
    version = forms.CharField(
        max_length=64,
        initial="v1",
        widget=forms.TextInput(
            attrs={
                "class": f"h-8 {FORM_CONTROL_CLASS} font-mono",
            }
        ),
    )
    description = forms.CharField(
        required=False,
        widget=forms.Textarea(
            attrs={
                "class": f"min-h-24 py-2 {FORM_CONTROL_CLASS}",
            }
        ),
    )
