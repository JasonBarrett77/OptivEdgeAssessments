"""Forms for assessment-facing CRUD surfaces."""

from django import forms

from assessments.models import Control, ControlQuery
from assessments.search.compiler import parse_search_payload
from assessments.search.exceptions import SearchSyntaxError
from assessments.search.registry import get_model_entry
from assessments.search.syntax import validate_search_payload


#: A query the create form has opened and nobody has written a clause into yet.
#: `views._default_query_for_control` produces exactly this, so it is the state EVERY
#: from-scratch query passes through, and refusing it would break creating one at all.
_DRAFT_ROOT_KEYS = {"model", "operator", "clauses"}


def _is_unwritten_draft(payload):
    """Whether this is the create form's opening state rather than a finished query.

    Told apart by its EMPTINESS AT THE ROOT and nothing else - a nested empty group is still
    refused, because nothing produces one by opening a form.
    """
    return (isinstance(payload, dict)
            and set(payload.keys()) == _DRAFT_ROOT_KEYS
            and payload.get("clauses") == []
            and payload.get("operator") in {"and", "or"})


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

        ONE THING IS DELIBERATELY NOT REFUSED: a root group with no clauses. That is what the
        create form OPENS with - see `views._default_query_for_control` - so every query written
        from scratch passes through it, and rejecting it would mean a new query could not be
        saved before its first clause existed. Such a query does match every row, which is worth
        refusing somewhere, but it was savable long before this validation existed and changing
        it alters the drafting flow and seven test fixtures; that is a decision of Jason's and is
        on the board, not something to slip into a paste feature. A NESTED empty group is still
        refused, because nothing produces one by opening a form.
        """
        value = self.cleaned_data["canonical_query"]
        try:
            if isinstance(value, dict):
                if _is_unwritten_draft(value):
                    # Still checked: a model nobody has heard of is wrong even in a draft.
                    get_model_entry(value["model"])
                else:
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
