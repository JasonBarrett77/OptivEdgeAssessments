"""Forms for the AI query writer."""

from __future__ import annotations

import json

from django import forms

from assessments.forms import FORM_CONTROL_CLASS
from assessments.models import QueryWriterSettings
from assessments.search.registry import MODEL_REGISTRY


class QueryWriterRequestForm(forms.Form):
    """Describe the rows you want, and answer anything Claude asks about them.

    THREE FIELDS AND ONLY ONE IS TYPED NORMALLY. `request_text` is the request.
    `asked_questions` and `answers` carry the clarification round trip: when Claude asks
    something, the page re-renders with the questions in the hidden field and an empty answers
    box, so the second submit carries the original request, what was asked, and what was
    answered. Keeping the questions in the form rather than in the session means a person can
    have two of these pages open on two models without one overwriting the other's state.
    """

    model_label = forms.CharField(widget=forms.HiddenInput)
    request_text = forms.CharField(
        label="Describe the rows you want",
        widget=forms.Textarea(
            attrs={
                "class": f"min-h-40 w-full py-3 {FORM_CONTROL_CLASS}",
                "placeholder": (
                    "Examples:\n"
                    "- external dynamic lists whose content was never fetched\n"
                    "- address objects with more than 50000 hosts\n"
                    "- profiles that allow every user and have no second factor"
                ),
            }
        ),
        help_text=(
            "Plain language. Claude writes the query, and asks a question back only if your "
            "description could mean two different sets of rows."
        ),
    )
    asked_questions = forms.CharField(required=False, widget=forms.HiddenInput)
    #: The query the person arrived with, when they came from one. Hidden rather than shown in
    #: a box: this is not something to retype, and it has to survive the questions round trip
    #: or the second submit would turn an edit into a rewrite.
    current_query = forms.CharField(required=False, widget=forms.HiddenInput)
    answers = forms.CharField(
        required=False,
        label="Your answers",
        widget=forms.Textarea(
            attrs={
                "class": f"min-h-28 w-full py-3 {FORM_CONTROL_CLASS}",
                "placeholder": "Answer in a few words each.",
            }
        ),
    )

    def clean_model_label(self):
        model_label = self.cleaned_data["model_label"].strip()
        if model_label not in MODEL_REGISTRY:
            # Not a user error in practice - the page supplies this - but a query for a model
            # the registry does not know would build a prompt with no fields in it.
            raise forms.ValidationError(f"{model_label} is not a searchable model.")
        return model_label

    def clean_asked_questions(self):
        """The questions from the previous turn, as a list.

        Tolerant on purpose: this is round-tripped through a hidden field, and a malformed
        value should lose the questions rather than refuse the request the person typed.
        """
        raw = (self.cleaned_data.get("asked_questions") or "").strip()
        if not raw:
            return []
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return []
        if not isinstance(parsed, list):
            return []
        return [str(item) for item in parsed if str(item).strip()]

    def clean_current_query(self):
        """The query being edited, as a dict - or nothing, which means write a new one.

        REFUSED RATHER THAN IGNORED when it is present and wrong. `asked_questions` above is
        tolerant because losing it costs a round trip; losing this costs every clause the
        person started with, and they would see a plausible query rather than an error. A
        query for another model is the same failure the explorer already refuses by name: its
        fields do not exist here, so an edit of it could only be a rewrite wearing its words.
        """
        return (self.cleaned_data.get("current_query") or "").strip()

    def clean(self):
        """Parse the query being edited HERE, not in its own cleaner.

        A field cleaner raises against the field, and this field is hidden - the template
        renders no errors for a hidden input, so the page would have come back looking fine
        with the request silently refused. Raising from `clean` puts it among the non-field
        errors, which the page does show.
        """
        cleaned = super().clean()
        raw = (cleaned.get("current_query") or "").strip()
        if not raw:
            cleaned["current_query"] = None
            return cleaned

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise forms.ValidationError(
                "The query to edit could not be read. Go back to the builder and try again."
            ) from exc
        if not isinstance(parsed, dict):
            raise forms.ValidationError("The query to edit is not a query.")

        model_label = cleaned.get("model_label")
        stated = parsed.get("model")
        if model_label and stated and stated != model_label:
            raise forms.ValidationError(
                f"The query to edit targets {stated}, not {model_label}."
            )
        cleaned["current_query"] = parsed
        return cleaned

    def answers_block(self) -> str:
        """The questions and their answers, as the prompt should see them.

        Pairs them up when the count matches, so Claude reads its own question beside the
        answer. When it does not match - one block of prose answering three questions, which
        is what people actually type - the answers go through as written under the questions
        that were asked. Guessing which sentence answers which question would be worse.
        """
        questions = self.cleaned_data.get("asked_questions") or []
        answers_text = (self.cleaned_data.get("answers") or "").strip()
        if not answers_text:
            return ""
        if not questions:
            return answers_text

        answer_lines = [line.strip() for line in answers_text.splitlines() if line.strip()]
        if len(answer_lines) == len(questions):
            return "\n".join(
                f"Q: {question}\nA: {answer}"
                for question, answer in zip(questions, answer_lines)
            )
        asked = "\n".join(f"Q: {question}" for question in questions)
        return f"{asked}\nTheir answer:\n{answers_text}"


class QueryWriterSettingsForm(forms.ModelForm):
    """Set the Claude API key.

    THE KEY FIELD IS NOT PREFILLED, deliberately. A password input that renders the stored key
    would put it in the page source of every visit to this page, which is the one thing worth
    avoiding when the key is already in plaintext in the database. Leaving it blank on save
    keeps the stored key, so somebody changing only the effort level does not have to paste
    the key again.
    """

    api_key = forms.CharField(
        required=False,
        label="Claude API key",
        strip=True,
        widget=forms.PasswordInput(
            render_value=False,
            attrs={
                "class": f"w-full {FORM_CONTROL_CLASS}",
                "placeholder": "sk-ant-...",
                "autocomplete": "off",
            },
        ),
        help_text=(
            "Stored in this app's database in plaintext. Leave blank to keep the key "
            "already saved."
        ),
    )
    model_name = forms.CharField(
        required=False,
        label="Model",
        widget=forms.TextInput(
            attrs={"class": f"w-full {FORM_CONTROL_CLASS}", "placeholder": "claude-opus-5-5"}
        ),
        help_text="Leave blank for the model this feature is written against.",
    )
    effort = forms.ChoiceField(
        required=False,
        label="Effort",
        choices=[("", "Default (high)")] + list(QueryWriterSettings.Effort.choices),
        widget=forms.Select(attrs={"class": f"w-full {FORM_CONTROL_CLASS}"}),
        help_text="How hard Claude works on each query. Higher costs more and is slower.",
    )

    class Meta:
        model = QueryWriterSettings
        fields = ["api_key", "model_name", "effort"]

    def clean_api_key(self):
        """Blank means keep what is stored, not clear it.

        To actually remove a key there is a separate Remove Key button on the page, so
        clearing is something a person does on purpose rather than by leaving a field empty.
        """
        submitted = (self.cleaned_data.get("api_key") or "").strip()
        if not submitted:
            return self.instance.api_key
        return submitted
