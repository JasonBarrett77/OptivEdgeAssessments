"""Pages for the AI query writer.

THREE THINGS THIS PAGE DOES, and the second is the one that makes the feature usable in the
environments Jason named:

1. Write Query - send the request to Claude and open the result in the builder.
2. Copy Prompt - render exactly what WOULD be sent, for a machine that cannot reach the API.
   It is the same prompt, built by the same functions, so it is not a rendering of the request
   but the request itself. The answer comes back through the builder's JSON panel, which is
   where pasted query JSON already goes and is already validated on save.
3. Ask back - when the request could mean two different sets of rows, show Claude's questions
   and take the answers, then try again with both.

COPY PROMPT WORKS WITH NO KEY SET. That is the point of it: a machine with no API access has
no key to set, and a page that demanded one before showing the prompt would lock out the
exact case the feature exists for.
"""

from __future__ import annotations

import json

from django.contrib import messages
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.generic import View
from django.views.generic.edit import FormView

from assessments.configuration_results import query_results_url
from assessments.models import ConfigurationSearchState, QueryWriterSettings
from assessments.plain_language.client import (
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    ClaudeQueryWriterClient,
)
from assessments.plain_language.exceptions import (
    PlainLanguageQueryError,
    QueryWriterNotConfiguredError,
)
from assessments.plain_language.forms import (
    QueryWriterRequestForm,
    QueryWriterSettingsForm,
)
from assessments.plain_language.translator import (
    AskedQuestions,
    WrittenQuery,
    build_prompts,
    write_query,
)
from assessments.search.registry import MODEL_REGISTRY


#: Where a request with no model named goes. Security rules is the model the retired page
#: covered, so a bookmark to the old URL still lands somewhere that works.
FALLBACK_MODEL = "integrations.SecurityRule"


def builder_url(model_label: str, search_state_token: str = "") -> str:
    """The builder page for `model_label`, opened on its query panel.

    Routes by the model, not by a hard-coded page: `query_results_url` already follows the
    query's own model, which is what lets this work for all 75 of them rather than only the
    one the retired page knew about.
    """
    url = f"{query_results_url({'model': model_label})}?edit_search=1"
    if search_state_token:
        return f"{url}&search_state={search_state_token}"
    return url


def _build_client() -> ClaudeQueryWriterClient:
    settings_row = QueryWriterSettings.singleton()
    if not settings_row.is_configured:
        raise QueryWriterNotConfiguredError(
            "No Claude API key is set for the query writer."
        )
    return ClaudeQueryWriterClient(
        api_key=settings_row.api_key.strip(),
        model=settings_row.model_name.strip() or DEFAULT_MODEL,
        effort=settings_row.effort.strip() or DEFAULT_EFFORT,
    )


class QueryWriterView(FormView):
    template_name = "assessments/plain_language/query_writer.html"
    form_class = QueryWriterRequestForm

    def _model_label(self) -> str:
        requested = (
            self.request.POST.get("model_label")
            or self.request.GET.get("model")
            or ""
        ).strip()
        return requested if requested in MODEL_REGISTRY else FALLBACK_MODEL

    def get_initial(self):
        initial = super().get_initial()
        initial["model_label"] = self._model_label()

        token = self.request.GET.get("search_state", "").strip()
        if token:
            # Arriving from the builder's Edit Prompt button: the words that produced the
            # query in front of them, so editing the request means editing what they wrote
            # rather than starting again.
            search_state = get_object_or_404(ConfigurationSearchState, token=token)
            if search_state.query_text:
                initial["request_text"] = search_state.query_text
        return initial

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        model_label = self._model_label()
        settings_row = QueryWriterSettings.singleton()
        context.update(
            {
                "model_label": model_label,
                "model_short_name": model_label.split(".")[-1],
                "builder_url": builder_url(
                    model_label, self.request.GET.get("search_state", "").strip()
                ),
                "settings_url": reverse("assessment_query_writer_settings"),
                "is_configured": settings_row.is_configured,
                "searchable_models": sorted(MODEL_REGISTRY),
            }
        )
        context.setdefault("asked_questions", [])
        context.setdefault("copied_prompt", "")
        context.setdefault("notes", "")
        return context

    def form_valid(self, form):
        model_label = form.cleaned_data["model_label"]
        request_text = form.cleaned_data["request_text"]
        answers = form.answers_block()

        if self.request.POST.get("action") == "copy":
            return self._render_copied_prompt(form, model_label, request_text, answers)

        try:
            client = _build_client()
        except QueryWriterNotConfiguredError:
            form.add_error(
                None,
                "No Claude API key is set. Set one on the settings page, or use Copy Prompt "
                "and paste the answer into the builder.",
            )
            return self.form_invalid(form)

        try:
            outcome = write_query(
                model_label, request_text, client=client, answers=answers
            )
        except PlainLanguageQueryError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)

        if isinstance(outcome, AskedQuestions):
            return self._render_questions(form, outcome)

        return self._open_in_builder(model_label, request_text, outcome)

    def _render_copied_prompt(self, form, model_label, request_text, answers):
        prompts = build_prompts(model_label, request_text, answers=answers)
        context = self.get_context_data(form=form)
        context["copied_prompt"] = prompts.as_copyable_text()
        return self.render_to_response(context)

    def _render_questions(self, form, outcome: AskedQuestions):
        """Put the questions on the page with the request still in the box.

        The form is re-bound with the questions in the hidden field and the answers box
        cleared, so the next submit carries all three: what they asked for, what Claude asked
        back, and what they said.
        """
        data = form.data.copy()
        data["asked_questions"] = json.dumps(list(outcome.questions))
        data["answers"] = ""
        refreshed = QueryWriterRequestForm(data=data)
        refreshed.is_valid()

        context = self.get_context_data(form=refreshed)
        context["asked_questions"] = list(outcome.questions)
        context["notes"] = outcome.notes
        return self.render_to_response(context)

    def _open_in_builder(self, model_label, request_text, outcome: WrittenQuery):
        # `query_text` is what the builder's Edit Prompt button reads to come back here with
        # the original wording. Storing the request rather than the answers block keeps that
        # round trip showing what the person typed.
        search_state = ConfigurationSearchState.objects.create(
            model_label=model_label,
            query_text=request_text,
            canonical_query=outcome.canonical_query,
            # Not a flash message: base.html renders none. See the field's own comment.
            writer_notes=outcome.notes,
        )
        return HttpResponseRedirect(
            builder_url(model_label, str(search_state.token))
        )


class QueryWriterSettingsView(FormView):
    template_name = "assessments/plain_language/query_writer_settings.html"
    form_class = QueryWriterSettingsForm

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["instance"] = QueryWriterSettings.singleton()
        return kwargs

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        settings_row = QueryWriterSettings.singleton()
        context.update(
            {
                "settings_row": settings_row,
                # The mask, never the key. See QueryWriterSettings.masked_api_key.
                "masked_api_key": settings_row.masked_api_key,
                "default_model": DEFAULT_MODEL,
                "default_effort": DEFAULT_EFFORT,
                "query_writer_url": reverse("assessment_query_writer"),
            }
        )
        return context

    def form_valid(self, form):
        form.save()
        messages.success(self.request, "Query writer settings saved.")
        return redirect("assessment_query_writer_settings")


class QueryWriterKeyRemoveView(View):
    """Clear the stored key.

    Its own view and its own button because `QueryWriterSettingsForm` treats a blank key field
    as "keep the stored key" - which is what somebody changing only the effort level wants.
    Removing a key is then something done on purpose rather than by submitting an empty box.
    """

    def post(self, request, *args, **kwargs):
        settings_row = QueryWriterSettings.singleton()
        settings_row.api_key = ""
        settings_row.save()
        messages.success(request, "Claude API key removed.")
        return redirect("assessment_query_writer_settings")
