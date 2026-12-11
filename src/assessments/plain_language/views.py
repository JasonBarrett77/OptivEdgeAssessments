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
from types import SimpleNamespace

from django.contrib import messages
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.generic import View
from django.views.generic.edit import FormView

from assessments.configuration_results import query_results_url
from assessments.models import (
    ConfigurationSearchState,
    ControlQuery,
    QueryWriterSettings,
)
from assessments.plain_language.client import (
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    ClaudeQueryWriterClient,
    sdk_is_available,
)
from assessments.plain_language.exceptions import (
    PlainLanguageQueryError,
    QueryWriterNotConfiguredError,
    QueryWriterSdkMissingError,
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

        existing = self._existing_query(initial["model_label"])
        if existing is not None:
            if existing.query_text:
                # EDIT PROMPT. Words that already describe the WHOLE query exist, so the box
                # opens on them and a change to them is a change to the description - the
                # model rewrites from the words, which is what editing a prompt means.
                #
                # Sending the query as well would make these fight: the words say "all the
                # rows I want" and the query would say "keep everything you were not asked
                # about", so rewriting the prompt into something different would come back
                # with clauses from the old question still in it.
                initial["request_text"] = existing.query_text
            else:
                # ASK AI. Nothing describes this query in words - it was built by hand or
                # seeded into a control - so whatever gets typed is a CHANGE to it, and the
                # query goes with it. Without this, starting a calibration from a seeded
                # query meant describing in prose conditions already written down exactly.
                initial["current_query"] = json.dumps(
                    existing.canonical_query, indent=2, sort_keys=True
                )
        return initial

    def _existing_query(self, model_label: str):
        """The query the person arrived from, however they arrived.

        TWO WAYS IN, because a query reaches the explorer two ways. `search_state` is a query
        somebody built or the writer wrote. `control_query` is a SEEDED query opened from a
        control - the calibration starting point, and the one Jason actually works from - and
        it has no state token, so supporting only the first would have left the common case
        writing from scratch.

        Returns something with `canonical_query` and `query_text`, or None. A query for
        another model returns None rather than raising: it cannot be edited here, and the
        writer still works - it writes a new one, which is what the empty box already meant.
        """
        token = self.request.GET.get("search_state", "").strip()
        if token:
            state = get_object_or_404(ConfigurationSearchState, token=token)
            if state.model_label != model_label:
                return None
            return state

        control_query_pk = self.request.GET.get("control_query", "").strip()
        if control_query_pk:
            try:
                saved = ControlQuery.objects.get(pk=int(control_query_pk))
            except (ControlQuery.DoesNotExist, ValueError, TypeError):
                return None
            if (saved.canonical_query or {}).get("model") != model_label:
                return None
            return SimpleNamespace(
                canonical_query=saved.canonical_query,
                # A seeded query was written in JSON, not asked for in words. There is nothing
                # to put in the request box, and inventing a description of it would put words
                # in the person's mouth that the model would then read as their intent.
                query_text="",
            )
        return None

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
                # A stored key and an absent package look identical until a submit fails,
                # which is how Jason was told his key was missing when it was not. `find_spec`
                # locates the package without importing it, so the page can warn first.
                "sdk_available": sdk_is_available(),
                # Shown above the box so somebody can see WHICH query their words will change.
                # Read from the bound form when there is one, so it survives the questions
                # round trip and a validation error rather than only being right on arrival.
                "editing_query": self._editing_query_json(context.get("form")),
                "searchable_models": sorted(MODEL_REGISTRY),
            }
        )
        context.setdefault("asked_questions", [])
        context.setdefault("copied_prompt", "")
        context.setdefault("notes", "")
        return context

    @staticmethod
    def _editing_query_json(form) -> str:
        """The query being edited, as the page should show it - or "".

        Taken from the form rather than from the URL because the page re-renders on a POST,
        when there is no `search_state` in the address bar at all: reading the URL would make
        the banner vanish the moment Claude asked a question.
        """
        if form is None:
            return ""
        if form.is_bound:
            return (form.data.get("current_query") or "").strip()
        return (form.initial.get("current_query") or "").strip()

    def form_valid(self, form):
        model_label = form.cleaned_data["model_label"]
        request_text = form.cleaned_data["request_text"]
        answers = form.answers_block()
        current_query = form.cleaned_data.get("current_query")

        if self.request.POST.get("action") == "copy":
            return self._render_copied_prompt(
                form, model_label, request_text, answers, current_query
            )

        try:
            client = _build_client()
        except QueryWriterSdkMissingError as exc:
            # ITS OWN MESSAGE, not ours. Catching the parent class alone told Jason his key
            # was missing on a machine where it was stored and the package was not - the
            # remedy he was given could not have worked. A missing library is not something
            # the settings page can fix, so the error has to say what it actually is.
            form.add_error(None, str(exc))
            return self.form_invalid(form)
        except QueryWriterNotConfiguredError:
            form.add_error(
                None,
                "No Claude API key is set. Set one on the settings page, or use Copy Prompt "
                "and paste the answer into the builder.",
            )
            return self.form_invalid(form)

        try:
            outcome = write_query(
                model_label,
                request_text,
                client=client,
                answers=answers,
                current_query=current_query,
            )
        except PlainLanguageQueryError as exc:
            form.add_error(None, str(exc))
            return self.form_invalid(form)

        if isinstance(outcome, AskedQuestions):
            return self._render_questions(form, outcome)

        return self._open_in_builder(model_label, request_text, outcome)

    def _render_copied_prompt(
        self, form, model_label, request_text, answers, current_query=None
    ):
        prompts = build_prompts(
            model_label, request_text, answers=answers, current_query=current_query
        )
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
