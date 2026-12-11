"""Turn a sentence into a query, or into the questions that would let one be written.

THE LOOP, and why it is a loop: a model that names a field correctly can still pick an
operator that field does not take, or drop a condition the person stated. Both are caught
here, by the tool's own validator and by the per-model extra checks, and the error is sent
back for a second attempt. The retired OpenAI path worked this way and its tests prove the
repair turns a rejected first attempt into a usable query - that behavior is the reason this
is not a single call.

WHAT COUNTS AS A FAILURE WORTH REPAIRING: anything `validate_search_payload` rejects, plus,
for security rules only, the two extra checks that model already had - that a condition the
person stated did not vanish, and that a value matches the estate's own vocabulary when the
estate has a strong candidate. Those two are security-rule-specific by construction: the
concept checks are hand-written regexes about sources, destinations and zones, and the
vocabulary check reads an index that exists for security rules and no other model. They are
applied where they are true and not faked elsewhere.

ASKING ONCE IS ALLOWED; ASKING TWICE IS NOT. A reply whose outcome is "questions" ends the
loop and comes back as questions - but only on the first round. Once the person has answered,
a further questions reply is spent as a failed attempt instead, because a second round of
questions is the thing Jason asked to be suppressed: a model being conversationally helpful
rather than one that genuinely cannot write the query. The empty query that rides alongside a
questions reply is never read -
an empty `and` group matches every row, which is the defect P646 closed in the form.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from assessments.plain_language.client import QueryWriterReply
from assessments.plain_language.exceptions import (
    PlainLanguageQueryError,
    QueryWriterInvalidQueryError,
)
from assessments.plain_language.prompting import (
    build_repair_prompt,
    build_request_prompt,
    build_system_prompt,
)
from assessments.plain_language.schema import DEFAULT_MAX_DEPTH, build_reply_schema
from assessments.search.compiler import compile_predicate
from assessments.search.exceptions import SearchSyntaxError
from assessments.search.registry import get_model_entry
from assessments.search.syntax import validate_search_payload


#: The model whose two extra checks exist. See the module docstring: both are written against
#: this model's vocabulary and cannot be generalized by renaming anything.
SECURITY_RULE_MODEL = "integrations.SecurityRule"

DEFAULT_MAX_ATTEMPTS = 3

#: A model that wants to ask more than this is not clarifying, it is interviewing. The schema
#: cannot express a maximum - structured outputs reject array length constraints - so the
#: prompt asks for at most three and this trims anything past it.
MAX_QUESTIONS = 3


@dataclass(frozen=True)
class WrittenQuery:
    """A query that validated, and what was assumed to write it."""

    canonical_query: dict
    notes: str = ""
    attempts: int = 1
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0


@dataclass(frozen=True)
class AskedQuestions:
    """The request did not say enough, and these would settle it."""

    questions: tuple[str, ...]
    notes: str = ""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0


@dataclass(frozen=True)
class QueryWriterPrompts:
    """Exactly what would be sent, for the copy-the-prompt path.

    Built by the same functions that build a real request, so what a person pastes into a chat
    session is not a rendering of the prompt - it is the prompt.
    """

    system_prompt: str
    request_prompt: str
    response_schema: dict
    model_label: str

    def as_copyable_text(self) -> str:
        """One block to paste into a chat session that has no access to this tool."""
        return "\n\n".join(
            [
                "=== INSTRUCTIONS ===",
                self.system_prompt,
                "=== THE JSON SHAPE YOUR ANSWER MUST TAKE ===",
                json.dumps(self.response_schema["schema"], indent=2, sort_keys=True),
                "=== THE REQUEST ===",
                self.request_prompt,
                "=== WHAT TO SEND BACK ===",
                "Reply with the JSON object only, no commentary around it. Paste it into the "
                "query builder's JSON panel.",
            ]
        )


def build_prompts(
    model_label: str,
    request_text: str,
    *,
    answers: str = "",
    current_query: dict | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> QueryWriterPrompts:
    """What would be sent for this request, without sending it.

    `current_query` is here for the same reason it is on `write_query`: Copy Prompt exists so
    a restricted environment gets the SAME request, and a copied prompt that silently dropped
    the query being edited would send somebody to a chat session to be told to write one from
    scratch.
    """
    return QueryWriterPrompts(
        system_prompt=build_system_prompt(model_label),
        request_prompt=build_request_prompt(
            request_text,
            answers=answers,
            grounding_context=_grounding_context(model_label, request_text),
            current_query_json=(
                json.dumps(current_query, indent=2, sort_keys=True) if current_query else ""
            ),
        ),
        response_schema=build_reply_schema(model_label, max_depth=max_depth),
        model_label=model_label,
    )


def _grounding_context(model_label: str, request_text: str) -> str:
    """The estate's own names for things the request mentions, where an index exists.

    Only security rules has one. Returning "" elsewhere is correct rather than a gap: without
    an index there is nothing true to say, and inventing candidate values would be worse than
    sending none.
    """
    if model_label != SECURITY_RULE_MODEL:
        return ""
    from assessments.plain_language.security_rules.grounding import build_grounding_context

    try:
        return build_grounding_context(request_text)
    except Exception:
        # The index is a convenience. A missing table or an unmigrated database must not stop
        # a query being written - it only means the prompt carries no local vocabulary.
        return ""


def _compiles(model_label: str, canonical_query: dict) -> None:
    """Prove the query would actually run, not merely that it parses.

    WHY VALIDATING WAS NOT ENOUGH, found 2026-12-10 by compiling one plausible query per model
    and watching 44 of 75 fail: `validate_search_payload` checks the shape and the field and
    operator names, and the per-model compiler checks the VALUE TYPE. A boolean field handed
    the string "true" passes the first and fails the second with "search value must be a
    boolean". The retired path validated and never compiled, so that whole class of wrong
    answer reached the builder as a query that then refused to run.

    `compile_predicate` builds the predicate and does not touch the database, so this is a
    pure check - and it is the same call the explorer makes when it applies the query, which
    is the point: the loop now fails on exactly what the page would fail on.
    """
    compile_predicate(get_model_entry(model_label)["model_class"], canonical_query)


def _run_extra_checks(model_label: str, canonical_query: dict, request_text: str) -> None:
    """The per-model checks that go beyond "is this valid query JSON".

    Raises SearchSyntaxError, so the loop treats a dropped condition exactly as it treats a
    bad operator: send the complaint back and let the next attempt fix it.
    """
    if model_label != SECURITY_RULE_MODEL:
        return

    from assessments.plain_language.security_rules.concepts import (
        detect_request_concepts,
        validate_detected_concepts,
    )
    from assessments.plain_language.security_rules.grounding import find_grounded_candidates
    from assessments.plain_language.security_rules.checks import (
        STRONG_GROUNDING_SCORE,
        collect_clause_fields,
        collect_clause_values_by_field,
        validate_grounded_value_alignment,
    )

    try:
        candidates = find_grounded_candidates(request_text)
    except Exception:
        candidates = {}

    concepts = detect_request_concepts(
        request_text, candidates, strong_grounding_score=STRONG_GROUNDING_SCORE
    )
    validate_detected_concepts(
        concepts,
        collect_clause_fields(canonical_query),
        collect_clause_values_by_field(canonical_query),
    )
    validate_grounded_value_alignment(canonical_query, candidates)


def _read_questions(payload: dict) -> tuple[str, ...]:
    raw = payload.get("questions") or []
    if not isinstance(raw, list):
        return ()
    asked = [str(item).strip() for item in raw if str(item).strip()]
    return tuple(asked[:MAX_QUESTIONS])


def write_query(
    model_label: str,
    request_text: str,
    *,
    client,
    answers: str = "",
    current_query: dict | None = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> WrittenQuery | AskedQuestions:
    """Write a query for `request_text`, or come back with questions.

    `client` is required rather than defaulted: the key lives in a settings row, so the caller
    is the only thing that knows whether the feature is configured. A default would turn "not
    set up yet" into a failure inside the loop.
    """
    trimmed = request_text.strip()
    if not trimmed:
        raise PlainLanguageQueryError("Describe the query you want before submitting.")

    system_prompt = build_system_prompt(model_label)
    response_schema = build_reply_schema(model_label, max_depth=max_depth)
    grounding_context = _grounding_context(model_label, trimmed)
    # Sorted keys and indented, because the model is asked to leave untouched clauses
    # byte-identical and this is the text it is being asked to match.
    current_query_json = (
        json.dumps(current_query, indent=2, sort_keys=True) if current_query else ""
    )

    previous: QueryWriterReply | None = None
    last_error: str | None = None

    for attempt in range(1, max_attempts + 1):
        if attempt == 1:
            user_prompt = build_request_prompt(
                trimmed,
                answers=answers,
                grounding_context=grounding_context,
                current_query_json=current_query_json,
            )
        else:
            user_prompt = build_repair_prompt(
                request_text=trimmed,
                previous_query_json=json.dumps(
                    (previous.payload or {}).get("query", {}), indent=2, sort_keys=True
                ),
                validation_error=last_error or "Unknown validation error.",
                answers=answers,
                grounding_context=grounding_context,
                current_query_json=current_query_json,
            )

        reply = client.generate_structured_json(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=response_schema,
        )
        previous = reply
        notes = str(reply.payload.get("notes") or "").strip()

        if reply.payload.get("outcome") == "questions":
            asked = _read_questions(reply.payload)
            if asked and answers.strip():
                # THE INTERVIEW IS OVER. The person has already answered a round of
                # questions, and asking a second round is the assistant reflex Jason named on
                # 2026-12-10: a chat keeps the conversation going, but here every question
                # costs another trip through a form. The prompt tells the model not to; this
                # makes it so. Said once, plainly, and then the attempt is spent - so a model
                # that insists either writes the query or runs out of attempts, and the
                # person gets "could not write it" rather than a third interrogation.
                last_error = (
                    "You already asked, and the person answered. Do not ask again. Write the"
                    " best query you can from what they said, and put anything you had to"
                    " assume in notes."
                )
                continue
            if asked:
                return AskedQuestions(
                    questions=asked,
                    notes=notes,
                    model=reply.model,
                    input_tokens=reply.input_tokens,
                    output_tokens=reply.output_tokens,
                    cached_input_tokens=reply.cached_input_tokens,
                )
            # Said it wanted to ask and then asked nothing. Treat it as a failed attempt
            # rather than returning an empty question list the page cannot render - and
            # never fall through to the empty query that rides alongside.
            last_error = (
                "You set outcome to questions but asked none. Either ask a question or "
                "write the query."
            )
            continue

        try:
            canonical_query = validate_search_payload(reply.payload.get("query"))
            _compiles(model_label, canonical_query)
            _run_extra_checks(model_label, canonical_query, trimmed)
        except SearchSyntaxError as exc:
            last_error = str(exc)
            if attempt == max_attempts:
                raise QueryWriterInvalidQueryError(
                    f"Claude could not write a valid query for this request: {last_error}"
                ) from exc
            continue

        return WrittenQuery(
            canonical_query=canonical_query,
            notes=notes,
            attempts=attempt,
            model=reply.model,
            input_tokens=reply.input_tokens,
            output_tokens=reply.output_tokens,
            cached_input_tokens=reply.cached_input_tokens,
        )

    raise QueryWriterInvalidQueryError(
        f"Claude could not write a valid query for this request: "
        f"{last_error or 'no valid answer after every attempt.'}"
    )
