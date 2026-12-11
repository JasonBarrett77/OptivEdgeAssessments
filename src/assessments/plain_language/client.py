"""The call to Claude.

ONE JOB: send a system prompt and a request, get back the JSON object the schema describes.
Everything about what to send is in `prompting.py` and `schema.py`; everything about what to
do with the answer is in `translator.py`. This module is the only place that knows a
provider exists, which is what makes the rest of the feature testable without one.

WHAT THIS REPLACED, and why none of it was kept: a hand-rolled OpenAI client over `urllib`
that owned its own error parsing, its own retry-free failure handling and its own
output-text extraction. The SDK does all three, and does the first and third better - it
retries what retrying can help, and raises errors the view can tell apart instead of one
string. The retired client also read its key from `_scratch.openai_key`, a module that does
not exist in this checkout, so every submit raised ModuleNotFoundError behind a sidebar link
that looked live.

REQUEST SHAPE, and why each piece is there:

- `claude-opus-5-5`, the current Opus. Writing a correct query out of an ambiguous sentence is
  the intelligence-sensitive part of this feature; a wrong query puts wrong rows in front of
  somebody as findings.
- adaptive thinking, which is the only mode this model takes - `disabled` and a token budget
  both return a 400 at every effort level.
- effort set EXPLICITLY. This model defaults to `medium`, a level below the one its
  predecessor defaulted to, so leaving it out would quietly lower it. The default here is
  `high`; it is a setting because the right level is a property of the estate, not of the code.
- structured outputs, so the reply parses. The schema is the query language itself, so a reply
  that satisfies it cannot name a field that does not exist.
- the beta `fallbacks` parameter, so a safety decline on one model continues on another rather
  than failing the person's request. This is why the call goes through `beta.messages`.
- `cache_control` on the system prompt. It is byte-identical per model, so it is cacheable in
  principle - though at a median 800 tokens most models' prompts sit under the minimum
  cacheable prefix, so expect this to bite on the large models and do nothing on the small
  ones. It costs nothing when it does nothing.
- NOT streaming. The reply is one small JSON object; streaming exists to keep a long
  generation from hitting a request timeout, and there is nothing long here.
"""

from __future__ import annotations

import importlib.util
import json
from dataclasses import dataclass
from typing import Any

from assessments.plain_language.exceptions import (
    QueryWriterRefusedError,
    QueryWriterRequestError,
    QueryWriterSdkMissingError,
)


#: The model this is written against. Named here rather than in settings because the request
#: shape above is specific to it - see the module docstring on thinking and effort.
DEFAULT_MODEL = "claude-opus-5-5"

#: Writing a query is intelligence-sensitive, and this model's own default is a level lower.
DEFAULT_EFFORT = "high"

#: The reply is a single small JSON object. This is headroom, not an expectation.
MAX_TOKENS = 16000

#: Routes a safety decline to another model by category, so no model list is maintained here.
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _load_sdk():
    """Import the Anthropic SDK at call time, never at module import time.

    THE SITE WILL NOT LOAD OTHERWISE. This module is reached from the URLconf -
    `urls.py` imports `plain_language/views.py`, which imports this - so a module-level
    `import anthropic` makes the package a hard dependency of every page in the app,
    including the ones that have nothing to do with writing a query.

    Jason hit this on 2026-12-10 in an environment with no `anthropic` installed: `manage.py
    migrate` died inside Django's URL check with ModuleNotFoundError, before it reached a
    single migration. His requirement, in his words, is that the library not load until an
    API key is defined - and that is what deferring it here achieves, because the only
    caller, `views._build_client`, constructs a client only after `is_configured` passes.

    Restricted environments are the point of Copy Prompt, so the error says to use it rather
    than only reporting that an import failed.
    """
    try:
        import anthropic
    except ImportError as exc:
        raise QueryWriterSdkMissingError(
            "The anthropic package is not installed in this environment, so a query cannot "
            "be written here. Use Copy Prompt and paste the answer into the builder instead."
        ) from exc
    return anthropic


def sdk_is_available() -> bool:
    """Whether the SDK could be imported, WITHOUT importing it.

    `find_spec` locates the package on the path and stops there - it does not execute the
    module - so a page can warn that writing a query will fail before anybody submits, and
    still honour the rule that this library loads only when a key is used.

    The page needs this because a stored key and an absent package look identical until the
    submit fails: that is exactly how Jason was told his key was missing when it was not.
    """
    return importlib.util.find_spec("anthropic") is not None


@dataclass(frozen=True)
class QueryWriterReply:
    """What came back, parsed, with what it cost."""

    payload: dict[str, Any]
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0


class ClaudeQueryWriterClient:
    """Sends one request and parses one reply.

    Constructed with an explicit key rather than reading the environment: the key lives in the
    app's own settings row, and a client that silently fell back to an environment variable
    would make "which credential did that request use" unanswerable from the app.
    """

    def __init__(
        self,
        *,
        api_key: str,
        model: str = DEFAULT_MODEL,
        effort: str = DEFAULT_EFFORT,
        timeout_seconds: float = 180.0,
    ):
        if not api_key:
            raise QueryWriterRequestError("No Claude API key was supplied.")
        self.model = model or DEFAULT_MODEL
        self.effort = effort or DEFAULT_EFFORT
        # Held on the instance so the error classes below resolve without a second import.
        self._sdk = _load_sdk()
        self._client = self._sdk.Anthropic(api_key=api_key, timeout=timeout_seconds)

    def generate_structured_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_format: dict[str, Any],
    ) -> QueryWriterReply:
        sdk = self._sdk
        try:
            response = self._client.beta.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                betas=[_FALLBACK_BETA],
                fallbacks="default",
                thinking={"type": "adaptive"},
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", **response_format},
                },
                system=[
                    {
                        "type": "text",
                        "text": system_prompt,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                messages=[{"role": "user", "content": user_prompt}],
            )
        except sdk.AuthenticationError as exc:
            raise QueryWriterRequestError(
                "Claude rejected the API key. Check it on the AI Query Writer settings page."
            ) from exc
        except sdk.PermissionDeniedError as exc:
            raise QueryWriterRequestError(
                "The API key is valid but not permitted to use this model."
            ) from exc
        except sdk.RateLimitError as exc:
            raise QueryWriterRequestError(
                "Claude is rate limiting this key. Try again in a moment."
            ) from exc
        except sdk.APIConnectionError as exc:
            # The restricted environments Jason named land here. Say what to do instead
            # rather than only that it failed.
            raise QueryWriterRequestError(
                "Could not reach Claude from this machine. Use Copy Prompt and paste the "
                "answer into the builder instead."
            ) from exc
        except sdk.APIStatusError as exc:
            raise QueryWriterRequestError(
                f"Claude returned an error ({exc.status_code}): {exc.message}"
            ) from exc

        # Before reading content: a safety decline is an HTTP 200 whose content does not
        # follow the schema. Reading it first would raise a JSON error and report a parsing
        # problem for what is actually a refusal.
        if response.stop_reason == "refusal":
            detail = ""
            stop_details = getattr(response, "stop_details", None)
            if stop_details is not None:
                detail = getattr(stop_details, "explanation", "") or ""
            raise QueryWriterRefusedError(
                f"Claude declined to write this query. {detail}".strip()
            )

        if response.stop_reason == "max_tokens":
            raise QueryWriterRequestError(
                "Claude's answer was cut off before it finished. Try a shorter request."
            )

        text = next(
            (
                block.text
                for block in response.content
                if getattr(block, "type", "") == "text" and block.text.strip()
            ),
            "",
        )
        if not text:
            raise QueryWriterRequestError("Claude returned no answer to read.")

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise QueryWriterRequestError(
                "Claude's answer was not valid JSON."
            ) from exc
        if not isinstance(payload, dict):
            raise QueryWriterRequestError(
                "Claude's answer was valid JSON but not an object."
            )

        usage = getattr(response, "usage", None)
        return QueryWriterReply(
            payload=payload,
            model=getattr(response, "model", self.model),
            input_tokens=getattr(usage, "input_tokens", 0) or 0,
            output_tokens=getattr(usage, "output_tokens", 0) or 0,
            cached_input_tokens=getattr(usage, "cache_read_input_tokens", 0) or 0,
        )
