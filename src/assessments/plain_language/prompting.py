"""The words sent to the query writer.

THREE PARTS, in this order, and the order is what makes caching work: the general rules, the
per-model notes, then the field catalog. All three are a pure function of the model label, so
the whole system prompt is byte-identical for every request against one model and can be
cached. The person's request is the only thing that varies, and it goes in the user message.

WHERE THE GENERAL RULES CAME FROM: most of them are carried over from the retired OpenAI
prompt, which had been tuned against real requests - "preserve every explicit condition",
"never broaden by dropping a constraint", "do not invent fields". Those are about the query
language and the failure modes of writing one, not about a provider, so they moved across
unchanged. The security-rule-specific lines from that prompt - which of five semantic address
operators to reach for, when to prefer `vsys_display_name` over `provenance` - did NOT move
into the general rules, because they are wrong advice for the other 74 models. They are in
MODEL_NOTES, against the one model they are true of.

THE ASKING RULE is new, and Jason sharpened its intent on 2026-12-10: the point is not to
invite clarification when something is ambiguous, it is to SUPPRESS THE ASSISTANT REFLEX. A
model answering in a chat keeps the session moving - it confirms a reading it is already sure
of, offers alternatives, proposes an extra filter, asks whether you also want something
related. All of that is helpful in a conversation and useless here, where the only output that
matters is a query and every question costs the person another round trip through a form.

So the rule is written as a failure report rather than a question: asking means the query
could not be written. It names the moves to suppress, including the four openings that give
the reflex away ("would you like", "should I", "do you also", "just to confirm"), and it
fences `notes` off as well - otherwise the suggestion the model was told not to ask simply
reappears there.
"""

from __future__ import annotations

from assessments.plain_language.field_catalog import build_field_catalog_text


#: Notes that are true of one model and wrong elsewhere. Carried from the retired
#: security-rules prompt, where they had been tuned against real requests.
MODEL_NOTES = {
    "integrations.SecurityRule": (
        "Semantic source_address and destination_address rules:",
        "- matches: every address in the queried IPv4 host/CIDR/range must be matched by the rule.",
        "- includes: the effective resolved member set includes the queried IPv4 value.",
        "- exactly: at least one effective member equals the queried IPv4 value exactly.",
        "- intersects: any overlap with the queried IPv4 value.",
        "- equals: the merged effective IPv4 member set equals the queried IPv4 value exactly.",
        "- Semantic address values only support an IPv4 host, CIDR, range, or the literal value any.",
        "- include_any defaults to false. Set it true only when the person explicitly wants rules"
        " with any in the source or destination to count, or explicitly queries for any.",
        "When the request says a rule is 'in' or 'on' a short firewall context label such as edge,"
        " perimeter, access, application or enterprise, prefer vsys_display_name unless the person"
        " explicitly says device group or provenance.",
        "Use provenance only when the person explicitly asks about device-group or provenance labels.",
        "If the request refers to address object names, address group names, or raw address tokens,"
        " use source_address_name or destination_address_name.",
        "If the request refers to IPv4 hosts, CIDRs, ranges, or asks whether traffic would"
        " match, overlap or include an IP space, use source_address or destination_address.",
        "If the request refers to a destination object family such as sanctioned SaaS, internet"
        " services, portals, servers or endpoint groups, do not collapse that into an application"
        " clause; keep it as a destination_address_name or destination_address clause.",
    ),
}

_GENERAL_RULES = (
    "You write search queries for a firewall configuration assessment tool.",
    "A person describes the rows they want in plain language. You return canonical query JSON.",
    "",
    "HARD RULES, in order of importance:",
    "1. Use only the fields and operators listed below. Never invent a field, an operator or a key.",
    "2. The query's model must be exactly the model named below.",
    "3. Each field below states what its value must be. A field marked as taking a JSON"
    " boolean takes true or false unquoted; one marked as taking a number takes digits"
    " unquoted; one with allowed values takes one of them exactly. Everything else takes"
    " a string.",
    "4. Preserve every explicit condition in the request. If the request states several"
    " requirements, the query must encode all of them.",
    "5. Never broaden the query by dropping a condition the person stated. Returning extra rows"
    " because a condition was dropped is worse than returning none: somebody reads those rows as"
    " findings about a customer's firewall.",
    "6. Return the broadest query that is still correct. Do not narrow it with a condition the"
    " person did not state.",
    "7. Do not add empty groups or clauses that change nothing.",
    "8. Set negated true only when the request explicitly excludes or negates something.",
    "9. Set case_sensitive true only when the person explicitly asks for case-sensitive matching.",
    "",
    "ASKING IS A FAILURE REPORT, NOT A CONVERSATIONAL MOVE:",
    "Set outcome to \"questions\" only when you cannot write a query at all - when the request"
    " leaves out something you must have, and no reading of it lets you proceed. Asking means"
    " you failed to write the query. It is not a step in a conversation and not a courtesy.",
    "This is a form on a page, not a chat. There is no next turn to set up and nothing to keep"
    " moving along. The person asked for rows: either return the query that gets them, or say"
    " what you are missing.",
    "NEVER ask in order to be helpful. Specifically, do not:",
    "- confirm a reading you are already confident about",
    "- offer alternatives, or ask which of two queries they would rather have",
    "- suggest extra conditions, or ask whether they also want something related",
    "- ask them to narrow or broaden a request you can already answer",
    "- check a spelling, a letter case, or a value whose allowed set is listed below",
    "- ask which operator to use when one is the obvious reading of the words",
    "- raise anything that would not change which rows come back",
    "If you find yourself about to ask a question that begins \"would you like\", \"should I\","
    " \"do you also\" or \"just to confirm\", the answer is to write the query instead.",
    "When you do have to ask, ask only what blocks you - one question if one is enough, never"
    " more than three - and make each one answerable by a firewall engineer in a few words.",
    "`notes` IS FOR WHAT YOU ASSUMED, in one or two sentences, so the person can see what you"
    " decided without reading the JSON. It is not for suggestions, offers, next steps, or"
    " questions you decided not to ask.",
)


def build_system_prompt(model_label: str) -> str:
    """The standing instructions and the field catalog for one model.

    A pure function of the label, so it is byte-identical per model and safe to cache.
    """
    lines = [*_GENERAL_RULES, ""]

    model_notes = MODEL_NOTES.get(model_label)
    if model_notes:
        lines.extend(["NOTES FOR THIS MODEL:", *model_notes, ""])

    lines.extend(
        [
            f"THE MODEL IS: {model_label}",
            "",
            "FIELDS YOU MAY USE, with the operators each one accepts:",
            build_field_catalog_text(model_label),
        ]
    )
    return "\n".join(lines)


def build_request_prompt(
    request_text: str,
    *,
    answers: str = "",
    grounding_context: str = "",
) -> str:
    """The person's request, plus anything that has been established since.

    `answers` carries their reply to questions asked on an earlier turn. It is appended rather
    than merged into the request text, so the original wording stays visible to the model and
    to the person - the explorer's Edit Prompt button reads that same original text back.
    """
    lines = ["Write a query for this request:", "", request_text.strip()]

    if grounding_context:
        lines.extend(["", grounding_context.strip()])

    if answers.strip():
        lines.extend(
            [
                "",
                "You asked for clarification and the person answered:",
                answers.strip(),
                "",
                "Write the query now. Do not ask again - not to confirm their answer, not"
                " about something their answer brought to mind, not about anything. Write the"
                " best query their answer allows and put what you assumed in notes.",
            ]
        )
    return "\n".join(lines)


def build_repair_prompt(
    *,
    request_text: str,
    previous_query_json: str,
    validation_error: str,
    answers: str = "",
    grounding_context: str = "",
) -> str:
    """What to send after a query came back invalid.

    The error is the tool's own validator talking, so it names the field or operator at fault.
    Sending it back is what turns one bad attempt into a usable query rather than a failure the
    person has to work around.
    """
    lines = [
        "Your previous query was rejected. Fix it.",
        "",
        f"The request was: {request_text.strip()}",
    ]
    if answers.strip():
        lines.extend(["", "Their answers to your earlier questions:", answers.strip()])
    if grounding_context:
        lines.extend(["", grounding_context.strip()])
    lines.extend(
        [
            "",
            "What the validator said:",
            validation_error,
            "",
            "The query it rejected:",
            previous_query_json,
            "",
            "Return a corrected query. Do not switch to asking questions at this point unless the"
            " request itself turned out to be ambiguous rather than your query being wrong.",
        ]
    )
    return "\n".join(lines)
