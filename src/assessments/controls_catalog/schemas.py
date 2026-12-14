"""Validation for control catalog payloads and seed artifacts."""

from __future__ import annotations

import re

from django.core.exceptions import ValidationError

from assessments.models import Control
from assessments.search.exceptions import SearchSyntaxError
from assessments.search.syntax import validate_search_payload


CATALOG_PAYLOAD_TYPE = "optivedge.assessments.catalog"
CATALOG_SEED_TYPE = "optivedge.assessments.catalog_seed"
CONTROL_QUERIES_TYPE = "optivedge.assessments.control_queries"
SUPPORTED_SCHEMA_VERSION = "1.0"


def _raise_validation_error(message: str) -> None:
    raise ValidationError(message)


def _require_string(mapping: dict, key: str, *, context: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        _raise_validation_error(f"{context} must include a non-empty '{key}' string.")
    return value.strip()


def _require_bool(mapping: dict, key: str, *, context: str) -> bool:
    value = mapping.get(key)
    if not isinstance(value, bool):
        _raise_validation_error(f"{context} must include a boolean '{key}'.")
    return value


#: The longest a `short_remediation` may be. Measured on the built document 2026-11-06: at this
#: length the Summary of Findings table falls from about 12.6 pages to 5, and the Recommendation
#: column stops being what sets the height of any row - so a tighter cap would buy nothing.
SHORT_REMEDIATION_LIMIT = 100

#: What a client-facing recommendation must not contain. A backtick or an angle bracket is a
#: command or a UI path; a control id is this application's own vocabulary, which the Finding
#: column beside it already carries.
_NOT_FOR_A_CLIENT = (
    ("`", "a command or a quoted setting"),
    (">", "a UI path"),
)
_CONTROL_ID = re.compile(r"\b[A-Z]{2,4}-[A-Z]{2,5}-\d{3}\b")
#: A full stop that ends a sentence, as opposed to the one in `TLS 1.2`.
_SENTENCE_END = re.compile(r"\.(?:\s|$)")


def _validate_short_remediation(control_payload: dict, control_id: str, is_active: bool,
                                *, required: bool) -> str:
    """The one-sentence recommendation the health check document prints, and its rules.

    WHY IT IS CHECKED HERE. This is the only sentence of a control that a CLIENT reads - the
    Summary of Findings and Recommendations table, on the page after the executive summary - and
    the thing it replaced was `remediation`, which on 96 of the 218 controls opens with a CLI
    command or a UI path. A control added tomorrow with no short line, or with its full
    remediation pasted in, would put that straight back in front of a client. Refusing the
    CATALOG is what makes that impossible, rather than a test that a new control's author has
    to know to run.

    An INACTIVE control is exempt: it is graded by nothing, so it reaches no document.

    SO IS A SNAPSHOT, which is the reason `required` exists. `exporters.export_control_catalog`
    builds a payload out of the controls ALREADY IN THE DATABASE - `apply_catalog` takes one as
    a backup before it replaces them. On a deployment upgraded from a release before this field,
    those rows carry nothing, and refusing their snapshot would refuse the upgrade itself. A
    record of what is already there is not a proposal for what to ship. The FORMAT rules below
    still apply either way: a line that exists must be fit to print.
    """
    value = str(control_payload.get("short_remediation", "") or "").strip()
    context = f"Control '{control_id}'"
    if not value:
        if not is_active or not required:
            return ""
        _raise_validation_error(
            f"{context} must include a 'short_remediation': one imperative sentence of "
            f"{SHORT_REMEDIATION_LIMIT} characters or fewer, naming the change rather than the "
            f"steps. It is what a client reads in the health check document.")
    if len(value) > SHORT_REMEDIATION_LIMIT:
        _raise_validation_error(
            f"{context} has a 'short_remediation' of {len(value)} characters; the limit is "
            f"{SHORT_REMEDIATION_LIMIT}. The full instruction belongs in 'remediation'.")
    if len(_SENTENCE_END.findall(value)) != 1 or not value.endswith("."):
        _raise_validation_error(
            f"{context} must have a 'short_remediation' of exactly one sentence, ending in a "
            f"full stop.")
    for mark, what in _NOT_FOR_A_CLIENT:
        if mark in value:
            _raise_validation_error(
                f"{context} has {what} in its 'short_remediation'. That belongs in "
                f"'remediation', which the remediation pages and the findings workbook print.")
    if _CONTROL_ID.search(value):
        _raise_validation_error(
            f"{context} names a control id in its 'short_remediation'. The column beside it in "
            f"the document already carries one.")
    return value


#: The four lines of the health check document's Control Detail section, and the longest each
#: may be. The caps come from the mock-up agreed 2026-11-06: two sentences for what a control
#: checks, one or two for why it matters and what to change, and a screen path for where to
#: confirm it. Each block sits in a two-column table, so a line that runs long pushes the
#: control onto a second page.
CLIENT_DETAIL_LIMITS = {
    "what_it_checks": 320,
    "why_it_matters": 240,
    "where_to_confirm": 220,
    "what_to_change": 280,
}

#: `where_to_confirm` IS a UI path, so the angle-bracket rule cannot apply to it. Nothing else
#: is relaxed: a backtick is still a command, and a control id is still our vocabulary.
_MAY_CARRY_A_UI_PATH = ("where_to_confirm",)

#: Written to us rather than to a client. Found in the existing prose fields on 2026-11-06 and
#: refused here so it cannot come back: "we only count", "our corpus prefers".
_FIRST_PERSON = re.compile(r"\b(?:we|we're|our|ours|us|I|I'm|my)\b")


#: THE REGISTER EACH CLIENT-FACING LINE IS WRITTEN IN, as opposed to its format. Jason,
#: 2026-11-16: *"The text values for requirement, risk, and remediation in the 'Detailed Findings
#: and Recommendations' is not written for the intended audience."*
#:
#: WHAT WAS WRONG. The document's labels were changed on 2026-11-12 to Requirement, Risk and
#: Remediation, and the text under them was not. Measured over all 218 controls that day: 216
#: Requirement lines said some form of "is checked", and 124 opened with "Each". So every block
#: described THIS APPLICATION'S PROCEDURE under a heading promising THE STANDARD - "Each LDAP
#: server profile is checked for whether SSL/TLS is required" where the standard is "Every LDAP
#: server profile requires SSL/TLS on its connection to the directory".
#:
#: THE RULE FOR `what_it_checks`, which the document prints as Requirement: state the standard in
#: the present tense, and never say what was examined. A client reads this line to learn what
#: good looks like; whether we looked, and how, is the Evidence row directly beneath it.
#:
#: WHY IT IS REFUSED RATHER THAN REVIEWED. A register cannot be held by good intentions across
#: 218 controls and whoever adds the 219th. Each pattern below was MEASURED on the text that was
#: replaced, so none of them is a guess about what a writer might do.
#:
#: WHAT IS DELIBERATELY NOT BANNED. The verb "check" in the firewall's own vocabulary - a
#: certificate revocation check, the shadow-rule check - is the subject speaking, not us, so
#: only the passive "is checked" construction is refused. An active sentence about what the
#: FIREWALL does ("the firewall validates the update server's certificate") is the standard.
_PROCEDURE_IN_A_STANDARD = (
    #: The auxiliary is limited to `is|are|was|were` and the participle list to verbs that can
    #: only mean us looking. "can be counted" and "is compared against twelve characters" are
    #: the standard speaking, and a wider pattern refused them: PAN-COV-001's line is about
    #: whether the addresses behind an object CAN BE COUNTED at all, which is the requirement.
    (re.compile(r"\b(?:is|are|was|were)\s+(?:checked|examined|inspected|reported"
                r"|flagged|assessed)\b"),
     "describes what was examined rather than what the standard requires"),
    (re.compile(r"\bchecked\s+(?:for|against)\b"),
     "describes what was examined rather than what the standard requires"),
    #: "is reported" is caught above. A BARE "reports" is not banned, because on these lines it
    #: is nearly always the FIREWALL reporting something to us - PAN-IOT-003's standard is that
    #: the device dictionary is younger than a week "counted from the release date the firewall
    #: reports for it", and the date the firewall reports is the measurement, not our verdict.
    #: "the control link" is PAN-OS's own name for the HA1 link between a redundant pair, so
    #: the lookahead keeps PAN-HAP-002's remediation out of this: it was the one false refusal
    #: this pattern produced over the 218.
    (re.compile(r"\bfindings?\b|\bthe\s+quer(?:y|ies)\b"
                r"|\b(?:this|the)\s+control\b(?!\s+(?:link|links|plane))"),
     "names this application's own machinery"),
    #: "for whether" is the construction the old text used 216 times over - "checked for
    #: whether SSL/TLS is required". A BARE "whether" is left alone: it is also the correlative
    #: in "whether named directly or reached through a group", which states a fact about both
    #: cases rather than asking a question about either.
    (re.compile(r"\b(?:for|about|as to)\s+whether\b"),
     "poses a question where the standard states a fact"),
    (re.compile(r"^Each\b"),
     "opens by enumerating what was looked at; a standard opens with what must be true"),
)

#: Which fields the register above is enforced on. One field joins this as its sweep of all 218
#: controls lands, never before: a rule that arrives first makes the shipped catalogue invalid
#: and blocks every commit until the text catches up.
#:
#: `why_it_matters` is held to the same patterns. The Risk line is about what goes wrong on the
#: firewall, so our procedure has no more business in it than in the Requirement - two of the
#: 218 said "the finding is not that a number is wrong" and "unlike most findings".
_REGISTER = {
    "what_it_checks": _PROCEDURE_IN_A_STANDARD,
    "why_it_matters": _PROCEDURE_IN_A_STANDARD,
    "what_to_change": _PROCEDURE_IN_A_STANDARD,
}

#: ONE SENTENCE, and the fields held to it. Jason agreed the voice on a five-control sample
#: 2026-11-16: Risk is ONE SENTENCE naming what goes wrong. Measured over the 218 before the
#: sweep: `why_it_matters` ran to a median of 209 characters and only 100 of them were a single
#: sentence, so the usual shape was a general claim followed by the case that made it concrete.
#: Holding it to one forces the two together and the line reads once.
#:
#: WHY A SENTENCE COUNT IS A FAIR RULE HERE AND NOT PEDANTRY: this cell sits in a two-column
#: table beside a label, and a second sentence is where the block starts pushing onto a second
#: page - which `keep_together` then holds back, moving the whole control.
_ONE_SENTENCE = ("why_it_matters", "what_to_change")

#: AND THE REMEDIATION LINE OPENS WITH A VERB. Jason's rule for it, agreed 2026-11-16: one
#: imperative sentence naming the change, with the engineer's steps left in `remediation`. A
#: line opening with one of these words is describing the firewall rather than telling anybody
#: what to do - "Nothing changes on the firewall", "A permissive object nothing uses" - and the
#: cell it lands in is headed Remediation.
#:
#: IT IS A WORD LIST RATHER THAN A PARSE because the alternative is a part-of-speech tagger in
#: a catalogue validator. Measured over the 218 lines that ship: every one of them opens with a
#: verb, a preposition carrying a condition ("On each port out of service, remove...") or
#: "Either", and none opens with a word below.
_NOT_AN_IMPERATIVE = frozenset({
    "a", "an", "the", "this", "that", "these", "those", "each", "every", "it", "its",
    "there", "they", "you", "we", "nothing", "what", "which", "who", "whether",
})
_IMPERATIVE = ("what_to_change",)

#: What the health check document heads each of these cells with, so a refusal can say which
#: line of which block a writer has to go and look at.
_PRINTED_AS = {
    "what_it_checks": "Requirement",
    "why_it_matters": "Risk",
    "what_to_change": "Remediation",
    "where_to_confirm": "where to confirm it",
}

#: A sentence end, as opposed to the full stop in `TLS 1.2` or the one in `aes256-gcm`. The
#: question mark is here because `_validate_client_detail` allows a line to end in one.
_ONE_SENTENCE_END = re.compile(r"[.?](?:\s|$)")


def _validate_client_detail(control_payload: dict, control_id: str, is_active: bool,
                            *, required: bool) -> dict:
    """The four lines a client reads about one control, and the rules they are held to.

    WHY THEY ARE SEPARATE FIELDS AND NOT CUTS OF `description`, `rationale`, `audit` AND
    `remediation`. Those four are written to whoever will make the change. Measured over all
    218 controls on 2026-11-06, counting backticked identifiers, ALL-CAPS asides, dated notes
    and control ids: `rationale` is clean on 209, `audit` on 140, `remediation` on 116, and
    `description` has a median length of 1,924 characters. Jason, 2026-11-06: *"These probably
    all need to be produced because the existing seed data isn't consistently using the right
    level language."* So the Control Detail section reads these, and the older fields keep
    serving the remediation pages, the findings workbook and the UI unchanged.

    `required`, `is_active` and the snapshot exemption work exactly as they do for
    `short_remediation`; see `_validate_short_remediation` for why a snapshot of rows already
    in the database must not be refused for lacking a field its release predates.
    """
    context = f"Control '{control_id}'"
    detail = {}
    for field, limit in CLIENT_DETAIL_LIMITS.items():
        value = str(control_payload.get(field, "") or "").strip()
        if not value:
            if not is_active or not required:
                detail[field] = ""
                continue
            _raise_validation_error(
                f"{context} must include a '{field}' of {limit} characters or fewer, written "
                f"for the client who reads the health check document's Control Detail section.")
        if len(value) > limit:
            _raise_validation_error(
                f"{context} has a '{field}' of {len(value)} characters; the limit is {limit}. "
                f"The longer version belongs in the engineer-facing field beside it.")
        if not value.endswith((".", "?")):
            _raise_validation_error(
                f"{context} has a '{field}' that does not end in a full stop.")
        for mark, what in _NOT_FOR_A_CLIENT:
            if mark == ">" and field in _MAY_CARRY_A_UI_PATH:
                continue
            if mark in value:
                _raise_validation_error(
                    f"{context} has {what} in its '{field}'. That belongs in the "
                    f"engineer-facing field beside it.")
        #: A reference to ANOTHER control reads here, because this section prints control ids
        #: and a client can follow the cross-reference. The control's OWN id does not: the row
        #: at the top of the same table already carries it.
        if control_id in value:
            _raise_validation_error(
                f"{context} names its own control id in its '{field}'. The Control row at the "
                f"top of the same table already carries it.")
        if _FIRST_PERSON.search(value):
            _raise_validation_error(
                f"{context} writes in the first person in its '{field}'. The Control Detail "
                f"section is addressed to the client, not written by us to each other.")
        if field in _IMPERATIVE:
            opening = re.sub(r"[^A-Za-z-]", "", value.split(" ")[0]).lower()
            if opening in _NOT_AN_IMPERATIVE:
                _raise_validation_error(
                    f"{context} has a '{field}' opening with {opening!r}, which describes the "
                    f"firewall rather than naming a change. The document prints this line as "
                    f"the Remediation, so it is one imperative sentence: start it with the verb.")
        if field in _ONE_SENTENCE and len(_ONE_SENTENCE_END.findall(value)) != 1:
            _raise_validation_error(
                f"{context} has a '{field}' of "
                f"{len(_ONE_SENTENCE_END.findall(value))} sentences; it takes exactly one. "
                f"The document prints this line as the Risk or the Remediation, and one "
                f"sentence is what a client reads. The longer account belongs in the "
                f"engineer-facing field beside it.")
        for pattern, what in _REGISTER.get(field, ()):
            found = pattern.search(value)
            if found:
                _raise_validation_error(
                    f"{context} has a '{field}' that {what}: {found.group(0)!r}. The document "
                    f"prints this line as the {_PRINTED_AS[field]}, which is about the firewall "
                    f"and not about how this application looked at it.")
        detail[field] = value
    return detail


def _validate_catalog_metadata(metadata: dict) -> dict:
    if not isinstance(metadata, dict):
        _raise_validation_error("Catalog payload 'catalog' must be an object.")
    return {
        "key": _require_string(metadata, "key", context="Catalog metadata"),
        "label": _require_string(metadata, "label", context="Catalog metadata"),
        "version": _require_string(metadata, "version", context="Catalog metadata"),
        "description": str(metadata.get("description", "") or ""),
    }


def _validate_canonical_query(payload: dict, *, context: str) -> dict:
    if not isinstance(payload, dict):
        _raise_validation_error(f"{context} canonical_query must be an object.")
    try:
        return validate_search_payload(payload)
    except SearchSyntaxError as exc:
        raise ValidationError(f"{context} canonical_query is invalid: {exc}") from exc


#: WHAT AN EVIDENCE SENTENCE MAY NOT SAY. `ControlQuery.short_description` is the health check's
#: Evidence row - what was found on this firewall at this grade - and it is the only one of the
#: block's four lines that belongs to a QUERY rather than to the control. It had no rule at all
#: until 2026-11-17 and shipped 42 backticks, 25 copies of "Default baseline query." and 50
#: sentences explaining our own grading to a client. See docs/writing-a-control-block.md.
#:
#: THE PHRASES ARE NAMED RATHER THAN A PATTERN OVER "verdict" OR "control", because both words
#: are PAN-OS's own on these lines: a WildFire malware verdict is the firewall's word, and so is
#: "the control link" for HA1. The same lesson the Requirement register learned four times.
_EVIDENCE_MAY_NOT_SAY = (
    (re.compile(r'`'), "carries a backtick, which is a command or a setting quoted for an engineer"),
    (re.compile(r"\bbaseline query\b|\bthis control\b|\bcontrol's own (?:tier|severity)\b"
                r"|\bthis verdict\b|\bthis assessment\b|\bcalibration\b|\bthe corpus\b"
                r"|\bstage \d\b|\bmaterialis", re.I),
     "names this application's own machinery"),
    (re.compile(r"\breported (?:low|medium|high|critical)\b"
                r"|\bgraded (?:below|above|one tier|at this)\b", re.I),
     "explains our own grading rather than what was found"),
    (re.compile(r"\bPAN-[A-Z]{2,5}-\d{3}\b"), "names a control id, which the block prints already"),
)

#: Two sentences at most, and the column is 255 characters - `models.CharField(max_length=255)`,
#: so a longer one fails rather than reads badly. The longest shipped is 239.
_EVIDENCE_LIMIT = 255
_EVIDENCE_SENTENCES = 2


def _validate_evidence_sentence(sentence: str, *, context: str) -> None:
    """The Evidence row's own rules. Judgement is in the doc; these four are mechanical."""
    if not sentence:
        return
    if len(sentence) > _EVIDENCE_LIMIT:
        _raise_validation_error(
            f"{context} has a 'short_description' of {len(sentence)} characters; the column is "
            f"{_EVIDENCE_LIMIT}. It prints as the health check's Evidence row, so say what was "
            f"found and leave the reasoning to the engineer-facing fields.")
    if len(_ONE_SENTENCE_END.findall(sentence)) > _EVIDENCE_SENTENCES:
        _raise_validation_error(
            f"{context} has a 'short_description' of more than {_EVIDENCE_SENTENCES} sentences. "
            f"The first names what was found; a second may place it. Nothing needs a third.")
    for pattern, what in _EVIDENCE_MAY_NOT_SAY:
        found = pattern.search(sentence)
        if found:
            _raise_validation_error(
                f"{context} has a 'short_description' that {what}: {found.group(0)!r}. The "
                f"document prints this line as the Evidence row, which is what was found on the "
                f"firewall and not how this application graded it.")


def _validate_precedence(value, *, context: str):
    """An integer, or None for "not placed yet". Nothing else.

    A STRING THAT LOOKS LIKE A NUMBER IS REFUSED rather than coerced. `precedence` orders the
    queries that grade a row, and `"20"` sorts against `3` as text, not as a number - so a
    quietly accepted string would reorder a control's calibrations and change a severity without
    anything failing. A bool is refused for the same reason: `True` is 1 in Python and would
    take the first slot in silence.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        _raise_validation_error(
            f"{context} has a 'precedence' of {value!r}; it must be a whole number or absent."
        )
    return value


def _validate_query_payload(query_payload: dict, *, control_id: str) -> dict:
    if not isinstance(query_payload, dict):
        _raise_validation_error(f"Control '{control_id}' query must be an object.")

    name = _require_string(query_payload, "name", context=f"Control '{control_id}' query")
    normalized_query = {
        "name": name,
        "short_description": str(query_payload.get("short_description", "") or ""),
        "canonical_query": _validate_canonical_query(
            query_payload.get("canonical_query"),
            context=f"Control '{control_id}' query '{name}'",
        ),
        "is_baseline": _require_bool(
            query_payload,
            "is_baseline",
            context=f"Control '{control_id}' query '{name}'",
        ),
        "asserted_fields": [
            str(field) for field in (query_payload.get("asserted_fields") or [])
            if str(field).strip()
        ],
        "adjusted_severity": query_payload.get("adjusted_severity"),
        #: WHERE THIS QUERY SITS IN ITS CONTROL'S ORDER. Optional, and None means "not placed":
        #: the importer hands None to `ControlQuery.save`, which puts the query at the end of
        #: what has been created so far, so a catalogue written before this field existed still
        #: imports in its own payload order. Carried at all because the FIRST matching
        #: calibration grades a row - a catalogue that dropped the order would re-create a
        #: control's calibrations tied, and a tie falls back to `name`.
        "precedence": _validate_precedence(
            query_payload.get("precedence"),
            context=f"Control '{control_id}' query '{name}'",
        ),
        "is_active": _require_bool(
            query_payload,
            "is_active",
            context=f"Control '{control_id}' query '{name}'",
        ),
    }

    _validate_evidence_sentence(normalized_query["short_description"],
                                context=f"Control '{control_id}' query '{name}'")

    adjusted_severity = normalized_query["adjusted_severity"]
    if adjusted_severity not in (None, "") and adjusted_severity not in Control.Severity.values:
        _raise_validation_error(
            f"Control '{control_id}' query '{name}' adjusted_severity must be a supported severity."
        )
    if normalized_query["is_baseline"] and adjusted_severity not in (None, ""):
        _raise_validation_error(
            f"Control '{control_id}' query '{name}' cannot define adjusted_severity when is_baseline is true."
        )
    normalized_query["adjusted_severity"] = adjusted_severity or None
    return normalized_query


def _validate_queries(queries, control_id: str) -> list[dict]:
    if not isinstance(queries, list):
        _raise_validation_error(f"Control '{control_id}' must include a 'queries' list.")

    normalized_queries = []
    seen_query_names: set[str] = set()
    for query_payload in queries:
        normalized_query = _validate_query_payload(query_payload, control_id=control_id)
        if normalized_query["name"] in seen_query_names:
            _raise_validation_error(
                f"Control '{control_id}' contains duplicate query name '{normalized_query['name']}'."
            )
        seen_query_names.add(normalized_query["name"])
        normalized_queries.append(normalized_query)
    return normalized_queries


def _validate_query_targets(queries: list[dict], control_id: str, target_model: str) -> None:
    if not target_model:
        return
    for query in queries:
        q_model = query["canonical_query"].get("model")
        if q_model != target_model:
            _raise_validation_error(
                f"Control '{control_id}' query '{query['name']}' targets "
                f"{q_model!r} but control target_model is '{target_model}'."
            )


def validate_control_queries_payload(payload: dict, *, control: Control) -> list[dict]:
    """The complete query set for ONE existing control, as a file an author hands over.

    A query here is the same object a catalog carries, under the same rules, so a file that
    imports is also one a catalog would accept.
    """
    if not isinstance(payload, dict):
        _raise_validation_error("The query file must be a JSON object.")
    if payload.get("type") != CONTROL_QUERIES_TYPE:
        _raise_validation_error(f"The query file's type must be '{CONTROL_QUERIES_TYPE}'.")
    if payload.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        _raise_validation_error(
            f"The query file's schema_version must be '{SUPPORTED_SCHEMA_VERSION}'.")
    control_id = _require_string(payload, "control_id", context="The query file")
    if control_id != control.control_id:
        _raise_validation_error(
            f"This file is for {control_id}, but this control is {control.control_id}.")

    queries = _validate_queries(payload.get("queries"), control_id)
    _validate_query_targets(queries, control_id, control.target_model)
    # The basis says what fires at all. With none, only rows a calibration happens to match are
    # reported; with two, there is no telling which one the default severity belongs to.
    if sum(query["is_baseline"] and query["is_active"] for query in queries) != 1:
        _raise_validation_error(
            f"The query file must hold exactly one active baseline query for {control_id}.")
    return queries


def _validate_control_payload(control_payload: dict, *,
                              require_client_text: bool = True) -> dict:
    if not isinstance(control_payload, dict):
        _raise_validation_error("Each control entry must be an object.")

    control_id = _require_string(control_payload, "control_id", context="Control")
    control_type = _require_string(control_payload, "control_type", context=f"Control '{control_id}'")
    default_severity = _require_string(
        control_payload,
        "default_severity",
        context=f"Control '{control_id}'",
    )
    if control_type not in Control.ControlType.values:
        _raise_validation_error(f"Control '{control_id}' has unsupported control_type '{control_type}'.")
    if default_severity not in Control.Severity.values:
        _raise_validation_error(
            f"Control '{control_id}' has unsupported default_severity '{default_severity}'."
        )

    normalized_queries = _validate_queries(control_payload.get("queries"), control_id)
    target_model = str(control_payload.get("target_model", "") or "")

    _RECOGNIZED_TYPE_TARGET_MODEL = {
        "security_rule": "integrations.SecurityRule",
        "config": "",
    }
    if control_type in _RECOGNIZED_TYPE_TARGET_MODEL:
        expected = _RECOGNIZED_TYPE_TARGET_MODEL[control_type]
        if target_model != expected:
            _raise_validation_error(
                f"Control '{control_id}' has control_type '{control_type}' which requires "
                f"target_model '{expected}' but got '{target_model}'."
            )

    _validate_query_targets(normalized_queries, control_id, target_model)

    is_active = _require_bool(control_payload, "is_active", context=f"Control '{control_id}'")

    return {
        "control_id": control_id,
        "name": _require_string(control_payload, "name", context=f"Control '{control_id}'"),
        "control_type": control_type,
        "description": _require_string(
            control_payload,
            "description",
            context=f"Control '{control_id}'",
        ),
        "rationale": str(control_payload.get("rationale", "") or ""),
        "audit": str(control_payload.get("audit", "") or ""),
        "remediation": str(control_payload.get("remediation", "") or ""),
        "short_remediation": _validate_short_remediation(
            control_payload, control_id, is_active, required=require_client_text),
        **_validate_client_detail(
            control_payload, control_id, is_active, required=require_client_text),
        #: The severity a finding reports when only the baseline query matched. A non-baseline
        #: query's `adjusted_severity` overrides it, worst match winning.
        "default_severity": default_severity,
        "implementation_version": str(control_payload.get("implementation_version", "v1") or "v1"),
        "target_model": target_model,
        "is_active": is_active,
        "queries": normalized_queries,
    }


def validate_catalog_payload(payload: dict, *, require_client_text: bool = True) -> dict:
    if not isinstance(payload, dict):
        _raise_validation_error("Catalog payload must be an object.")
    if payload.get("type") != CATALOG_PAYLOAD_TYPE:
        _raise_validation_error(f"Catalog payload type must be '{CATALOG_PAYLOAD_TYPE}'.")
    if payload.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        _raise_validation_error(
            f"Catalog payload schema_version must be '{SUPPORTED_SCHEMA_VERSION}'."
        )

    controls = payload.get("controls")
    if not isinstance(controls, list):
        _raise_validation_error("Catalog payload must include a 'controls' list.")

    normalized_controls = []
    seen_control_ids: set[str] = set()
    for control_payload in controls:
        normalized_control = _validate_control_payload(
            control_payload, require_client_text=require_client_text)
        if normalized_control["control_id"] in seen_control_ids:
            _raise_validation_error(
                f"Catalog payload contains duplicate control_id '{normalized_control['control_id']}'."
            )
        seen_control_ids.add(normalized_control["control_id"])
        normalized_controls.append(normalized_control)

    return {
        "type": CATALOG_PAYLOAD_TYPE,
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "catalog": _validate_catalog_metadata(payload.get("catalog")),
        "controls": normalized_controls,
    }


def validate_catalog_seed_payload(payload: dict) -> dict:
    if not isinstance(payload, dict):
        _raise_validation_error("Catalog seed payload must be an object.")
    if payload.get("type") != CATALOG_SEED_TYPE:
        _raise_validation_error(f"Catalog seed payload type must be '{CATALOG_SEED_TYPE}'.")
    if payload.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        _raise_validation_error(
            f"Catalog seed payload schema_version must be '{SUPPORTED_SCHEMA_VERSION}'."
        )

    catalogs = payload.get("catalogs")
    if not isinstance(catalogs, list):
        _raise_validation_error("Catalog seed payload must include a 'catalogs' list.")

    normalized_catalogs = []
    seen_keys: set[str] = set()
    for catalog_payload in catalogs:
        normalized_catalog = validate_catalog_payload(catalog_payload)
        catalog_key = normalized_catalog["catalog"]["key"]
        if catalog_key in seen_keys:
            _raise_validation_error(
                f"Catalog seed payload contains duplicate catalog key '{catalog_key}'."
            )
        seen_keys.add(catalog_key)
        normalized_catalogs.append(normalized_catalog)

    return {
        "type": CATALOG_SEED_TYPE,
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "catalogs": normalized_catalogs,
    }
