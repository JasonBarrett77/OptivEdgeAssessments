"""What a query writer needs to know about one model's fields.

THE WHOLE POINT OF THIS MODULE is that a query cannot be written without knowing which
fields exist, which operators each one takes, and what its values look like. There are 75
searchable models and 929 searchable fields between them, so none of that can be
hand-written per model and kept true.

So it is DERIVED from the registry and the Django models, with hand-written text only where
derivation has nothing to say:

- field names and operators come from `MODEL_REGISTRY[label]["field_operators"]`, which is
  the same source the builder's own dropdowns read. A field the catalog names is therefore a
  field the compiler accepts, and the operator list cannot drift from the one it enforces.
- values come from the Django field: its type, and its `choices` when it has them. 687 of the
  929 map to a real field and 91 of those are choice fields, which is the single most useful
  thing to send - it turns "action" from a free-text guess into `allow` or `deny`.
- the other 242 are computed or semantic: they exist in the compiler, not on the model.
  85 distinct names cover all of them, and two of those names account for 143: `serial_number`,
  searchable on 72 models and computed on all 72, and `hostname`, searchable on 72 and computed
  on 71. Those get `SHARED_FIELD_NOTES` below. The rest are one-model fields, 20 of which are
  security rules and already described.

NOT VERBOSE_NAME, which was the obvious thing to reach for and is worthless here: these
models declare no `verbose_name` and no `help_text`, so Django derives one from the field
name and `verbose_name` comes back as the field name with the underscores turned into
spaces. Sending "num hosts" next to `num_hosts` spends tokens to say nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from assessments.search.registry import get_model_entry


#: Fields that exist in a compiler rather than on the model, and recur across many models.
#: Two of them cover 143 of the 242 computed fields; without these four lines the most-used
#: searchable fields in the whole registry would reach the model with no description at all.
SHARED_FIELD_NOTES = {
    "hostname": "The appliance's hostname. Reached through the appliance, not stored on this row.",
    "serial_number": "The appliance's serial number. Reached through the appliance, not stored on this row.",
    "vsys_name": "The VSYS identifier the row belongs to.",
    "row_name": "The name of the row itself, whatever this model calls its own name column.",
}

#: Hand-written text for fields whose meaning the Django field cannot express. Security rules
#: had these before this module existed, written against that one model's query language, and
#: they stay because they say things no derivation can - which of five semantic address
#: operators to reach for, and that a boolean-like value travels as the string "true".
FIELD_NOTES = {
    "integrations.SecurityRule": {
        "action": "Rule action such as allow or deny.",
        "application": "Application member values on the rule.",
        "config_source": "Rule config source like local or pushed_pre.",
        "description": "Rule description text.",
        "disabled": "Disabled state using true/false string values.",
        "destination_address": (
            "Semantic IPv4 destination matching using matches/includes/exactly/intersects/equals."
        ),
        "destination_address_name": (
            "Destination object or group names, or raw destination tokens."
        ),
        "from_zone": "Source zone members.",
        "hostname": "Hostname of the firewall the rule is on; either member of an HA pair.",
        "log_end": "End-of-session logging state using true/false string values.",
        "log_setting": "Log forwarding/profile name.",
        "log_start": "Start-of-session logging state using true/false string values.",
        "management_station": "Management station name or hostname.",
        "name": "Rule name.",
        "provenance": "Device-group or provenance label.",
        "rule_type": "Rule type such as universal or intrazone.",
        "service": "Service member values on the rule.",
        "source_address": (
            "Semantic IPv4 source matching using matches/includes/exactly/intersects/equals."
        ),
        "source_address_name": "Source object or group names, or raw source tokens.",
        "to_zone": "Destination zone members.",
        "vsys_display_name": "VSYS display name.",
    },
}

#: How a Django field's class maps to a sentence about what its values look like. The query
#: language carries EVERY value as a string, including booleans and numbers, so this says what
#: the string has to contain rather than what the column's Python type is.
_VALUE_SHAPE_BY_FIELD_CLASS = {
    "BooleanField": 'true or false, written as the string "true" or "false".',
    "NullBooleanField": 'true or false, written as the string "true" or "false".',
    "IntegerField": "a whole number, written as digits.",
    "PositiveIntegerField": "a whole number, written as digits.",
    "BigIntegerField": "a whole number, written as digits.",
    "SmallIntegerField": "a whole number, written as digits.",
    "PositiveSmallIntegerField": "a whole number, written as digits.",
    "FloatField": "a number, written as digits.",
    "DecimalField": "a number, written as digits.",
    "DateField": "a date, written as YYYY-MM-DD.",
    "DateTimeField": "a date and time, written as YYYY-MM-DD HH:MM:SS.",
    "JSONField": "text matched against the stored JSON.",
}


#: What a clause value may be, in JSON terms. ASKED OF THE COMPILER, not guessed from the
#: Django field, because 242 of the 929 searchable fields have no Django field to ask - and
#: because the compiler is the authority either way: it is what rejects the query at run time.
#:
#: WHY THIS EXISTS AT ALL, measured 2026-12-10: the compilers are typed and they do not agree
#: with each other. Of the 929 searchable fields, roughly 470 take a string, 347 a native JSON
#: boolean and 99 a native number, and a few constrain the value to a set.
#:
#: The retired OpenAI prompt said "use string values for all clause values, including boolean
#: -like values such as true or false". A query written that way validated and then failed to
#: compile with "search value must be a boolean" - on 44 of the 75 models, measured by
#: compiling one plausible query each. Nothing caught it, because the translator validated and
#: never compiled. It does now.
#:
#: NOT EVERY FIELD IS STRICT. Some coerce: `SecurityRule.disabled` accepts the string "true"
#: as well as the boolean. The probe tries boolean, then number, then string, and returns the
#: FIRST that compiles - so where a field takes both, the answer is the stricter one, which is
#: the one that is always accepted. This cannot report a type the compiler would reject; the
#: worst it can do is be narrower than necessary.
_PROBE_VALUES = (("boolean", True), ("integer", 1), ("string", "x"))


def _accepted_json_type(model_label, model_class, field_name, operators, choices) -> str:
    """Which JSON type this field's value must be, according to the compiler itself."""
    if choices:
        # A choice field takes one of its own values, so no probe would pass and the type is
        # already settled: a string, constrained by the enum the schema carries.
        return "string"

    # `is_empty` takes no meaningful value, so it proves nothing about the type.
    probe_operators = [op for op in operators if op != "is_empty"] or list(operators)
    if not probe_operators:
        return "string"
    probe_operator = "eq" if "eq" in probe_operators else probe_operators[0]

    from assessments.search.compiler import compile_predicate

    for json_type, probe_value in _PROBE_VALUES:
        node = {
            "model": model_label,
            "operator": "and",
            "clauses": [
                {
                    "field": field_name,
                    "op": probe_operator,
                    "value": probe_value,
                    "negated": False,
                    "case_sensitive": False,
                    "include_any": False,
                }
            ],
        }
        try:
            compile_predicate(model_class, node)
        except Exception:
            continue
        return json_type
    # Nothing compiled. A string is the safe answer: it is what the majority of fields take,
    # and the repair loop will carry the compiler's own complaint back if it is wrong.
    return "string"


#: A sentinel no real value will be. Sent to a string field to see whether the compiler
#: answers with the set of values it would have accepted.
_IMPOSSIBLE_VALUE = "zzz-not-a-real-value-2026"

#: How a compiler names the values it accepts: "exposure must be one of unrestricted,
#: restricted, undetermined; got '...'."
_ALLOWED_VALUES_PATTERN = re.compile(r"must be one of ([^;.]+)")


def _probe_allowed_values(model_label, model_class, field_name, operators) -> tuple[str, ...]:
    """Values a string field constrains itself to, when Django choices do not say.

    TWO FIELDS NEED THIS, both on ManagementInterface: `exposure` and `service_enabled`
    constrain their values in the compiler rather than in a Django `choices` list, so nothing
    on the model knows about them. Without this they reach the prompt as free text and the
    first query written against either one fails to compile.

    Depends on the compiler's error WORDING, which is the reason
    `test_the_allowed_values_probe_still_finds_the_two_fields_that_need_it` exists: if that
    message is ever reworded, the test fails here instead of the feature quietly going back to
    free text.
    """
    probe_operators = [op for op in operators if op != "is_empty"]
    if not probe_operators:
        return ()
    probe_operator = "eq" if "eq" in probe_operators else probe_operators[0]

    from assessments.search.compiler import compile_predicate

    node = {
        "model": model_label,
        "operator": "and",
        "clauses": [
            {
                "field": field_name,
                "op": probe_operator,
                "value": _IMPOSSIBLE_VALUE,
                "negated": False,
                "case_sensitive": False,
                "include_any": False,
            }
        ],
    }
    try:
        compile_predicate(model_class, node)
    except Exception as exc:
        match = _ALLOWED_VALUES_PATTERN.search(str(exc))
        if not match:
            return ()
        values = [part.strip() for part in match.group(1).split(",")]
        return tuple(value for value in values if value)
    return ()


@dataclass(frozen=True, slots=True)
class FieldEntry:
    """One searchable field, as a query writer needs to see it."""

    name: str
    operators: tuple[str, ...]
    note: str = ""
    value_shape: str = ""
    choices: tuple[str, ...] = ()
    #: "string", "boolean" or "integer" - what the compiler will accept. See
    #: `_accepted_json_type`: this is probed, not assumed.
    json_type: str = "string"

    def as_prompt_line(self) -> str:
        parts = [f"- {self.name}: operators {', '.join(self.operators)}."]
        if self.note:
            parts.append(self.note)
        if self.choices:
            parts.append(f"Allowed values: {', '.join(self.choices)}.")
        elif self.json_type == "boolean":
            parts.append("Value is a JSON boolean: true or false, not a string.")
        elif self.json_type == "integer":
            parts.append("Value is a JSON number, not a string.")
        elif self.value_shape:
            parts.append(f"Values are {self.value_shape}")
        return " ".join(parts)


def _django_field(model_class, field_name):
    try:
        return model_class._meta.get_field(field_name)
    except Exception:
        # Computed and semantic fields live in a compiler, not on the model. There are 242 of
        # them and they are not an error - SHARED_FIELD_NOTES and FIELD_NOTES carry what is
        # known about them, and a bare name with its operators is still usable.
        return None


def _choices_of(django_field) -> tuple[str, ...]:
    raw_choices = getattr(django_field, "choices", None) or ()
    values = []
    for choice in raw_choices:
        try:
            stored_value = choice[0]
        except (TypeError, IndexError):
            continue
        if stored_value is None:
            continue
        values.append(str(stored_value))
    return tuple(values)


@lru_cache(maxsize=None)
def build_field_catalog(model_label: str) -> tuple[FieldEntry, ...]:
    """Every searchable field on `model_label`, sorted by name.

    Sorted, not in registry order: `field_operators` is a plain dict today but the operator
    sets inside it are SETS, and an unordered prompt would differ between processes under hash
    randomization. That costs a prompt-cache hit on every request for nothing - the whole
    system prompt is cached on the assumption that it is byte-identical per model.
    """
    entry = get_model_entry(model_label)
    model_class = entry["model_class"]
    field_operators = entry["field_operators"]

    model_notes = FIELD_NOTES.get(model_label, {})
    catalog = []
    for field_name in sorted(field_operators):
        django_field = _django_field(model_class, field_name)
        note = model_notes.get(field_name) or SHARED_FIELD_NOTES.get(field_name, "")
        value_shape = ""
        choices: tuple[str, ...] = ()
        if django_field is not None:
            choices = _choices_of(django_field)
            value_shape = _VALUE_SHAPE_BY_FIELD_CLASS.get(
                type(django_field).__name__, ""
            )
        operators = tuple(sorted(field_operators[field_name]))
        json_type = _accepted_json_type(
            model_label, model_class, field_name, operators, choices
        )
        if not choices and json_type == "string":
            # Django choices did not say, so ask the compiler whether it constrains the value
            # anyway. Two fields do. Feeding the answer into `choices` is deliberate: the
            # prompt line and the schema's enum both read that field, so neither needs to know
            # where the values came from.
            choices = _probe_allowed_values(
                model_label, model_class, field_name, operators
            )
        catalog.append(
            FieldEntry(
                name=field_name,
                operators=operators,
                note=note,
                value_shape=value_shape,
                choices=choices,
                json_type=json_type,
            )
        )
    return tuple(catalog)


def build_field_catalog_text(model_label: str) -> str:
    """The field catalog as the lines that go into a prompt."""
    return "\n".join(entry.as_prompt_line() for entry in build_field_catalog(model_label))
