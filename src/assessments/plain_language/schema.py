"""The shape of a reply from the query writer.

TWO THINGS THE REPLY CAN BE, and the schema has to allow both: a finished query, or a short
list of questions when the request does not say enough to write one. That is Jason's
requirement from 2026-12-10 - "asking questions only if the plain text is ambiguous" - and it
has to be in the schema rather than in the prompt alone, because a model that wants to ask a
question and has only a query to put it in will invent a clause instead.

BOUNDED DEPTH, NOT RECURSION. The query language nests: a group holds clauses, and a clause
can be another group. The natural JSON Schema for that is recursive - `node` refers to
`group`, which refers back to `node` - and that is what the retired security-rules schema
wrote. Claude's structured outputs do not support recursive schemas, so this expands the
nesting to a fixed depth instead: each level gets its own `$defs` entry naming the level
below, and the deepest level holds clauses only. `$defs`, `$ref`, `anyOf` and `const` are all
supported; only the cycle is not.

WHAT THE DEPTH COSTS IF IT IS TOO SHALLOW: nothing silently. A request needing deeper nesting
comes back flattened or rejected, and `validate_search_payload` in the translator's repair
loop is what catches it - the same net that catches a wrong operator. DEFAULT_MAX_DEPTH is 3
because that is past anything the builder's own UI makes comfortably, and the clause schemas
are defined ONCE and referenced per level, so a deeper bound costs a few hundred bytes rather
than multiplying the whole schema.
"""

from __future__ import annotations

from assessments.plain_language.field_catalog import build_field_catalog


#: How deep a group may nest. See the module docstring: too shallow fails loudly in the
#: repair loop rather than quietly producing a wrong query.
DEFAULT_MAX_DEPTH = 3

#: Every clause carries these three. They are optional in the query language, but the schema
#: requires them because structured outputs require every declared property to be in
#: `required` - and a clause that states them is a clause nobody has to guess the default of.
_CLAUSE_FLAG_PROPERTIES = {
    "negated": {"type": "boolean"},
    "case_sensitive": {"type": "boolean"},
    "include_any": {"type": "boolean"},
}


def _clause_schema(catalog) -> dict:
    """ONE clause schema for the whole model, not one per field.

    It was one per field, which let the schema itself refuse what a field cannot take -
    `num_hosts contains "x"` could not be produced at all. That is strictly better, and it
    does not fit: the API compiles the schema into a grammar, and an `anyOf` over 79 object
    alternatives repeated at every nesting level is too big for it. Jason's first working
    request, 2026-12-10, came back

        400 The compiled grammar is too large, which would cause performance issues.

    on `integrations.SecurityRule` - 79 fields, 237 refs, 47 KB. Two models are larger. A
    threshold would have been a guess at a limit nobody here can measure, and the models on
    the wrong side of it would have failed the same way in front of somebody, so the shape is
    the same for all 75.

    WHAT IS STILL ENFORCED HERE: the field name, from an enum of this model's own fields, so
    a field that does not exist cannot be produced; the operator, from the union of the
    model's operators; and the flags.

    WHAT MOVES TO THE VALIDATOR: whether THAT operator belongs to THAT field, and whether the
    value is the type that field takes. Both were already checked twice over -
    `validate_search_payload` names the field and operator at fault, `compile_predicate` names
    the type, and the repair loop sends the error back - so this costs a round trip on a
    mistake rather than a wrong query. The field catalog in the prompt states every field's
    operators and value type in words, which is what makes that round trip rare.
    """
    fields = sorted(entry.name for entry in catalog)
    operators = sorted({op for entry in catalog for op in entry.operators})
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "field": {"type": "string", "enum": fields},
            "op": {"type": "string", "enum": operators},
            # Three types rather than a string. Measured 2026-12-10: 347 of the 929 searchable
            # fields take a native JSON boolean and 99 a native number, so a string-only value
            # would validate and then fail to compile on 44 of the 75 models.
            "value": {"anyOf": [{"type": "string"}, {"type": "boolean"},
                                {"type": "number"}]},
            **_CLAUSE_FLAG_PROPERTIES,
        },
        "required": ["field", "op", "value", "negated", "case_sensitive", "include_any"],
    }


def build_query_schema(model_label: str, *, max_depth: int = DEFAULT_MAX_DEPTH) -> dict:
    """The JSON Schema for a canonical query on `model_label`.

    Returns the schema body only. `build_reply_schema` wraps it in the query-or-questions
    envelope; this is separate so a caller that wants to show a person the query shape on its
    own - the copy-the-prompt path does - does not have to unwrap an envelope to get it.
    """
    if max_depth < 1:
        raise ValueError("max_depth must be at least 1.")

    catalog = build_field_catalog(model_label)
    if not catalog:
        raise ValueError(f"{model_label} has no searchable fields.")

    defs: dict[str, dict] = {"clause": _clause_schema(catalog)}
    clause_refs = [{"$ref": "#/$defs/clause"}]

    # Deepest level first and work outwards, so each level can name the one below by a `$ref`
    # that already exists. The deepest level is clauses only: that is what stops the cycle.
    defs[f"node_{max_depth}"] = {"$ref": "#/$defs/clause"}
    for depth in range(max_depth - 1, 0, -1):
        defs[f"group_{depth}"] = {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "operator": {"type": "string", "enum": ["and", "or"]},
                "clauses": {
                    "type": "array",
                    "items": {"$ref": f"#/$defs/node_{depth + 1}"},
                },
            },
            "required": ["operator", "clauses"],
        }
        defs[f"node_{depth}"] = {
            "anyOf": [{"$ref": f"#/$defs/group_{depth}"}, *clause_refs]
        }

    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "model": {"type": "string", "const": model_label},
            "operator": {"type": "string", "enum": ["and", "or"]},
            "clauses": {"type": "array", "items": {"$ref": "#/$defs/node_1"}},
        },
        "required": ["model", "operator", "clauses"],
        "$defs": defs,
    }


def build_reply_schema(model_label: str, *, max_depth: int = DEFAULT_MAX_DEPTH) -> dict:
    """A finished query, or the questions that would let one be written.

    `outcome` discriminates, and both arms declare both properties because structured outputs
    require every declared property to be in `required`. The unused arm sends an empty list or
    the empty-clause query, and the translator reads `outcome` rather than guessing from which
    field looks filled in.
    """
    query_schema = build_query_schema(model_label, max_depth=max_depth)
    defs = query_schema.pop("$defs")
    defs["query"] = query_schema

    # `type` and `schema`, and NOTHING ELSE. The Anthropic API rejects any other key here
    # outright: a `name` beside the schema - which the retired OpenAI path required, and which
    # this carried over from it - returns
    #     400 output_config.format.name: Extra inputs are not permitted
    # and no query is written at all. Jason hit that on his first live call, 2026-12-10.
    # `type` is added by the client when it sends this, so only `schema` belongs here.
    return {
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "outcome": {"type": "string", "enum": ["query", "questions"]},
                # Present and empty when `outcome` is "questions". A caller must not read it
                # without checking `outcome`: an empty `and` group matches every row, which is
                # the exact defect P646 closed in the form.
                "query": {"$ref": "#/$defs/query"},
                "questions": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                # Why these clauses, in a sentence or two, for the person reading the result.
                # Not an explanation of the query language - a statement of what was assumed.
                "notes": {"type": "string"},
            },
            "required": ["outcome", "query", "questions", "notes"],
            "$defs": defs,
        },
    }
