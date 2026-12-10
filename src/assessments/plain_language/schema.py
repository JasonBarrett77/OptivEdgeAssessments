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


def _clause_schema(entry) -> dict:
    """One field's clause: its name pinned, its operators enumerated, its value typed.

    One schema per field rather than one schema with a field enum, so the schema itself
    refuses what that field cannot take. The alternative - a single clause shape listing every
    field, every operator and a string value - would accept `num_hosts contains "x"` and leave
    the compiler to reject it on a later turn.

    THE VALUE TYPE IS THE FIELD'S OWN, not a string. Measured 2026-12-10: the compilers are
    strictly typed and they disagree with each other. 347 of the 929 searchable fields take a
    native JSON boolean and 99 take a native number; handing either one a string validates and
    then fails to compile. A choice field gets its allowed values as an enum, so a value
    outside the set cannot be produced at all.
    """
    if entry.choices:
        value_schema = {"type": "string", "enum": list(entry.choices)}
    else:
        value_schema = {"type": entry.json_type}

    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "field": {"type": "string", "const": entry.name},
            "op": {"type": "string", "enum": list(entry.operators)},
            "value": value_schema,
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

    defs: dict[str, dict] = {}
    for entry in catalog:
        defs[f"clause_{entry.name}"] = _clause_schema(entry)
    clause_refs = [{"$ref": f"#/$defs/clause_{entry.name}"} for entry in catalog]

    # Deepest level first and work outwards, so each level can name the one below by a `$ref`
    # that already exists. The deepest level is clauses only: that is what stops the cycle.
    defs[f"node_{max_depth}"] = {"anyOf": list(clause_refs)}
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

    return {
        "name": "assessment_query_reply",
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
