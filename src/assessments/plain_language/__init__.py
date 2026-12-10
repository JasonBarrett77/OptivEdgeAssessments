"""The AI query writer: a sentence in, a canonical query out.

HOW THE PIECES FIT, reading order:

- `field_catalog` - what Claude is told about one model's fields: names, operators, and the
  allowed values where a field has a fixed set. Derived from the same registry the builder's
  own dropdowns read, so the prompt cannot offer a field the compiler would reject.
- `prompting` - the standing rules, the per-model notes, and the catalog, assembled. A pure
  function of the model label, so it is identical per model and cacheable.
- `schema` - the shape the answer must take: a query, or the questions that would let one be
  written. Bounded depth rather than recursion, which structured outputs reject.
- `client` - the only module that knows a provider exists.
- `translator` - the loop: send, validate, send the validator's complaint back, try again.
- `security_rules/` - two checks that are true of security rules and of no other model.
- `views`, `forms` - the page, including Copy Prompt, which works with no API key at all.

This package was security-rules-only and ran on OpenAI until 2026-12-10. It now writes
queries for all 75 searchable models and runs on Claude.
"""
