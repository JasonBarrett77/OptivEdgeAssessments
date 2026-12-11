"""The AI query writer: the context it sends, the shape it asks for, and what it does with the answer.

NO TEST HERE CALLS CLAUDE. The provider lives behind `ClaudeQueryWriterClient` and every test
that exercises the loop hands in `FakeQueryWriter` instead, which is also how the retired
OpenAI path was tested. What that leaves unproven is stated rather than hidden: the request
body this builds has never been sent to the live API from this checkout, because no key exists
here. `RequestShapeTests` pins the body as far as it can be pinned without one - it captures
what the SDK would be called with and asserts on it.
"""

from __future__ import annotations

import importlib
import json
import re
import sys
from pathlib import Path
from unittest import mock

from django.test import TestCase
from django.urls import reverse

from assessments.models import (
    ConfigurationSearchState,
    Control,
    ControlQuery,
    QueryWriterSettings,
)
from assessments.plain_language.client import (
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    ClaudeQueryWriterClient,
    QueryWriterReply,
)
from assessments.plain_language.exceptions import (
    PlainLanguageQueryError,
    QueryWriterInvalidQueryError,
    QueryWriterNotConfiguredError,
    QueryWriterSdkMissingError,
    QueryWriterRefusedError,
    QueryWriterRequestError,
)
from assessments.plain_language.field_catalog import (
    SHARED_FIELD_NOTES,
    build_field_catalog,
    build_field_catalog_text,
)
from assessments.plain_language.prompting import build_system_prompt
from assessments.plain_language.schema import build_query_schema, build_reply_schema
from assessments.plain_language.security_rules.concepts import (
    detect_request_concepts,
    validate_detected_concepts,
)
from assessments.plain_language.security_rules.grounding import GroundedVocabularyCandidate
from assessments.plain_language.translator import (
    AskedQuestions,
    WrittenQuery,
    build_prompts,
    write_query,
)
from assessments.plain_language.client import ClaudeQueryWriterClient
from assessments.search.compiler import compile_predicate
from assessments.search.syntax import validate_search_payload
from assessments.search.exceptions import SearchSyntaxError
from assessments.search.registry import MODEL_REGISTRY
from optivedge_integrations.integrations.models import (
    ManagementStation,
    SecurityRuleSearchVocabularyEntry,
)


RULE_MODEL = "integrations.SecurityRule"
ADDRESS_MODEL = "integrations.AddressObject"
SECURITY_PAGE = "/assessments/configuration/policies/security/"


def clause(field, op, value, **flags):
    return {
        "field": field,
        "op": op,
        "value": value,
        "negated": flags.get("negated", False),
        "case_sensitive": flags.get("case_sensitive", False),
        "include_any": flags.get("include_any", False),
    }


def query(model_label, *clauses, operator="and"):
    return {"model": model_label, "operator": operator, "clauses": list(clauses)}


def reply(outcome, *, model_label=RULE_MODEL, query_body=None, questions=(), notes=""):
    """A whole reply envelope, as structured outputs would deliver it.

    Always carries BOTH arms, because the schema requires both to be present - which is also
    the trap: a "questions" reply ships a query alongside, and reading it would apply a query
    nobody wrote.
    """
    return {
        "outcome": outcome,
        "query": query_body if query_body is not None else query(model_label),
        "questions": list(questions),
        "notes": notes,
    }


class FakeQueryWriter:
    """Stands in for the Claude client, and records what it was asked."""

    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.calls = []

    def generate_structured_json(self, *, system_prompt, user_prompt, response_format):
        self.calls.append(
            {
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "response_format": response_format,
            }
        )
        return QueryWriterReply(payload=self.payloads.pop(0), model="claude-opus-5-5")


class FieldCatalogTests(TestCase):
    def test_every_field_in_the_catalog_is_one_the_compiler_accepts(self):
        """The catalog and the builder's dropdowns read the same registry.

        If this ever fails, the prompt is offering Claude a field the query would be rejected
        for using - the one failure mode that no amount of prompt wording can fix.
        """
        for model_label, entry in MODEL_REGISTRY.items():
            catalog = build_field_catalog(model_label)
            self.assertEqual(
                {field.name for field in catalog},
                set(entry["field_operators"]),
                f"{model_label} catalog does not match the registry",
            )
            for field in catalog:
                self.assertEqual(
                    set(field.operators),
                    set(entry["field_operators"][field.name]),
                    f"{model_label}.{field.name} operators do not match the registry",
                )

    def test_a_choice_field_sends_its_allowed_values(self):
        """The single most useful thing in the prompt: the exact legal values.

        Without it, `address_type` is a free-text guess.
        """
        text = build_field_catalog_text(ADDRESS_MODEL)
        self.assertIn("address_type", text)
        self.assertIn("ip_netmask", text)
        self.assertIn("fqdn", text)

    def test_a_boolean_field_says_its_value_is_not_a_string(self):
        text = build_field_catalog_text(ADDRESS_MODEL)
        self.assertIn("is_edl", text)
        self.assertIn("JSON boolean: true or false, not a string", text)

    def test_the_two_most_used_computed_fields_are_described(self):
        """`hostname` and `serial_number` are searchable on 72 models each.

        `serial_number` is computed on all 72 and `hostname` on 71, so nothing can be derived
        about them - they live in a compiler, not on the model. Without SHARED_FIELD_NOTES the
        most-used searchable fields in the whole registry would reach the prompt as a bare
        name. AddressObject is not one of the 72, which is why this asks AdminUser.
        """
        text = build_field_catalog_text("integrations.AdminUser")
        for name in ("hostname", "serial_number"):
            self.assertIn(SHARED_FIELD_NOTES[name], text, f"{name} lost its description")

    def test_a_field_states_the_value_type_its_own_compiler_accepts(self):
        """The bug this feature shipped with for an afternoon.

        The retired OpenAI prompt said every value is a string. That is true of security
        rules and wrong for 44 of the other 74 models: 347 searchable fields take a native
        JSON boolean and 99 take a native number. A string there validates and then fails to
        compile.
        """
        by_name = {field.name: field for field in build_field_catalog(ADDRESS_MODEL)}
        self.assertEqual(by_name["is_edl"].json_type, "boolean")
        self.assertEqual(by_name["num_hosts"].json_type, "integer")
        self.assertEqual(by_name["name"].json_type, "string")

    def test_a_field_that_takes_both_types_is_reported_as_the_stricter_one(self):
        """`SecurityRule.disabled` coerces: it accepts the string "true" AND the boolean.

        The probe tries boolean first and returns the first type that compiles, so a field
        like this is reported as a boolean - which the compiler always accepts. The rule this
        replaces claimed the whole model took strings; 34 of its fields are booleans and 6 are
        numbers, so that claim was wrong even where it came from.
        """
        by_name = {field.name: field for field in build_field_catalog(RULE_MODEL)}
        self.assertEqual(by_name["disabled"].json_type, "boolean")
        model_class = MODEL_REGISTRY[RULE_MODEL]["model_class"]
        for accepted in (True, "true"):
            compile_predicate(
                model_class, query(RULE_MODEL, clause("disabled", "eq", accepted))
            )

    def test_the_allowed_values_probe_still_finds_the_two_fields_that_need_it(self):
        """This probe reads the compiler's error WORDING, so it is fragile by nature.

        `ManagementInterface.exposure` and `.service_enabled` constrain their values in the
        compiler rather than in a Django choices list. If that message is reworded, this fails
        here rather than the prompt quietly going back to offering free text.
        """
        by_name = {
            field.name: field
            for field in build_field_catalog("integrations.ManagementInterface")
        }
        self.assertIn("unrestricted", by_name["exposure"].choices)
        self.assertIn("undetermined", by_name["exposure"].choices)
        self.assertIn("https", by_name["service_enabled"].choices)

    def test_every_field_on_every_model_states_a_type_the_compiler_takes(self):
        """The end-to-end proof, across all 929 searchable fields.

        Builds the clause the catalog and schema say to build, and compiles it. The two
        exceptions are the semantic IPv4 address fields on security rules, which need an
        address rather than any string - which the model notes in the prompt say outright.
        """
        semantic_address_fields = {"source_address", "destination_address"}
        compiled = 0
        failures = []
        for model_label, entry in MODEL_REGISTRY.items():
            for field in build_field_catalog(model_label):
                if field.name in semantic_address_fields:
                    continue
                operator = field.operators[0]
                if operator == "is_empty" and len(field.operators) > 1:
                    operator = field.operators[1]
                if field.choices:
                    value = field.choices[0]
                elif field.json_type == "boolean":
                    value = True
                elif field.json_type == "integer":
                    value = 1
                else:
                    value = "x"
                node = query(
                    model_label, clause(field.name, operator, value)
                )
                try:
                    compile_predicate(entry["model_class"], node)
                    compiled += 1
                except Exception as exc:
                    failures.append(
                        f"{model_label}.{field.name} {operator}={value!r}: {exc}"
                    )
        self.assertEqual(failures, [], f"{len(failures)} fields would not compile")
        self.assertGreater(compiled, 900)

    def test_the_catalog_is_byte_identical_between_builds(self):
        """`field_operators` values are SETS.

        Iterating them would reorder the prompt between processes under hash randomization,
        which costs a prompt-cache hit on every request and buys nothing.
        """
        for model_label in (RULE_MODEL, ADDRESS_MODEL):
            self.assertEqual(
                build_field_catalog_text(model_label),
                build_field_catalog_text(model_label),
            )
        self.assertEqual(build_system_prompt(RULE_MODEL), build_system_prompt(RULE_MODEL))

    def test_every_searchable_model_can_build_a_catalog_and_a_prompt(self):
        for model_label in MODEL_REGISTRY:
            self.assertTrue(build_field_catalog(model_label), model_label)
            self.assertIn(model_label, build_system_prompt(model_label))


class ReplySchemaTests(TestCase):
    @staticmethod
    def _refs(node):
        found = []
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "$ref":
                    found.append(value)
                else:
                    found.extend(ReplySchemaTests._refs(value))
        elif isinstance(node, list):
            for value in node:
                found.extend(ReplySchemaTests._refs(value))
        return found

    def test_the_schema_is_not_recursive(self):
        """Claude's structured outputs reject a recursive schema.

        The natural schema for a nesting query language IS recursive - `node` refers to
        `group`, which refers back to `node` - and that is what the retired security-rules
        schema wrote. This is the regression test for that: somebody tidying the bounded-depth
        expansion back into a cycle gets a failure here instead of a 400 from the API.
        """
        for model_label in (RULE_MODEL, ADDRESS_MODEL):
            defs = build_reply_schema(model_label)["schema"]["$defs"]
            graph = {
                name: {ref.split("/")[-1] for ref in self._refs(body)}
                for name, body in defs.items()
            }
            visiting, done = set(), set()

            def has_cycle(name):
                if name in visiting:
                    return True
                if name in done:
                    return False
                visiting.add(name)
                for child in graph.get(name, ()):
                    if has_cycle(child):
                        return True
                visiting.discard(name)
                done.add(name)
                return False

            self.assertFalse(
                any(has_cycle(name) for name in graph),
                f"{model_label} schema became recursive",
            )

    def test_every_reference_in_the_schema_resolves(self):
        for model_label in MODEL_REGISTRY:
            schema = build_reply_schema(model_label)["schema"]
            named = set(schema["$defs"])
            used = {ref.split("/")[-1] for ref in self._refs(schema)}
            self.assertFalse(used - named, f"{model_label} has dangling references")

    def test_a_clause_can_only_name_a_field_this_model_has(self):
        """What the schema still refuses outright.

        It was one schema per field, which also refused the wrong operator and the wrong value
        type. That does not fit - see `_clause_schema` - so what survives here is the field
        name, and the pairing moves to the validator. The test below proves it is caught
        there, so this is a guarantee relocated rather than dropped.
        """
        clause_schema = build_reply_schema(ADDRESS_MODEL)["schema"]["$defs"]["clause"]
        fields = clause_schema["properties"]["field"]["enum"]
        self.assertIn("is_edl", fields)
        self.assertIn("num_hosts", fields)
        # A field of another model, which is what a schema-less `field` would let through.
        self.assertNotIn("disabled", fields)

    def test_a_value_may_be_any_of_the_three_types_the_compilers_take(self):
        """Measured 2026-12-10: 347 fields take a boolean and 99 a number.

        A string-only value would validate and then fail to compile on 44 of the 75 models,
        which is the defect this feature shipped with before the probe was written.
        """
        clause_schema = build_reply_schema(ADDRESS_MODEL)["schema"]["$defs"]["clause"]
        types = {option["type"] for option in clause_schema["properties"]["value"]["anyOf"]}
        self.assertEqual(types, {"string", "boolean", "number"})

    def test_the_schema_stays_small_enough_for_the_api_to_compile(self):
        """The 400 that one schema per field produced, pinned so it cannot come back.

        `integrations.SecurityRule` was 47 KB and 237 refs and returned "The compiled grammar
        is too large". The ceiling below is not the API's - nobody here can measure that - it
        is an order of magnitude under what failed, which is the point: a change that starts
        multiplying defs per field again trips this on a laptop rather than in front of
        somebody writing a query.
        """
        worst = max(
            (len(json.dumps(build_reply_schema(model_label))), model_label)
            for model_label in MODEL_REGISTRY
        )
        self.assertLess(worst[0], 10000, f"{worst[1]} schema is {worst[0]} bytes")

    def test_the_wrong_operator_for_a_field_is_caught_by_the_validator(self):
        """Where the guarantee the schema used to give now lives.

        `num_hosts contains "x"` was impossible to produce; now it is possible and refused,
        with the field and operator named, so the repair loop can send the error back.
        """
        bad = query(ADDRESS_MODEL, clause("num_hosts", "contains", "x"))
        with self.assertRaises(SearchSyntaxError) as caught:
            validate_search_payload(bad)
        self.assertIn("num_hosts", str(caught.exception))
        self.assertIn("contains", str(caught.exception))

    def test_the_deepest_level_holds_clauses_and_no_group(self):
        """What stops the cycle. The deepest node must offer no group to nest into."""
        defs = build_query_schema(ADDRESS_MODEL, max_depth=2)["$defs"]
        deepest = json.dumps(defs["node_2"])
        self.assertNotIn("group_", deepest)
        self.assertIn("group_1", json.dumps(defs["node_1"]))

    def test_the_schema_uses_nothing_structured_outputs_rejects(self):
        """The one thing about the live API that can be checked without calling it.

        Structured outputs reject numerical constraints, string-length constraints and any
        `additionalProperties` other than false, and every object must declare it. None of
        those are things the builders reach for today - this is here so that adding a
        `minimum` to `num_hosts`, which is the obvious next idea, fails on this machine
        instead of as a 400 in front of somebody writing a query.
        """
        rejected_keywords = {
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
            "multipleOf",
            "minLength",
            "maxLength",
            "pattern",
            "minItems",
            "maxItems",
            "uniqueItems",
        }

        def walk(node, path="schema"):
            if isinstance(node, dict):
                present = rejected_keywords & set(node)
                self.assertFalse(
                    present, f"{path} uses {sorted(present)}, which structured outputs reject"
                )
                if node.get("type") == "object":
                    self.assertIs(
                        node.get("additionalProperties"),
                        False,
                        f"{path} is an object without additionalProperties false",
                    )
                for key, value in node.items():
                    walk(value, f"{path}.{key}")
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, f"{path}[{index}]")

        for model_label in MODEL_REGISTRY:
            walk(build_reply_schema(model_label)["schema"], model_label)

    def test_both_arms_of_the_reply_are_required(self):
        """Structured outputs require every declared property to be in `required`.

        So a questions reply carries an unused query and vice versa, and `outcome` is the only
        safe way to tell which arm was meant.
        """
        schema = build_reply_schema(RULE_MODEL)["schema"]
        self.assertEqual(
            set(schema["required"]), {"outcome", "query", "questions", "notes"}
        )
        self.assertEqual(
            set(schema["properties"]["outcome"]["enum"]), {"query", "questions"}
        )


class TranslatorTests(TestCase):
    def test_it_writes_a_query_for_a_model_that_is_not_security_rules(self):
        """The whole point of generalizing: the retired path knew one model of 75."""
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
                    notes="Took EDL to mean is_edl true.",
                )
            ]
        )
        outcome = write_query(ADDRESS_MODEL, "show me the EDLs", client=writer)

        self.assertIsInstance(outcome, WrittenQuery)
        self.assertEqual(outcome.canonical_query["model"], ADDRESS_MODEL)
        self.assertEqual(outcome.notes, "Took EDL to mean is_edl true.")
        self.assertEqual(outcome.attempts, 1)

    def test_it_asks_when_the_request_could_mean_two_different_sets_of_rows(self):
        writer = FakeQueryWriter(
            [
                reply(
                    "questions",
                    model_label=ADDRESS_MODEL,
                    questions=["How many hosts counts as big?"],
                    notes="Big is not a number here.",
                )
            ]
        )
        outcome = write_query(ADDRESS_MODEL, "show me the big ones", client=writer)

        self.assertIsInstance(outcome, AskedQuestions)
        self.assertEqual(outcome.questions, ("How many hosts counts as big?",))
        self.assertEqual(len(writer.calls), 1, "asking must not be retried")

    def test_a_question_reply_never_falls_through_to_the_query_beside_it(self):
        """The P646 hazard, one layer up.

        A questions reply carries an empty query because the schema demands one. An empty
        `and` group matches every row, and every row would become a finding. Claiming to ask
        and then asking nothing must be treated as a failed attempt, not as that query.
        """
        writer = FakeQueryWriter(
            [
                reply("questions", model_label=ADDRESS_MODEL, questions=[]),
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
                ),
            ]
        )
        outcome = write_query(ADDRESS_MODEL, "the EDLs", client=writer)

        self.assertIsInstance(outcome, WrittenQuery)
        self.assertTrue(outcome.canonical_query["clauses"], "applied a clause-less query")
        self.assertEqual(len(writer.calls), 2)
        self.assertIn("asked none", writer.calls[1]["user_prompt"])

    def test_it_trims_an_interview_down_to_three_questions(self):
        writer = FakeQueryWriter(
            [
                reply(
                    "questions",
                    model_label=ADDRESS_MODEL,
                    questions=[f"Question {n}?" for n in range(1, 8)],
                )
            ]
        )
        outcome = write_query(ADDRESS_MODEL, "something vague", client=writer)
        self.assertEqual(len(outcome.questions), 3)

    def test_it_repairs_a_first_attempt_the_validator_rejects(self):
        """The reason this is a loop and not a single call.

        The validator's own complaint goes back, naming the field at fault, and the second
        attempt is usually right.
        """
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("num_hosts", "contains", 50000)),
                ),
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("num_hosts", "gt", 50000)),
                ),
            ]
        )
        outcome = write_query(ADDRESS_MODEL, "address objects over 50000 hosts", client=writer)

        self.assertIsInstance(outcome, WrittenQuery)
        self.assertEqual(outcome.attempts, 2)
        self.assertIn("rejected", writer.calls[1]["user_prompt"])
        self.assertIn("num_hosts", writer.calls[1]["user_prompt"])

    def test_a_query_that_validates_but_will_not_compile_is_sent_back(self):
        """What validating alone missed.

        A boolean field handed the string "true" passes `validate_search_payload` and fails
        the per-model compiler. Before the loop compiled, that reached the builder as a query
        that then refused to run.
        """
        writer = FakeQueryWriter(
            [
                # The string, on purpose: this is the shape the retired prompt asked for.
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("is_edl", "eq", "true")),
                ),
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
                ),
            ]
        )
        outcome = write_query(ADDRESS_MODEL, "show me the EDLs", client=writer)

        self.assertIsInstance(outcome, WrittenQuery)
        self.assertEqual(outcome.attempts, 2)
        self.assertIs(outcome.canonical_query["clauses"][0]["value"], True)
        self.assertIn("boolean", writer.calls[1]["user_prompt"])

    def test_it_will_not_interview_a_second_time(self):
        """Jason, 2026-12-10: the point is to suppress the assistant reflex, not to invite
        clarification. Once the person has answered, asking again is that reflex, so the
        attempt is spent instead of being returned as another round of questions."""
        writer = FakeQueryWriter(
            [
                reply("questions", questions=["And which vsys?"]),
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
                ),
            ]
        )
        outcome = write_query(
            ADDRESS_MODEL,
            "show me the EDLs",
            client=writer,
            answers="Q: Which namespace? A: shared",
        )

        self.assertIsInstance(outcome, WrittenQuery)
        self.assertEqual(outcome.attempts, 2)
        self.assertIn("Do not ask again", writer.calls[1]["user_prompt"])

    def test_a_first_round_of_questions_still_comes_back(self):
        """The channel is closed by the person having answered, not by existing at all."""
        writer = FakeQueryWriter([reply("questions", questions=["Which vsys?"])])
        outcome = write_query(ADDRESS_MODEL, "show me the EDLs", client=writer)

        self.assertIsInstance(outcome, AskedQuestions)
        self.assertEqual(outcome.questions, ("Which vsys?",))

    def test_the_prompt_forbids_the_helpful_question(self):
        """The four openings that give the reflex away are named outright."""
        prompt = build_system_prompt(ADDRESS_MODEL)
        self.assertIn("ASKING IS A FAILURE REPORT", prompt)
        for opening in ("would you like", "should I", "do you also", "just to confirm"):
            self.assertIn(opening, prompt)
        self.assertIn("offer alternatives", prompt)
        self.assertIn("suggest extra conditions", prompt)

    def test_notes_are_fenced_off_from_suggestions_too(self):
        """Otherwise the suggestion it was told not to ask simply reappears in notes."""
        prompt = build_system_prompt(ADDRESS_MODEL)
        self.assertIn("not for suggestions, offers, next steps", prompt)

    def test_it_gives_up_after_the_last_attempt_rather_than_returning_a_bad_query(self):
        bad = query(ADDRESS_MODEL, clause("num_hosts", "contains", 50000))
        writer = FakeQueryWriter(
            [reply("query", model_label=ADDRESS_MODEL, query_body=bad) for _ in range(3)]
        )
        with self.assertRaises(QueryWriterInvalidQueryError):
            write_query(ADDRESS_MODEL, "over 50000 hosts", client=writer)
        self.assertEqual(len(writer.calls), 3)

    def test_an_empty_request_is_refused_before_anything_is_sent(self):
        writer = FakeQueryWriter([])
        with self.assertRaises(PlainLanguageQueryError):
            write_query(ADDRESS_MODEL, "   ", client=writer)
        self.assertEqual(writer.calls, [])

    def test_answers_from_an_earlier_turn_reach_the_prompt(self):
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("num_hosts", "gt", 50000)),
                )
            ]
        )
        write_query(
            ADDRESS_MODEL,
            "show me the big ones",
            client=writer,
            answers="Q: How many hosts counts as big?\nA: over 50000",
        )
        sent = writer.calls[0]["user_prompt"]
        self.assertIn("show me the big ones", sent)
        self.assertIn("over 50000", sent)

    def test_the_security_rule_concept_check_still_catches_a_dropped_destination(self):
        """Carried over from the retired path, and still applied where it is true."""
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    query_body=query(RULE_MODEL, clause("application", "contains", "ms-teams")),
                ),
                reply(
                    "query",
                    query_body=query(
                        RULE_MODEL,
                        clause("application", "contains", "ms-teams"),
                        clause("destination_address_name", "contains", "saas"),
                    ),
                ),
            ]
        )
        outcome = write_query(
            RULE_MODEL, "Show Teams rules to destination address name saas", client=writer
        )
        self.assertEqual(outcome.attempts, 2)
        self.assertIn("destination", writer.calls[1]["user_prompt"].lower())

    def test_the_concept_check_does_not_run_on_another_model(self):
        """Those regexes are about sources, destinations and zones.

        On a model with no such field they would reject every query, so they are applied to
        security rules and not faked elsewhere.
        """
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("name", "contains", "edl")),
                )
            ]
        )
        outcome = write_query(
            ADDRESS_MODEL, "address objects whose destination name contains edl", client=writer
        )
        self.assertIsInstance(outcome, WrittenQuery)
        self.assertEqual(len(writer.calls), 1)


class GroundingTests(TestCase):
    def _vocabulary(self):
        station = ManagementStation.objects.create(
            station_type=ManagementStation.StationType.PAN_PANORAMA,
            hostname="panorama.local",
        )
        SecurityRuleSearchVocabularyEntry.objects.create(
            management_station=station,
            field_family=SecurityRuleSearchVocabularyEntry.FieldFamily.DESTINATION_ADDRESS_NAME,
            canonical_value="ao-sanctioned-saas-provider-endpoints-01",
            rule_count=5,
            usage_count=7,
        )
        return station

    def test_the_estates_own_names_reach_the_prompt_for_security_rules(self):
        self._vocabulary()
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    query_body=query(
                        RULE_MODEL,
                        clause(
                            "destination_address_name",
                            "contains",
                            "ao-sanctioned-saas-provider-endpoints-01",
                        ),
                    ),
                )
            ]
        )
        write_query(
            RULE_MODEL, "Show rules going to sanctioned SaaS.", client=writer
        )
        self.assertIn(
            "ao-sanctioned-saas-provider-endpoints-01", writer.calls[0]["user_prompt"]
        )

    def test_no_vocabulary_is_invented_for_a_model_that_has_no_index(self):
        """Only security rules has one. Sending candidate values for another model would be
        worse than sending none."""
        self._vocabulary()
        prompts = build_prompts(ADDRESS_MODEL, "show me sanctioned saas address objects")
        self.assertNotIn("ao-sanctioned-saas-provider-endpoints-01", prompts.request_prompt)


class CopyPromptTests(TestCase):
    def test_the_copied_prompt_is_the_prompt_that_would_be_sent(self):
        """Not a rendering of it - the same builders produce both."""
        prompts = build_prompts(ADDRESS_MODEL, "show me the EDLs")
        self.assertEqual(prompts.system_prompt, build_system_prompt(ADDRESS_MODEL))
        self.assertEqual(
            prompts.response_schema, build_reply_schema(ADDRESS_MODEL)
        )

    def test_the_copied_text_carries_the_fields_the_schema_and_the_request(self):
        text = build_prompts(ADDRESS_MODEL, "show me the EDLs").as_copyable_text()
        self.assertIn("is_edl", text)
        self.assertIn("show me the EDLs", text)
        self.assertIn("\"clause\"", text)
        self.assertIn(ADDRESS_MODEL, text)


class RequestShapeTests(TestCase):
    """What the SDK would be called with.

    This is as close to the live API as this checkout can get: there is no key here, so the
    body below has never been sent. What it does prove is that the four things most easily got
    wrong are right - the model, the effort being set rather than defaulted, thinking being
    adaptive, and the system prompt being marked cacheable.
    """

    def _capture(self, *, response):
        captured = {}
        client = ClaudeQueryWriterClient(api_key="sk-ant-test")

        def fake_create(**kwargs):
            captured.update(kwargs)
            return response

        client._client.beta.messages.create = fake_create
        return client, captured

    @staticmethod
    def _response(*, stop_reason="end_turn", text='{"outcome":"query"}'):
        class Block:
            type = "text"

            def __init__(self, value):
                self.text = value

        class Usage:
            input_tokens = 11
            output_tokens = 22
            cache_read_input_tokens = 33

        class Response:
            model = "claude-opus-5-5"
            usage = Usage()
            stop_details = None

            def __init__(self):
                self.stop_reason = stop_reason
                self.content = [Block(text)] if text else []

        return Response()

    def test_the_request_names_the_current_opus_and_sets_effort_explicitly(self):
        """This model defaults to an effort a level below its predecessor's.

        Leaving it out would quietly lower how hard it works on a query nobody checks.
        """
        client, captured = self._capture(response=self._response())
        client.generate_structured_json(
            system_prompt="rules", user_prompt="ask", response_format={"schema": {}}
        )
        self.assertEqual(captured["model"], DEFAULT_MODEL)
        self.assertEqual(captured["output_config"]["effort"], DEFAULT_EFFORT)
        self.assertEqual(captured["thinking"], {"type": "adaptive"})
        self.assertEqual(captured["output_config"]["format"]["type"], "json_schema")

    def test_the_format_carries_the_schema_and_nothing_the_api_refuses(self):
        """The API rejects an unknown key beside the schema, and this sends the real one.

        The capture tests above used a hand-written `response_format`, so a key the builder
        added but the API refuses was invisible to them: they asserted the `type` was right
        and never that nothing else was there. `build_reply_schema` carried a `name`, left
        over from the retired OpenAI path, and the first live request came back

            400 output_config.format.name: Extra inputs are not permitted

        so no query was written at all. This builds the format the way the view does and
        asserts the exact key set the API accepts.
        """
        client, captured = self._capture(response=self._response())
        client.generate_structured_json(
            system_prompt="rules",
            user_prompt="ask",
            response_format=build_reply_schema("integrations.SecurityRule"),
        )
        sent = captured["output_config"]["format"]
        self.assertEqual(
            set(sent),
            {"type", "schema"},
            "output_config.format takes `type` and `schema` only; anything else is a 400.",
        )
        self.assertEqual(sent["type"], "json_schema")
        self.assertEqual(sent["schema"]["type"], "object")

    def test_the_system_prompt_is_marked_cacheable(self):
        client, captured = self._capture(response=self._response())
        client.generate_structured_json(
            system_prompt="rules", user_prompt="ask", response_format={"schema": {}}
        )
        self.assertEqual(
            captured["system"][0]["cache_control"], {"type": "ephemeral"}
        )

    def test_a_safety_decline_is_read_before_the_content_is(self):
        """A decline is an HTTP 200 whose body does not follow the schema.

        Parsing first would report a JSON problem for what is actually a refusal.
        """
        client, _ = self._capture(
            response=self._response(stop_reason="refusal", text="not json at all")
        )
        with self.assertRaises(QueryWriterRefusedError):
            client.generate_structured_json(
                system_prompt="r", user_prompt="a", response_format={"schema": {}}
            )

    def test_a_truncated_answer_is_an_error_rather_than_a_parse_failure(self):
        client, _ = self._capture(
            response=self._response(stop_reason="max_tokens", text='{"outcome":')
        )
        with self.assertRaises(QueryWriterRequestError):
            client.generate_structured_json(
                system_prompt="r", user_prompt="a", response_format={"schema": {}}
            )

    def test_a_missing_key_is_refused_at_construction(self):
        with self.assertRaises(QueryWriterRequestError):
            ClaudeQueryWriterClient(api_key="")


class SdkIsNotLoadedUntilItIsNeededTests(TestCase):
    """Jason, 2026-12-10: "I'd prefer the library not load until an api-key is defined."

    It was worse than a preference. `urls.py` imports `plain_language/views.py`, which
    imports `client.py` - so a module-level `import anthropic` made the package a hard
    requirement of every page in the app. In an environment without it, `manage.py migrate`
    died inside Django's URL check before it reached a single migration.
    """

    def test_no_module_in_the_app_imports_the_sdk_at_module_level(self):
        """A static guard, because the cost of regressing this is the whole site.

        An import inside a function is fine - that is the fix. An import at column zero is
        the defect, wherever it reappears.
        """
        app_root = Path(__file__).resolve().parent.parent
        offenders = []
        for path in sorted(app_root.rglob("*.py")):
            for number, line in enumerate(
                path.read_text().splitlines(), start=1
            ):
                if re.match(r"^(import anthropic|from anthropic)\b", line):
                    offenders.append(f"{path.relative_to(app_root)}:{number}")
        self.assertEqual(
            offenders,
            [],
            "the SDK must be imported inside a function, not at module level: "
            f"{offenders}",
        )

    def test_the_url_configuration_loads_without_the_sdk_installed(self):
        """The failure Jason actually hit, as a test."""
        with mock.patch.dict(sys.modules, {"anthropic": None}):
            reloaded = importlib.reload(
                importlib.import_module("assessments.plain_language.client")
            )
            self.assertTrue(hasattr(reloaded, "ClaudeQueryWriterClient"))
        # Put the real module back for everything that follows.
        importlib.reload(importlib.import_module("assessments.plain_language.client"))

    def test_building_a_client_without_the_sdk_says_to_use_copy_prompt(self):
        """Restricted environments are what Copy Prompt is for, so the error names it."""
        with mock.patch.dict(sys.modules, {"anthropic": None}):
            with self.assertRaises(QueryWriterNotConfiguredError) as caught:
                ClaudeQueryWriterClient(api_key="sk-ant-not-a-real-key")
        self.assertIn("Copy Prompt", str(caught.exception))

    def test_copy_prompt_needs_no_sdk_at_all(self):
        """The whole point: the restricted path does not touch the library."""
        with mock.patch.dict(sys.modules, {"anthropic": None}):
            prompts = build_prompts(ADDRESS_MODEL, "external dynamic lists never fetched")
            self.assertIn("THE MODEL IS: " + ADDRESS_MODEL, prompts.as_copyable_text())


class SettingsModelTests(TestCase):
    def test_there_is_only_ever_one_row(self):
        first = QueryWriterSettings.singleton()
        first.api_key = "sk-ant-one"
        first.save()
        second = QueryWriterSettings.singleton()
        second.api_key = "sk-ant-two"
        second.save()
        self.assertEqual(QueryWriterSettings.objects.count(), 1)
        self.assertEqual(QueryWriterSettings.singleton().api_key, "sk-ant-two")

    def test_an_unset_row_reads_as_not_configured(self):
        self.assertFalse(QueryWriterSettings.singleton().is_configured)

    def test_the_mask_shows_four_characters_and_only_when_there_are_enough(self):
        row = QueryWriterSettings.singleton()
        row.api_key = "sk-ant-api03-abcdefghijkl"
        self.assertEqual(row.masked_api_key, "********ijkl")
        row.api_key = "short"
        self.assertEqual(row.masked_api_key, "*****")
        row.api_key = ""
        self.assertEqual(row.masked_api_key, "")


class QueryWriterPageTests(TestCase):
    def setUp(self):
        self.url = reverse("assessment_query_writer")

    def test_it_opens_for_any_searchable_object(self):
        response = self.client.get(self.url, {"model": ADDRESS_MODEL})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["model_label"], ADDRESS_MODEL)
        self.assertContains(response, "AddressObject")

    def test_an_unknown_model_falls_back_rather_than_erroring(self):
        response = self.client.get(self.url, {"model": "nope.NotAModel"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["model_label"], RULE_MODEL)

    def test_the_retired_security_rules_url_still_lands_here(self):
        response = self.client.get(reverse("assessment_security_rule_plain_language"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["model_label"], RULE_MODEL)

    def test_copy_prompt_works_with_no_api_key_set(self):
        """The whole reason Copy Prompt exists.

        A machine with no API access has no key to set. Demanding one before showing the
        prompt would lock out the case the button is for.
        """
        self.assertFalse(QueryWriterSettings.singleton().is_configured)
        response = self.client.post(
            self.url,
            {
                "model_label": ADDRESS_MODEL,
                "request_text": "show me the EDLs",
                "action": "copy",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("is_edl", response.context["copied_prompt"])
        self.assertIn("show me the EDLs", response.context["copied_prompt"])

    def test_a_missing_package_is_not_reported_as_a_missing_key(self):
        """The page told Jason the wrong thing, and sent him to a remedy that cannot work.

        On 2026-12-10 his key WAS stored and `anthropic` was not installed, and the page said
        "No Claude API key is set. Set one on the settings page." Setting it again would have
        changed nothing. The view caught the shared parent class and substituted its own
        no-key wording, discarding the accurate message the exception carried.

        The old test asserted the no-key message from a no-key state, so it could never have
        caught this. This one puts the page in the state he was actually in.
        """
        settings_row = QueryWriterSettings.singleton()
        settings_row.api_key = "sk-ant-stored-and-valid"
        settings_row.save()

        with mock.patch(
            "assessments.plain_language.client._load_sdk",
            side_effect=QueryWriterSdkMissingError(
                "The anthropic package is not installed in this environment, so a query "
                "cannot be written here. Use Copy Prompt and paste the answer into the "
                "builder instead."
            ),
        ):
            response = self.client.post(
                self.url,
                {
                    "model_label": ADDRESS_MODEL,
                    "request_text": "show me the EDLs",
                    "action": "write",
                },
            )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "anthropic package is not installed")
        self.assertNotContains(response, "No Claude API key is set")

    def test_the_page_warns_about_a_missing_package_before_anybody_submits(self):
        """A stored key and an absent library look identical until the submit fails."""
        settings_row = QueryWriterSettings.singleton()
        settings_row.api_key = "sk-ant-stored-and-valid"
        settings_row.save()

        with mock.patch(
            "assessments.plain_language.views.sdk_is_available", return_value=False
        ):
            response = self.client.get(self.url)

        self.assertFalse(response.context["sdk_available"])
        self.assertContains(response, "package is not installed here")
        self.assertNotContains(response, "No Claude API key is set")

    def test_write_query_with_no_key_says_what_to_do_instead(self):
        response = self.client.post(
            self.url,
            {
                "model_label": ADDRESS_MODEL,
                "request_text": "show me the EDLs",
                "action": "write",
            },
        )
        self.assertEqual(response.status_code, 200)
        errors = response.context["form"].non_field_errors()
        self.assertTrue(any("No Claude API key" in error for error in errors))
        self.assertTrue(any("Copy Prompt" in error for error in errors))

    def test_the_page_says_so_when_no_key_is_set(self):
        response = self.client.get(self.url, {"model": ADDRESS_MODEL})
        self.assertFalse(response.context["is_configured"])
        self.assertContains(response, "No Claude API key is set")

    def test_a_written_query_lands_in_the_builder_for_that_object(self):
        row = QueryWriterSettings.singleton()
        row.api_key = "sk-ant-test"
        row.save()

        written = WrittenQuery(
            canonical_query=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
            notes="Took EDL to mean is_edl true.",
        )
        with self.settings():
            import assessments.plain_language.views as views_module

            original_write = views_module.write_query
            original_client = views_module._build_client
            views_module._build_client = lambda: object()
            views_module.write_query = lambda *a, **k: written
            try:
                response = self.client.post(
                    self.url,
                    {
                        "model_label": ADDRESS_MODEL,
                        "request_text": "show me the EDLs",
                        "action": "write",
                    },
                )
            finally:
                views_module.write_query = original_write
                views_module._build_client = original_client

        self.assertEqual(response.status_code, 302)
        state = ConfigurationSearchState.objects.get()
        self.assertEqual(state.model_label, ADDRESS_MODEL)
        self.assertEqual(state.query_text, "show me the EDLs")
        self.assertEqual(state.writer_notes, "Took EDL to mean is_edl true.")
        self.assertIn(f"search_state={state.token}", response["Location"])
        self.assertIn("edit_search=1", response["Location"])

    def test_questions_come_back_on_the_page_with_the_request_still_in_the_box(self):
        row = QueryWriterSettings.singleton()
        row.api_key = "sk-ant-test"
        row.save()

        asked = AskedQuestions(
            questions=("How many hosts counts as big?",), notes="Big is not a number here."
        )
        import assessments.plain_language.views as views_module

        original_write = views_module.write_query
        original_client = views_module._build_client
        views_module._build_client = lambda: object()
        views_module.write_query = lambda *a, **k: asked
        try:
            response = self.client.post(
                self.url,
                {
                    "model_label": ADDRESS_MODEL,
                    "request_text": "show me the big ones",
                    "action": "write",
                },
            )
        finally:
            views_module.write_query = original_write
            views_module._build_client = original_client

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.context["asked_questions"], ["How many hosts counts as big?"]
        )
        self.assertContains(response, "How many hosts counts as big?")
        # The next submit has to carry all three: the request, what was asked, what was said.
        self.assertContains(response, "show me the big ones")
        self.assertIn(
            "How many hosts counts as big?",
            response.context["form"]["asked_questions"].value(),
        )

    def test_the_prompt_comes_back_prefilled_from_a_search_state(self):
        state = ConfigurationSearchState.objects.create(
            model_label=ADDRESS_MODEL,
            query_text="show me the EDLs",
            canonical_query=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
        )
        response = self.client.get(
            self.url, {"model": ADDRESS_MODEL, "search_state": str(state.token)}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.context["form"].initial["request_text"], "show me the EDLs"
        )


class QueryWriterSettingsPageTests(TestCase):
    def setUp(self):
        self.url = reverse("assessment_query_writer_settings")

    def test_it_saves_a_key(self):
        response = self.client.post(
            self.url, {"api_key": "sk-ant-secret-value", "model_name": "", "effort": ""}
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            QueryWriterSettings.singleton().api_key, "sk-ant-secret-value"
        )

    def test_the_stored_key_never_reaches_the_page(self):
        """It is already in plaintext in the database. Rendering it would put it in the page
        source of every visit as well."""
        row = QueryWriterSettings.singleton()
        row.api_key = "sk-ant-secret-value"
        row.save()
        response = self.client.get(self.url)
        self.assertNotContains(response, "sk-ant-secret-value")
        self.assertContains(response, row.masked_api_key)

    def test_a_blank_key_field_keeps_the_stored_key(self):
        """So somebody changing only the effort level does not have to paste the key again."""
        row = QueryWriterSettings.singleton()
        row.api_key = "sk-ant-keep-me"
        row.save()
        self.client.post(self.url, {"api_key": "", "model_name": "", "effort": "max"})
        refreshed = QueryWriterSettings.singleton()
        self.assertEqual(refreshed.api_key, "sk-ant-keep-me")
        self.assertEqual(refreshed.effort, "max")

    def test_removing_the_key_takes_its_own_action(self):
        row = QueryWriterSettings.singleton()
        row.api_key = "sk-ant-remove-me"
        row.save()
        response = self.client.post(reverse("assessment_query_writer_remove_key"))
        self.assertEqual(response.status_code, 302)
        self.assertEqual(QueryWriterSettings.singleton().api_key, "")

    def test_every_effort_level_is_one_the_api_accepts(self):
        self.assertEqual(
            [value for value, _label in QueryWriterSettings.Effort.choices],
            ["low", "medium", "high", "xhigh", "max"],
        )


class BuilderPageEntryPointTests(TestCase):
    def test_edit_prompt_carries_the_object_it_came_from(self):
        """It pointed at the retired security-rules URL with no model in it, so the button was
        only ever correct on one of 75 pages."""
        state = ConfigurationSearchState.objects.create(
            model_label="integrations.SecurityRule",
            query_text="show me disabled rules",
            canonical_query=query(RULE_MODEL, clause("disabled", "eq", "true")),
        )
        response = self.client.get(
            SECURITY_PAGE, {"search_state": str(state.token), "edit_search": "1"}
        )
        self.assertEqual(response.status_code, 200)
        edit_url = response.context["plain_language_edit_url"]
        self.assertIn(f"model={RULE_MODEL}", edit_url)
        self.assertIn(f"search_state={state.token}", edit_url)

    def test_ask_ai_is_there_when_no_prompt_produced_the_query(self):
        response = self.client.get(SECURITY_PAGE, {"edit_search": "1"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.context["plain_language_edit_url"], "")
        self.assertIn(f"model={RULE_MODEL}", response.context["query_writer_url"])
        self.assertContains(response, "Ask AI")

    def test_ask_ai_carries_the_query_the_page_is_standing_on(self):
        """Opening on an empty box is what made a calibration start from nothing.

        The page has a query; Ask AI used to send only the model, so the conditions already
        written down exactly had to be described again in prose.
        """
        state = ConfigurationSearchState.objects.create(
            model_label=RULE_MODEL,
            query_text="",
            canonical_query=query(RULE_MODEL, clause("disabled", "eq", "true")),
        )
        response = self.client.get(
            SECURITY_PAGE, {"search_state": str(state.token), "edit_search": "1"}
        )
        writer_url = response.context["query_writer_url"]
        self.assertIn(f"search_state={state.token}", writer_url)

    def test_ask_ai_carries_a_seeded_control_query(self):
        """`?control_query=<pk>` has no state token, and it is where a calibration starts."""
        control = Control.objects.create(
            control_id="PAN-TEST-ENTRY-001",
            name="Starting point",
            control_type=Control.ControlType.SECURITY_RULE,
            description="Prototype.",
            default_severity=Control.Severity.MEDIUM,
        )
        saved = ControlQuery.objects.create(
            control=control,
            name="Baseline",
            is_baseline=True,
            is_active=True,
            canonical_query=query(RULE_MODEL, clause("disabled", "eq", "true")),
        )
        response = self.client.get(
            SECURITY_PAGE, {"control_query": saved.pk, "edit_search": "1"}
        )
        self.assertIn(f"control_query={saved.pk}", response.context["query_writer_url"])

    def test_ask_ai_carries_nothing_when_the_page_has_no_query(self):
        response = self.client.get(SECURITY_PAGE, {"edit_search": "1"})
        writer_url = response.context["query_writer_url"]
        self.assertNotIn("search_state=", writer_url)
        self.assertNotIn("control_query=", writer_url)

    def test_what_the_writer_assumed_is_shown_above_the_rows(self):
        """These rows get read as findings about a customer's firewall. An assumption nobody
        can see is one nobody can correct."""
        state = ConfigurationSearchState.objects.create(
            model_label=RULE_MODEL,
            query_text="show me disabled rules",
            canonical_query=query(RULE_MODEL, clause("disabled", "eq", "true")),
            writer_notes="Took disabled to mean the rule is switched off.",
        )
        response = self.client.get(SECURITY_PAGE, {"search_state": str(state.token)})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "Took disabled to mean the rule is switched off.")


class SecurityRuleConceptTests(TestCase):
    """Carried over unchanged from the retired path.

    These test `detect_request_concepts` directly, which never knew a provider existed, so
    they are the same four assertions they were before - and still the only thing standing
    between a request that says "to sanctioned SaaS" and a query that quietly drops it.
    """

    def test_detected_concepts_allow_source_zone_query_without_source_address_field(self):
        concepts = detect_request_concepts(
            "Show rules in source zone trust.", {}, strong_grounding_score=6
        )
        validate_detected_concepts(concepts, {"from_zone"}, {"from_zone": ["trust"]})

    def test_detected_concepts_reject_missing_destination_for_directional_query(self):
        concepts = detect_request_concepts(
            "Show Teams rules going to sanctioned SaaS.",
            {
                "destination_address_name": [
                    GroundedVocabularyCandidate(
                        canonical_value="ao-sanctioned-saas-provider-endpoints-01",
                        rule_count=5,
                        usage_count=7,
                        score=10,
                    ),
                ]
            },
            strong_grounding_score=6,
        )
        with self.assertRaisesMessage(SearchSyntaxError, "destination address"):
            validate_detected_concepts(
                concepts, {"application"}, {"application": ["ms-teams"]}
            )

    def test_detected_concepts_do_not_infer_destination_address_when_destination_zone_is_explicit(self):
        concepts = detect_request_concepts(
            "Show enabled rules from source zone transit to destination zone internet.",
            {
                "destination_address_name": [
                    GroundedVocabularyCandidate(
                        canonical_value="ao-internet-services-01",
                        rule_count=8,
                        usage_count=10,
                        score=10,
                    ),
                ]
            },
            strong_grounding_score=6,
        )
        concept_names = {concept.name for concept in concepts}
        self.assertIn("source_zone", concept_names)
        self.assertIn("destination_zone", concept_names)
        self.assertNotIn("grounded_destination_address", concept_names)

    def test_detected_concepts_do_not_infer_source_address_when_source_zone_is_explicit(self):
        concepts = detect_request_concepts(
            "Show rules from source zone transit.",
            {
                "source_address_name": [
                    GroundedVocabularyCandidate(
                        canonical_value="ao-transit-users-01",
                        rule_count=4,
                        usage_count=6,
                        score=9,
                    ),
                ]
            },
            strong_grounding_score=6,
        )
        concept_names = {concept.name for concept in concepts}
        self.assertIn("source_zone", concept_names)
        self.assertNotIn("grounded_source_address", concept_names)


class EditingAnExistingQueryTests(TestCase):
    """Arriving from a query means changing it, not writing one from nothing.

    Jason's working practice, in his words on 2026-12-10: "When using ask AI from an existing
    query, I want the existing query to be sent with the prompt as an edit to the query." A
    calibration starts from a seeded query, and before this the writer opened on an empty box
    and ignored it - so the conditions already expressed exactly in JSON had to be described
    again in prose, and anything left out was silently dropped from the result.
    """

    def setUp(self):
        self.url = reverse("assessment_query_writer")
        self.existing = query(
            ADDRESS_MODEL,
            clause("is_edl", "eq", True),
            clause("name", "contains", "oep-"),
        )

    def _state(self, *, query_text="", canonical=None, model_label=ADDRESS_MODEL):
        return ConfigurationSearchState.objects.create(
            model_label=model_label,
            query_text=query_text,
            canonical_query=canonical if canonical is not None else self.existing,
        )

    # ---- what reaches the model -------------------------------------------------------

    def test_the_prompt_carries_the_query_and_asks_for_a_change(self):
        writer = FakeQueryWriter([reply("query", model_label=ADDRESS_MODEL,
                                        query_body=self.existing)])
        write_query(
            ADDRESS_MODEL,
            "also exclude the disabled ones",
            client=writer,
            current_query=self.existing,
        )
        sent = writer.calls[0]["user_prompt"]
        self.assertIn('"is_edl"', sent)
        self.assertIn('"contains"', sent)
        self.assertIn("wants it CHANGED", sent)
        self.assertIn("also exclude the disabled ones", sent)

    def test_the_prompt_forbids_returning_only_what_changed(self):
        """A patch would silently delete every clause it left out.

        The reply schema has one shape and the builder opens on whatever it holds, so a
        partial query is not rejected anywhere - it just asks a different question.
        """
        writer = FakeQueryWriter([reply("query", model_label=ADDRESS_MODEL,
                                        query_body=self.existing)])
        write_query(
            ADDRESS_MODEL, "drop the name condition", client=writer,
            current_query=self.existing,
        )
        sent = writer.calls[0]["user_prompt"]
        self.assertIn("COMPLETE query", sent)
        self.assertIn("not just what changed", sent)
        self.assertIn("EXACTLY as it is", sent)

    def test_without_a_query_it_still_asks_for_a_new_one(self):
        writer = FakeQueryWriter([reply("query", model_label=ADDRESS_MODEL,
                                        query_body=self.existing)])
        write_query(ADDRESS_MODEL, "the EDLs", client=writer)
        sent = writer.calls[0]["user_prompt"]
        self.assertIn("Write a query for this request:", sent)
        self.assertNotIn("wants it CHANGED", sent)

    def test_a_repair_round_is_still_an_edit(self):
        """The repair prompt names the request but not what it was changing.

        Left alone, a rejected edit would come back on the second attempt as a query written
        from nothing - every clause the person started with gone, and no error to show for it.
        """
        writer = FakeQueryWriter(
            [
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("not_a_field", "eq", "x")),
                ),
                reply(
                    "query",
                    model_label=ADDRESS_MODEL,
                    query_body=query(ADDRESS_MODEL, clause("is_edl", "eq", True)),
                ),
            ]
        )
        write_query(
            ADDRESS_MODEL, "also exclude disabled", client=writer,
            current_query=self.existing,
        )
        self.assertEqual(len(writer.calls), 2)
        repair = writer.calls[1]["user_prompt"]
        self.assertIn("THIS IS AN EDIT", repair)
        self.assertIn('"contains"', repair)

    def test_copy_prompt_carries_the_edit_too(self):
        """Copy Prompt exists so a restricted environment gets the SAME request.

        Dropping the query here would send somebody to a chat session and have them told to
        write one from scratch - the exact work this feature removes.
        """
        prompts = build_prompts(
            ADDRESS_MODEL, "also exclude disabled", current_query=self.existing
        )
        text = prompts.as_copyable_text()
        self.assertIn("wants it CHANGED", text)
        self.assertIn('"is_edl"', text)

    # ---- how the page gets there ------------------------------------------------------

    def test_arriving_from_a_built_query_opens_as_an_edit(self):
        state = self._state()
        response = self.client.get(
            self.url, {"model": ADDRESS_MODEL, "search_state": str(state.token)}
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("is_edl", response.context["editing_query"])
        self.assertContains(response, "Editing the query you came from")

    def test_arriving_from_a_seeded_control_query_opens_as_an_edit(self):
        """The calibration starting point, and the one with no state token.

        A seeded query is opened from a control by `?control_query=<pk>`, so supporting only
        `search_state` would have left the common case writing from scratch.
        """
        control = Control.objects.create(
            control_id="PAN-TEST-EDIT-001",
            name="Starting point",
            control_type=Control.ControlType.COVERAGE,
            description="Prototype.",
            default_severity=Control.Severity.MEDIUM,
        )
        saved = ControlQuery.objects.create(
            control=control,
            name="Baseline",
            is_baseline=True,
            is_active=True,
            canonical_query=self.existing,
        )
        response = self.client.get(
            self.url, {"model": ADDRESS_MODEL, "control_query": saved.pk}
        )
        self.assertIn("is_edl", response.context["editing_query"])

    def test_edit_prompt_rewrites_from_the_words_rather_than_editing(self):
        """Words that describe the WHOLE query and a query to preserve would fight.

        Edit Prompt opens on the description that produced the query, so changing it means
        changing what the person asked for. Sending the query as well would keep clauses from
        the old question in an answer to a new one.
        """
        state = self._state(query_text="every EDL whose name starts with oep-")
        response = self.client.get(
            self.url, {"model": ADDRESS_MODEL, "search_state": str(state.token)}
        )
        self.assertEqual(response.context["editing_query"], "")
        self.assertEqual(
            response.context["form"].initial["request_text"],
            "every EDL whose name starts with oep-",
        )

    def test_a_query_for_another_model_is_not_opened_as_an_edit(self):
        """Its fields do not exist here, so editing it could only be a rewrite."""
        state = self._state(model_label=RULE_MODEL, canonical=query(RULE_MODEL))
        response = self.client.get(
            self.url, {"model": ADDRESS_MODEL, "search_state": str(state.token)}
        )
        self.assertEqual(response.context["editing_query"], "")

    def test_the_query_survives_claude_asking_a_question(self):
        """The hidden field, not the URL - a POST has no search_state in the address bar.

        Without it the second submit would turn the edit into a rewrite, which is the same
        silent clause loss by a different route.
        """
        settings_row = QueryWriterSettings.singleton()
        settings_row.api_key = "sk-ant-test"
        settings_row.save()

        writer = FakeQueryWriter(
            [reply("questions", model_label=ADDRESS_MODEL, questions=["Which ones?"])]
        )
        with mock.patch(
            "assessments.plain_language.views._build_client", return_value=writer
        ):
            response = self.client.post(
                self.url,
                {
                    "model_label": ADDRESS_MODEL,
                    "request_text": "also exclude disabled",
                    "current_query": json.dumps(self.existing),
                    "action": "write",
                },
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn("is_edl", response.context["editing_query"])
        self.assertEqual(response.context["asked_questions"], ["Which ones?"])

    def test_a_query_that_cannot_be_read_is_refused_rather_than_ignored(self):
        """Losing this silently costs every clause the person started with.

        `asked_questions` next to it is deliberately tolerant, because losing that costs one
        round trip. This one would return a plausible query that answers a different
        question, with nothing on screen to say so.
        """
        response = self.client.post(
            self.url,
            {
                "model_label": ADDRESS_MODEL,
                "request_text": "also exclude disabled",
                "current_query": "{not json",
                "action": "copy",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "could not be read")

    def test_a_query_for_the_wrong_model_is_refused_on_submit(self):
        response = self.client.post(
            self.url,
            {
                "model_label": ADDRESS_MODEL,
                "request_text": "also exclude disabled",
                "current_query": json.dumps(query(RULE_MODEL)),
                "action": "copy",
            },
        )
        self.assertContains(response, "targets integrations.SecurityRule")
