"""Compiler for the `hostname` security-rule search field: the firewall a rule is on.

A zone name means something only on its own firewall. The same name can carry a different trust
level on two of them, and `any` covers whichever zones that firewall has, so a query about zones
needs to be able to say which firewall it is talking about.

TWO LOOKUP PATHS because exactly one of an enforcement point's two owners is set - the same
shape as `search/zone/compiler.py`. Either member of an HA pair matches: a pair's rules hang off
its group, so a rule is on both firewalls.
"""

from __future__ import annotations

from django.db.models import Q

from assessments.search.security_rules.fields.scalar_text import (
    SUPPORTED_OPERATORS,
    compile_scalar_text_clause,
)
from optivedge_integrations.integrations.models import SecurityRule

LOOKUP_PATHS = (
    "enforcement_point__appliance__hostname",
    "enforcement_point__appliance_group__appliances__hostname",
)


def compile_hostname_clause(clause):
    predicate = Q()
    for path in LOOKUP_PATHS:
        predicate |= Q(pk__in=compile_scalar_text_clause(
            clause, field_name="hostname", lookup_field=path))
    return SecurityRule.objects.filter(predicate).values("pk")


compile_hostname_clause.SUPPORTED_OPERATORS = SUPPORTED_OPERATORS
