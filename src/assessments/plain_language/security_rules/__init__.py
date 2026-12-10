"""Checks that are true of security rules and of no other searchable model.

Both are here rather than beside the generic translator because neither generalizes:
`concepts` is hand-written regexes about sources, destinations, zones, applications and
services, and `grounding` reads an index that exists for security rules alone. `checks`
holds the validation that the generic translator calls into for this one model.
"""
