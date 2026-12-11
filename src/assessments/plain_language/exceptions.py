"""Errors from writing a query out of plain language."""

from __future__ import annotations


class PlainLanguageQueryError(Exception):
    """Base error for writing a query from plain language."""


class QueryWriterNotConfiguredError(PlainLanguageQueryError):
    """No API key is set, so no request can be made.

    Its own class because it is the one failure with a different remedy: every other error
    here means something went wrong, and this one means the feature was never set up. The view
    turns it into a link to the settings page and an offer of the copy-the-prompt path, rather
    than an error message.
    """


class QueryWriterSdkMissingError(QueryWriterNotConfiguredError):
    """The `anthropic` package is not installed, so no request can be made.

    A SUBCLASS of the no-key error, not a sibling, for two reasons. Both failures mean the
    feature cannot run and both offer Copy Prompt as the way through, so every caller that
    already handles one should handle this; and a subclass cannot silently stop being caught
    by code written before it existed.

    It is a distinct class because the two have DIFFERENT remedies, and Jason was sent to the
    wrong one. On 2026-12-10 the query writer told him "No Claude API key is set" on a machine
    where his key was stored and the package was absent: `views` caught the shared class and
    substituted its own no-key wording, discarding the accurate message this exception carries.
    A view that wants to tell the person what to actually do has to be able to tell them apart.
    """


class QueryWriterRequestError(PlainLanguageQueryError):
    """The request to Claude failed, or its reply could not be read."""


class QueryWriterRefusedError(PlainLanguageQueryError):
    """Claude declined the request."""


class QueryWriterInvalidQueryError(PlainLanguageQueryError):
    """Claude answered, but could not produce a query the validator accepts."""
