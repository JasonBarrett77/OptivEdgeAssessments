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


class QueryWriterRequestError(PlainLanguageQueryError):
    """The request to Claude failed, or its reply could not be read."""


class QueryWriterRefusedError(PlainLanguageQueryError):
    """Claude declined the request."""


class QueryWriterInvalidQueryError(PlainLanguageQueryError):
    """Claude answered, but could not produce a query the validator accepts."""
