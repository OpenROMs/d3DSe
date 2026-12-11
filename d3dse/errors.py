"""Exceptions whose messages tell the user what to do next."""

from __future__ import annotations


class D3DSeError(Exception):
    """Base class for every expected failure."""


class KeyFileError(D3DSeError):
    """The key file is missing, unreadable or malformed."""


class MissingKeyError(D3DSeError):
    """A key the image needs is not present in the supplied key file."""


class SeedError(D3DSeError):
    """A seed-encrypted title could not be resolved against the seed database."""


class UnsupportedFormatError(D3DSeError):
    """The file is not a container this tool understands."""


class ImageError(D3DSeError):
    """The container is malformed (truncated, bad offsets, bad magic)."""
