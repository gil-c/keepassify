"""Exceptions raised by keepassify."""

from __future__ import annotations


class KeePassXCError(RuntimeError):
    """KeePassXC is unreachable, locked, unsupported on this platform, or refused the request."""
