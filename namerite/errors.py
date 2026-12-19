"""Expected resolver exception classification."""

from __future__ import annotations

import dns.exception
import trio
from dns.quic._common import UnexpectedEOF

from .model import ResolutionError

EXPECTED_ERRORS = (
    ResolutionError,
    OSError,
    EOFError,
    dns.exception.DNSException,
    trio.TooSlowError,
    trio.BrokenResourceError,
    trio.ClosedResourceError,
    UnexpectedEOF,
)


def expected_error_group(group: ExceptionGroup) -> bool:
    """Return whether every exception is expected."""
    return all(isinstance(error, EXPECTED_ERRORS) for error in group.exceptions)
