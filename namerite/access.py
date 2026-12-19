"""Access-log formatting and source addresses."""

from __future__ import annotations

import ipaddress
import logging
import time
from typing import TYPE_CHECKING

import dns.message
import dns.rcode
import dns.rdatatype
import msgspec

from .state import STATE

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .model import ResolutionResult, UpstreamStep

logger = logging.getLogger("namerite.access")

type PeerAddress = tuple[str, int] | tuple[str, int, int, int] | None


class AccessEvent(msgspec.Struct):
    """Per-request access-log data."""

    query: dns.message.Message | None
    started: float
    result: ResolutionResult | None
    trace: Iterable[UpstreamStep] = ()
    http_status: int | None = None
    ttl: int | None = None


def source_ip(peer: PeerAddress, forwarded_for: str | None = None) -> str:
    """Return the normalized source or forwarding IP address."""
    candidates = []
    if forwarded_for:
        candidates.append(forwarded_for.split(",", 1)[0].strip())
    if peer is not None:
        candidates.append(peer[0])
    for candidate in candidates:
        try:
            return str(ipaddress.ip_address(candidate.split("%", 1)[0]))
        except ValueError:
            continue
    return "unknown"


def _chain(
    result: ResolutionResult | None,
    trace: Iterable[UpstreamStep] = (),
) -> str:
    steps = []
    for step in result.trace if result is not None else trace:
        protocol = {"dot": "DoT", "doq": "DoQ", "doh": "DoH"}.get(step.protocol)
        server = step.nsname.to_text() if step.nsname else step.address
        steps.append(f"{protocol} {server}" if protocol else server)
    chain = " ⟫ ".join(steps) or "-"
    return f"⟫ {chain}"


def discard(query: dns.message.Message, idle: float) -> None:
    """Write one cache-erasure entry."""
    question = query.question[0]
    logger.info(
        "🗑️  %s %s unused %ds",
        dns.rdatatype.to_text(question.rdtype),
        question.name.to_text(),
        max(0, int(idle)),
    )


def log_cache_stats() -> None:
    """Write one cache statistics entry."""
    items = sum(
        len(entries)
        for entries in (
            STATE.answers,
            STATE.nxdomain,
            STATE.nodata,
            STATE.delegations,
        )
    )
    logger.info(
        "📊 cache items=%d hits=%.3f refreshing=%d",
        items,
        STATE.cache_hit_rate,
        len(STATE.refreshing),
    )


def log(protocol: str, source: str | None, event: AccessEvent) -> None:
    """Write one access-log entry."""
    query = event.query
    result = event.result
    if query is None:
        name = "?"
        qtype = "?"
    else:
        question = query.question[0]
        name = question.name.to_text()
        qtype = dns.rdatatype.to_text(question.rdtype)
    rcode = (
        event.http_status
        if event.http_status is not None
        else result.rcode
        if result is not None
        else dns.rcode.SERVFAIL
    )
    if result is not None and result.unexpected_error:
        status = "💣"
    elif rcode == dns.rcode.NOERROR:
        status = "✅"
    elif rcode == dns.rcode.NXDOMAIN:
        status = "⚠️"
    else:
        status = "❌"
    resolution = (
        "cached"
        if result is not None
        and result.raw is None
        and not result.trace
        and not result.unexpected_error
        else _chain(result, event.trace)
    )
    elapsed = max(0, int((time.monotonic() - event.started) * 1000))
    parts = ["🔍", protocol] if source is not None else [protocol]
    if source is not None:
        parts.append(source)
    parts.extend((qtype, name, resolution))
    if event.ttl is not None:
        parts.append(f"TTL {event.ttl}")
    parts.extend((status, f"{elapsed}ms"))
    logger.info(" ".join(parts))
