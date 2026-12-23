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

from .model import RateBucket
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


def _format_ipv6_network(ip: str) -> str:
    try:
        ip = ip.strip("[]")
        if "%" in ip:
            ip = ip.split("%")[0]
        addr = ipaddress.IPv6Address(ip)

        if addr.is_loopback:
            return "::1"
        if addr.is_unspecified:
            return "::"
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        if addr.is_link_local:
            return str(addr)

        network_int = int(addr) >> 64
        groups: list[str] = []
        for _ in range(4):
            groups.insert(0, format(network_int & 0xFFFF, "x"))
            network_int >>= 16
        result = ":".join(groups) + "::"
        return str(ipaddress.IPv6Address(result + "0")).removesuffix("::")
    except ValueError:
        return ip


def _format_client_ip(ip: str) -> str:
    if not ip or ip == "-":
        return "-"
    stripped = ip.strip("[]")
    if ":" in stripped:
        return _format_ipv6_network(ip)
    return ip


_LOCALHOSTS = {"127.0.0.1", "::1"}
RATE_LIMIT_CAPACITY = 1000.0
RATE_LIMIT_REFILL = 10.0


def _trusted_proxy(peer: PeerAddress) -> bool:
    if peer is None:
        return False
    try:
        return str(ipaddress.ip_address(peer[0].split("%", 1)[0])) in _LOCALHOSTS
    except ValueError:
        return False


def allowed(client: str | None) -> bool:
    """Return whether a client may consume one upstream resolution token."""
    if client is None or client in _LOCALHOSTS:
        return True
    now = time.monotonic()
    bucket = STATE.rate_limits.get(client)
    if bucket is None:
        bucket = RateBucket(RATE_LIMIT_CAPACITY, now)
        STATE.rate_limits[client] = bucket
    elapsed = max(0.0, now - bucket.updated)
    bucket.tokens = min(
        RATE_LIMIT_CAPACITY,
        bucket.tokens + elapsed * RATE_LIMIT_REFILL,
    )
    bucket.updated = now
    if bucket.tokens < 1.0:
        return False
    bucket.tokens -= 1.0
    return True


def source_ip(peer: PeerAddress, forwarded_for: str | None = None) -> str:
    """Return the normalized source or forwarding IP address."""
    candidates = []
    if forwarded_for and _trusted_proxy(peer):
        candidates.append(forwarded_for.split(",", 1)[0].strip())
    if peer is not None:
        candidates.append(peer[0])
    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate.strip("[]").split("%", 1)[0])
        except ValueError:
            continue
        return _format_client_ip(candidate)
    return "unknown"


def _chain(
    result: ResolutionResult | None,
    trace: Iterable[UpstreamStep] = (),
) -> str:
    steps = []
    for step in result.trace if result is not None else trace:
        protocol = {"dot": "DoT", "doq": "DoQ", "doh": "DoH", "h3": "DoH3"}.get(
            step.protocol,
        )
        server = step.nsname.to_text() if step.nsname else step.address
        steps.append(f"{protocol} {server}" if protocol else server)
    chain = " ⟫ ".join(steps)
    return f"⟫ {chain}" if chain else "no upstream"


def discard(query: dns.message.Message, idle: float) -> None:
    """Write one cache-erasure entry."""
    question = query.question[0]
    logger.info(
        "🗑️  %s %s unused %ds",
        dns.rdatatype.to_text(question.rdtype),
        question.name.canonicalize().to_text(),
        max(0, int(idle)),
    )


def log_cache_stats() -> None:
    """Write one cache statistics entry."""
    now = time.monotonic()
    upstream = sum(
        STATE.stats[key]
        for key in (
            "upstream_udp_queries",
            "upstream_tcp_queries",
            "upstream_dot_queries",
            "upstream_doq_queries",
            "upstream_doh_queries",
        )
    )
    queries = STATE.stats["resolution_queries"]
    elapsed = max(0.001, now - (STATE.cache_stats_at or STATE.started))
    inbound = (queries - STATE.cache_stats_resolutions) / elapsed
    outbound = (upstream - STATE.cache_stats_upstream) / elapsed
    STATE.cache_stats_at = now
    STATE.cache_stats_resolutions = queries
    STATE.cache_stats_upstream = upstream
    items = sum(
        len(entries)
        for entries in (
            STATE.answers,
            STATE.nxdomain,
            STATE.nodata,
            STATE.delegations,
        )
    )
    message = (
        f"📊 {items} items cached, {100 * STATE.cache_hit_rate:.0f}% requests hit, "
        f"in {inbound:.0f}/s out {outbound:.0f}/s"
    )
    if STATE.refreshing:
        message += f", {len(STATE.refreshing)} refreshing"
    logger.info(message)


def _resolution(event: AccessEvent, rcode: int) -> str:
    query = event.query
    result = event.result
    if query is None:
        return "malformed" if event.http_status is None else f"HTTP {event.http_status}"
    resolution = (
        "hosts"
        if result is not None and result.hosts
        else "blocked"
        if result is not None and result.blocked
        else "cached"
        if result is not None and result.cached
        else _chain(result, event.trace)
    )
    if (
        result is None or rcode not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}
    ) and resolution == "no upstream":
        return dns.rcode.to_text(rcode)
    return resolution


def log(protocol: str, source: str | None, event: AccessEvent) -> None:
    """Write one access-log entry."""
    query = event.query
    result = event.result
    if query is None:
        name = "?"
        qtype = "?"
    else:
        question = query.question[0]
        name = question.name.canonicalize().to_text()
        qtype = dns.rdatatype.to_text(question.rdtype)
    rcode = (
        event.http_status
        if event.http_status is not None
        else result.rcode
        if result is not None
        else dns.rcode.SERVFAIL
    )
    if result is not None and result.blocked:
        status = "🚫"
    elif result is not None and result.unexpected_error:
        status = "💣"
    elif rcode == dns.rcode.NXDOMAIN or (
        result is not None
        and rcode == dns.rcode.NOERROR
        and not result.answers
        and any(entry.rdtype == dns.rdatatype.SOA for entry in result.authority)
    ):
        status = "⚠️"
    elif rcode == dns.rcode.NOERROR:
        status = "✅"
    else:
        status = "❌"
    resolution = _resolution(event, rcode)
    elapsed = max(0, int((time.monotonic() - event.started) * 1000))
    parts = ["🔍", protocol] if source is not None else [protocol]
    if source is not None:
        parts.append(source)
    if query is not None:
        parts.extend((qtype, name))
    parts.append(resolution)
    if event.ttl is not None:
        parts.append(f"TTL {event.ttl}")
    parts.append(status)
    if result is not None and result.diagnostic is not None:
        parts.append(result.diagnostic)
    parts.append(f"{elapsed}ms")
    logger.info(" ".join(parts))
