"""Shared resolver data structures."""

from __future__ import annotations

import time
from typing import Literal

import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import msgspec
import trio

Purpose = Literal["client", "internal", "refresh"]
MAX_RECORD_TTL = 7 * 24 * 3600
MIN_REFRESH_INTERVAL = 24 * 3600.0


def monotonic() -> float:
    """Return Trio's clock during a run and the system monotonic clock otherwise."""
    try:
        return trio.current_time()
    except RuntimeError:
        return time.monotonic()


def refresh_delay(ttl: int) -> float:
    """Return the delay before background refresh consideration."""
    return max(MIN_REFRESH_INTERVAL, ttl - min(60.0, ttl * 0.1))


class ResolutionOptions(msgspec.Struct, frozen=True):
    """Resolution execution options."""

    purpose: Purpose = "client"
    force_refresh: bool = False
    dnssec: bool | None = None
    validation_depth: int = 0
    allow_forward: bool = True
    client_ip: str | None = None


class RecordSource(msgspec.Struct, frozen=True):
    """RRset source metadata."""

    name: str
    credibility: int = 3
    received_at: float | None = None


def canonical_name(name: str | dns.name.Name) -> dns.name.Name:
    """Return a canonical DNS name."""
    if isinstance(name, str):
        name = dns.name.from_text(name)
    return name.canonicalize()


def canonical_record(record: dns.rdata.Rdata) -> dns.rdata.Rdata:
    """Return a record with all embedded DNS names in lowercase."""
    wire = record.to_wire(canonicalize=True)
    return dns.rdata.from_wire(record.rdclass, record.rdtype, wire, 0, len(wire))


class QueryKey(msgspec.Struct, frozen=True, cache_hash=True):
    """Canonical DNS query key."""

    name: dns.name.Name
    rdtype: int
    rdclass: int = dns.rdataclass.IN

    def __post_init__(self) -> None:
        """Normalize the query key."""
        object.__setattr__(self, "name", canonical_name(self.name))
        object.__setattr__(self, "rdtype", int(self.rdtype))
        object.__setattr__(self, "rdclass", int(self.rdclass))

    @classmethod
    def make(
        cls,
        name: str | dns.name.Name,
        rdtype: int | str,
        rdclass: int | str = dns.rdataclass.IN,
    ) -> QueryKey:
        """Build a query key from text or numeric types."""
        if isinstance(rdtype, str):
            rdtype = dns.rdatatype.from_text(rdtype)
        if isinstance(rdclass, str):
            rdclass = dns.rdataclass.from_text(rdclass)
        return cls(canonical_name(name), int(rdtype), int(rdclass))

    @property
    def type_name(self) -> str:
        """Return the query type name."""
        return dns.rdatatype.to_text(self.rdtype)


class NegativeKey(msgspec.Struct, frozen=True, cache_hash=True):
    """Canonical NXDOMAIN cache key."""

    name: dns.name.Name
    rdclass: int

    def __post_init__(self) -> None:
        """Normalize the negative cache key."""
        object.__setattr__(self, "name", canonical_name(self.name))
        object.__setattr__(self, "rdclass", int(self.rdclass))


class FlightKey(msgspec.Struct, frozen=True, cache_hash=True):
    """Shared in-flight query key."""

    key: QueryKey
    dnssec: bool
    force_refresh: bool
    allow_forward: bool = True


class EndpointKey(msgspec.Struct, frozen=True, cache_hash=True):
    """Upstream address and protocol key."""

    address: str
    protocol: str


class RefreshTag(msgspec.Struct, frozen=True, cache_hash=True):
    """Background refresh task key."""

    kind: str
    key: object


class RRsetData(msgspec.Struct):
    """Cached DNS resource-record set."""

    name: dns.name.Name
    rdclass: int
    rdtype: int
    ttl: int
    records: tuple[dns.rdata.Rdata, ...]
    received_at: float
    expires_at: float
    refresh_at: float
    last_used: float
    source: str
    credibility: int = 3
    usable: bool = True
    rrsigs: tuple[dns.rdata.Rdata, ...] = ()
    validated_rrsig: dns.rdata.Rdata | None = None
    validation: Literal["unknown", "secure", "insecure"] = "unknown"
    dnssec_not_after: float = float("inf")

    @classmethod
    def from_records(
        cls,
        name: dns.name.Name,
        rdclass: int,
        rdtype: int,
        records: list[tuple[dns.rdata.Rdata, int]],
        source: RecordSource | str,
    ) -> RRsetData:
        """Create an RRset from records and source metadata."""
        source = RecordSource(source) if isinstance(source, str) else source
        now = time.monotonic() if source.received_at is None else source.received_at
        ttl = min(ttl for _, ttl in records)
        ttl = min(ttl, MAX_RECORD_TTL)
        refresh_at = now + refresh_delay(ttl)
        return cls(
            canonical_name(name),
            int(rdclass),
            int(rdtype),
            ttl,
            tuple(canonical_record(record) for record, _ in records),
            now,
            now + ttl,
            refresh_at,
            0.0,
            source.name,
            source.credibility,
        )

    @classmethod
    def from_rrset(
        cls,
        rrset: dns.rrset.RRset,
        source: RecordSource | str,
    ) -> RRsetData:
        """Create an RRset from a dnspython RRset."""
        return cls.from_records(
            rrset.name,
            rrset.rdclass,
            rrset.rdtype,
            [(record, rrset.ttl) for record in rrset],
            source,
        )

    @property
    def key(self) -> QueryKey:
        """Return the RRset's query key."""
        return QueryKey(self.name, self.rdtype, self.rdclass)

    def fresh(self, now: float) -> bool:
        """Return whether the entry is fresh."""
        return self.usable and self.expires_at > now

    def secure_now(self) -> bool:
        """Return whether DNSSEC validation is currently secure."""
        return self.validation == "secure" and time.time() < self.dnssec_not_after

    def remaining_ttl(self, now: float, *, stale: bool = False) -> int:
        """Return the remaining client TTL."""
        if stale and self.expires_at <= now:
            return 0
        return max(0, int(self.expires_at - now))

    def to_rrset(self, now: float, *, stale: bool = False) -> dns.rrset.RRset:
        """Render the RRset with its current TTL."""
        rrset = dns.rrset.RRset(self.name, self.rdclass, self.rdtype)
        ttl = self.remaining_ttl(now, stale=stale)
        for record in self.records:
            rrset.add(record, ttl)
        rrset.ttl = ttl
        return rrset


class NameserverAddress(msgspec.Struct):
    """Nameserver address and expiry."""

    nsname: dns.name.Name
    rdtype: int
    address: str
    expires_at: float


class Delegation(msgspec.Struct):
    """Cached zone delegation."""

    zone: dns.name.Name
    parent_zone: dns.name.Name | None
    ns_names: tuple[dns.name.Name, ...]
    addresses: list[NameserverAddress]
    ttl: int
    received_at: float
    expires_at: float
    refresh_at: float
    last_used: float
    source: str
    usable: bool = True

    def fresh(self, now: float) -> bool:
        """Return whether the entry is fresh."""
        return self.usable and self.expires_at > now


class NegativeEntry(msgspec.Struct):
    """Cached negative DNS answer."""

    denied_name: dns.name.Name
    query_type: int
    soa: RRsetData
    received_at: float
    expires_at: float
    refresh_at: float
    last_used: float
    source: str
    usable: bool = True
    proofs: tuple[RRsetData, ...] = ()
    validation: Literal["unknown", "secure", "insecure"] = "unknown"
    dnssec_not_after: float = float("inf")

    def fresh(self, now: float) -> bool:
        """Return whether the entry is fresh."""
        return self.usable and self.expires_at > now

    def secure_now(self) -> bool:
        """Return whether DNSSEC validation is currently secure."""
        return self.validation == "secure" and time.time() < self.dnssec_not_after


class UpstreamStep(msgspec.Struct, frozen=True):
    """One upstream resolution step."""

    address: str
    protocol: str
    zone: dns.name.Name | None
    nsname: dns.name.Name | None


class ResolutionResult(msgspec.Struct):
    """Result of a DNS resolution."""

    key: QueryKey
    rcode: int
    answers: tuple[RRsetData, ...] = ()
    authority: tuple[RRsetData, ...] = ()
    next_name: dns.name.Name | None = None
    stale: bool = False
    raw: dns.message.Message | None = None
    trace: tuple[UpstreamStep, ...] = ()
    unexpected_error: bool = False
    blocked: bool = False
    diagnostic: str | None = None
    hosts: bool = False
    cached: bool = False

    def secure_now(self) -> bool:
        """Return whether DNSSEC validation is currently secure."""
        entries = (*self.answers, *self.authority)
        return bool(entries) and all(entry.secure_now() for entry in entries)


class ResolutionContext(msgspec.Struct):
    """Mutable resolution state."""

    deadline: float
    purpose: Purpose
    queries: int = 0
    delegation_count: int = 0
    ns_resolution: tuple[dns.name.Name, ...] = ()
    dnssec: bool = False
    validation_depth: int = 0
    trace: list[UpstreamStep] = []
    allow_forward: bool = True
    skip_upstreams: frozenset[object] = frozenset()

    def remaining(self) -> float:
        """Return seconds remaining before the deadline."""
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            msg = "resolution deadline exceeded"
            raise ResolutionTimeoutError(msg)
        return remaining

    def charge_query(self, maximum: int) -> None:
        """Charge one upstream query against the limit."""
        self.queries += 1
        if self.queries > maximum:
            msg = "upstream query limit exceeded"
            raise ResolutionLimitError(msg)


class UpstreamEndpoint(msgspec.Struct, frozen=True, cache_hash=True):
    """Upstream address, protocol, and delay."""

    address: str
    protocol: str
    delay: float = 0.0


class Inflight(msgspec.Struct):
    """Shared in-flight DNS query."""

    event: trio.Event
    result: ResolutionResult | None = None
    error: BaseException | None = None
    trace: tuple[UpstreamStep, ...] = ()


class ProbeState(msgspec.Struct):
    """Encrypted transport probe state."""

    initiated: float = 0.0
    completed: float = 0.0
    status: Literal["success", "fail", "timeout"] | None = None
    last_response: float = 0.0
    session: Literal["pending", "established"] | None = None


class RateBucket(msgspec.Struct):
    """Token bucket for one normalized client address."""

    tokens: float
    updated: float


class ResolverHealth(msgspec.Struct):
    """Delay before starting the next resolver candidate."""

    delay: float = 4.0
    announced: Literal["healthy", "dead"] = "healthy"


class EndpointHealth(msgspec.Struct):
    """Upstream health and latency statistics."""

    rtt: float | None = None
    failures: int = 0
    backoff_until: float = 0.0
    last_success: float = 0.0
    queries: int = 0
    successes: int = 0
    last_error: str = ""


class ResolutionError(Exception):
    """Expected resolution failure."""

    def __init__(
        self,
        message: str,
        *,
        trace: tuple[UpstreamStep, ...] = (),
    ) -> None:
        """Initialize an expected resolution error."""
        super().__init__(message)
        self.trace = trace


def error_with_trace(
    error: BaseException,
    trace: tuple[UpstreamStep, ...],
) -> ResolutionError:
    """Attach an upstream trace to an exception."""
    if isinstance(error, ResolutionError):
        error.trace = error.trace or trace
        return error
    wrapped = ResolutionError(str(error) or type(error).__name__, trace=trace)
    wrapped.__cause__ = error
    return wrapped


class UnexpectedResolutionError(Exception):
    """Unexpected contained resolution failure."""

    def __init__(
        self,
        error: BaseException,
        trace: tuple[UpstreamStep, ...] = (),
        *,
        reported: bool = False,
    ) -> None:
        """Initialize an unexpected resolution error."""
        super().__init__(str(error) or type(error).__name__)
        self.trace = trace
        self.reported = reported
        self.__cause__ = error


class ResolutionTimeoutError(ResolutionError):
    """Resolution deadline exceeded."""


class ResolutionLimitError(ResolutionError):
    """Resolution resource limit exceeded."""


class InvalidResponseError(ResolutionError):
    """Invalid upstream DNS response."""


class UpstreamError(ResolutionError):
    """Upstream DNS failure."""


class ZoneSecurity(msgspec.Struct):
    """Cached zone DNSSEC status."""

    zone: dns.name.Name
    status: Literal["secure", "insecure"]
    keys: frozenset[dns.rdata.Rdata]
    expires_at: float
    not_after: float

    def fresh(self, now: float) -> bool:
        """Return whether the entry is fresh."""
        return self.expires_at > now and self.not_after > time.time()
