"""DNS message construction and parsing."""

from __future__ import annotations

import copy
import time
from typing import TYPE_CHECKING

import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.HINFO
import msgspec

from .model import QueryKey, RecordSource, ResolutionResult, RRsetData, canonical_record
from .random import randbelow, randomized_name

if TYPE_CHECKING:
    from collections.abc import Iterable


class _ClientRRset(dns.rrset.RRset):
    """RRset rendered without compression to preserve canonical casing."""

    def __init__(self, rrset: dns.rrset.RRset) -> None:
        super().__init__(
            rrset.name,
            rrset.rdclass,
            rrset.rdtype,
            rrset.covers,
            rrset.deleting,
        )
        self.ttl = rrset.ttl
        self.update(rrset)

    def to_wire(
        self,
        file: object,
        compress: object = None,
        origin: dns.name.Name | None = None,
        **kw: object,
    ) -> int:
        del compress
        return super().to_wire(file, None, origin, **kw)


class SignatureKey(msgspec.Struct, frozen=True, cache_hash=True):
    """RRset signature grouping key."""

    name: dns.name.Name
    rdclass: int
    rdtype: int


EDNS_PAYLOAD = 1232
DNSSEC = True


def make_upstream_query(
    key: QueryKey,
    *,
    use_edns: bool = True,
    randomize_case: bool = False,
) -> dns.message.QueryMessage:
    """Build an upstream DNS query."""
    payload = EDNS_PAYLOAD if use_edns else 0
    name = randomized_name(key.name) if randomize_case else key.name
    query = dns.message.make_query(
        name,
        key.rdtype,
        key.rdclass,
        use_edns=use_edns,
        payload=payload,
        want_dnssec=DNSSEC,
    )
    query.id = randbelow(65536)
    query.flags &= ~(dns.flags.RD | dns.flags.AD | dns.flags.CD)
    return query


def collect_rrsets(
    section: list[dns.rrset.RRset],
    *,
    source: str,
    credibility: int,
) -> dict[QueryKey, RRsetData]:
    """Collect RRsets and their signatures by query key."""
    grouped: dict[QueryKey, list] = {}
    for rrset in section:
        key = QueryKey.make(rrset.name, rrset.rdtype, rrset.rdclass)
        grouped.setdefault(key, []).extend((record, rrset.ttl) for record in rrset)
    signatures: dict[SignatureKey, list] = {}
    for rrset in section:
        if rrset.rdtype != dns.rdatatype.RRSIG:
            continue
        for record in rrset:
            signature_key = SignatureKey(
                rrset.name.canonicalize(),
                rrset.rdclass,
                record.type_covered,
            )
            signatures.setdefault(signature_key, []).append(record)
    now = time.monotonic()
    collected = {}
    for key, records in grouped.items():
        entry = RRsetData.from_records(
            key.name,
            key.rdclass,
            key.rdtype,
            records,
            RecordSource(source, credibility, now),
        )
        entry.rrsigs = tuple(
            canonical_record(record)
            for record in signatures.get(
                SignatureKey(key.name, key.rdclass, key.rdtype),
                [],
            )
        )
        collected[key] = entry
    return collected


def valid_response(
    query: dns.message.Message,
    response: dns.message.Message,
    *,
    match_case: bool = False,
) -> bool:
    """Return whether a response matches its query."""
    if not query.is_response(response) or len(response.question) != 1:
        return False
    return not match_case or (
        query.question[0].name.labels == response.question[0].name.labels
    )


def _covered_rrsets(
    entry: RRsetData,
    records: tuple[dns.rdata.Rdata, ...],
    now: float,
    *,
    stale: bool,
) -> list[dns.rrset.RRset]:
    grouped = {}
    for signature in records:
        grouped.setdefault(signature.type_covered, []).append(signature)
    rrsets = []
    for covered, signatures in grouped.items():
        rrset = dns.rrset.RRset(entry.name, entry.rdclass, dns.rdatatype.RRSIG, covered)
        for signature in signatures:
            rrset.add(signature, entry.remaining_ttl(now, stale=stale))
        rrset.ttl = entry.remaining_ttl(now, stale=stale)
        rrsets.append(_ClientRRset(rrset))
    return rrsets


def _signature_rrsets(
    entry: RRsetData,
    now: float,
    *,
    stale: bool,
) -> list[dns.rrset.RRset]:
    return _covered_rrsets(entry, entry.rrsigs, now, stale=stale)


def _entry_rrsets(
    entry: RRsetData,
    now: float,
    *,
    stale: bool,
) -> list[dns.rrset.RRset]:
    if entry.rdtype == dns.rdatatype.RRSIG:
        return _covered_rrsets(entry, entry.records, now, stale=stale)
    return [_ClientRRset(entry.to_rrset(now, stale=stale))]


def build_response(
    query: dns.message.Message,
    result: ResolutionResult,
    *,
    tcp: bool,
) -> dns.message.Message:
    """Build a client DNS response."""
    response = dns.message.make_response(query, our_payload=EDNS_PAYLOAD)
    response.flags |= dns.flags.RA
    response.flags &= ~dns.flags.AA
    wants_dnssec = query.edns >= 0 and bool(query.ednsflags & dns.flags.DO)
    if result.secure_now() and (query.flags & dns.flags.AD or wants_dnssec):
        response.flags |= dns.flags.AD
    else:
        response.flags &= ~dns.flags.AD
    response.set_rcode(result.rcode)
    now = time.monotonic()

    def render(entries: Iterable[RRsetData]) -> list[dns.rrset.RRset]:
        rendered = []
        for entry in entries:
            if (
                entry.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}
                and not wants_dnssec
            ) or (
                entry.rdtype == dns.rdatatype.RRSIG
                and query.question[0].rdtype != dns.rdatatype.RRSIG
            ):
                continue
            rendered.extend(_entry_rrsets(entry, now, stale=result.stale))
            if wants_dnssec:
                rendered.extend(_signature_rrsets(entry, now, stale=result.stale))
        return rendered

    response.answer = render(result.answers)
    response.authority = render(result.authority)
    response.additional = []
    if query.edns >= 0:
        response.use_edns(0, 0, EDNS_PAYLOAD, query.payload)
        if wants_dnssec:
            response.ednsflags |= dns.flags.DO
        else:
            response.ednsflags &= ~dns.flags.DO
    if tcp:
        maximum = 65535
    elif query.edns >= 0:
        maximum = min(EDNS_PAYLOAD, max(512, query.payload))
    else:
        maximum = 512
    response.wire = response.to_wire(max_size=maximum, prefer_truncation=not tcp)
    return response


def error_response(query: dns.message.Message, rcode: int) -> dns.message.Message:
    """Build an error DNS response."""
    if query.flags & dns.flags.QR:
        query = copy.copy(query)
        query.flags &= ~dns.flags.QR
    response = dns.message.make_response(query, our_payload=EDNS_PAYLOAD)
    response.flags |= dns.flags.RA
    response.flags &= ~(dns.flags.AA | dns.flags.AD)
    response.set_rcode(rcode)
    if query.edns >= 0:
        response.use_edns(0, 0, EDNS_PAYLOAD, query.payload)
    response.wire = response.to_wire(prefer_truncation=True)
    return response


def minimal_any_result(key: QueryKey) -> ResolutionResult:
    """Build a minimal RFC 8482 ANY response."""
    now = time.monotonic()
    record = dns.rdtypes.ANY.HINFO.HINFO(
        key.rdclass,
        dns.rdatatype.HINFO,
        "RFC8482",
        "",
    )
    answer = RRsetData.from_records(
        key.name,
        key.rdclass,
        dns.rdatatype.HINFO,
        [(record, 30)],
        RecordSource("local RFC8482 response", received_at=now),
    )
    return ResolutionResult(key, dns.rcode.NOERROR, answers=(answer,))


def supported_query(query: dns.message.Message) -> bool:
    """Return whether a message is a supported query."""
    return (
        not query.flags & dns.flags.QR
        and dns.opcode.from_flags(query.flags) == dns.opcode.QUERY
        and len(query.question) == 1
    )
