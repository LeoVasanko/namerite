"""NSEC and NSEC3 proof evaluation."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdatatype

if TYPE_CHECKING:
    from .model import RRsetData

NSEC3_HASH_LIMIT = 512


def type_in_bitmap(record: dns.rdata.Rdata, rdtype: int) -> bool:
    """Return whether an NSEC bitmap includes a type."""
    window, offset = divmod(rdtype, 256)
    for candidate_window, bitmap in record.windows:
        if candidate_window != window:
            continue
        octet, bit = divmod(offset, 8)
        return octet < len(bitmap) and bool(bitmap[octet] & (1 << (7 - bit)))
    return False


def _less(left: dns.name.Name, right: dns.name.Name) -> bool:
    return left.fullcompare(right)[1] < 0


def nsec_covers(entry: RRsetData, name: dns.name.Name) -> bool:
    """Return whether an NSEC interval covers a name."""
    owner = entry.name.canonicalize()
    next_name = entry.records[0].next.canonicalize()
    name = name.canonicalize()
    if _less(owner, next_name):
        return _less(owner, name) and _less(name, next_name)
    return _less(owner, name) or _less(name, next_name)


def hashed_name(
    name: dns.name.Name,
    zone: dns.name.Name,
    entry: RRsetData,
) -> dns.name.Name:
    """Hash a name using an NSEC3 record's parameters."""
    record = entry.records[0]
    if record.iterations > NSEC3_HASH_LIMIT:
        msg = "NSEC3 iteration limit exceeded"
        raise ValueError(msg)
    digest = dns.dnssec.nsec3_hash(
        name.canonicalize(),
        record.salt,
        record.iterations,
        record.algorithm,
    )
    return dns.name.Name((digest.encode("ascii"), *zone.labels))


def nsec3_covers(entry: RRsetData, hashed: dns.name.Name, zone: dns.name.Name) -> bool:
    """Return whether an NSEC3 interval covers a hash."""
    owner = entry.name.canonicalize()
    next_label = (
        base64.b32hexencode(entry.records[0].next).decode("ascii").encode("ascii")
    )
    next_name = dns.name.Name((next_label, *zone.labels)).canonicalize()
    hashed = hashed.canonicalize()
    if _less(owner, next_name):
        return _less(owner, hashed) and _less(hashed, next_name)
    return _less(owner, hashed) or _less(hashed, next_name)


def _candidates(qname: dns.name.Name, zone: dns.name.Name) -> list[dns.name.Name]:
    if not qname.is_subdomain(zone):
        msg = "QNAME is outside the proof zone"
        raise ValueError(msg)
    candidates = []
    current = qname
    while current != zone:
        current = current.parent()
        candidates.append(current)
    candidates.reverse()
    return candidates


def nsec_closest(
    qname: dns.name.Name,
    zone: dns.name.Name,
    proofs: list[RRsetData],
) -> tuple[dns.name.Name, dns.name.Name]:
    """Find the closest NSEC encloser and next closer name."""
    for candidate in _candidates(qname, zone):
        if any(nsec_covers(entry, candidate) for entry in proofs):
            return candidate.parent(), candidate
    return zone, qname


def nsec3_closest(
    qname: dns.name.Name,
    zone: dns.name.Name,
    proofs: list[RRsetData],
) -> tuple[dns.name.Name, dns.name.Name]:
    """Find the closest NSEC3 encloser and next closer name."""
    for candidate in _candidates(qname, zone):
        for entry in proofs:
            if nsec3_covers(entry, hashed_name(candidate, zone, entry), zone):
                return candidate.parent(), candidate
    return zone, qname


def nxdomain_proved(
    qname: dns.name.Name,
    zone: dns.name.Name,
    proofs: list[RRsetData],
    *,
    allow_opt_out: bool = False,
) -> bool:
    """Return whether NSEC or NSEC3 proves NXDOMAIN."""
    nsec3s = [entry for entry in proofs if entry.rdtype == dns.rdatatype.NSEC3]
    nsecs = [entry for entry in proofs if entry.rdtype == dns.rdatatype.NSEC]
    if nsec3s:
        closest, next_closer = nsec3_closest(qname, zone, nsec3s)
        wildcard = dns.name.Name((b"*", *closest.labels))
        closest_match = False
        next_cover = False
        wildcard_cover = allow_opt_out
        for entry in nsec3s:
            if entry.name == hashed_name(closest, zone, entry):
                closest_match = True
            covered = nsec3_covers(entry, hashed_name(next_closer, zone, entry), zone)
            if covered and (not allow_opt_out or entry.records[0].flags & 0x1):
                next_cover = True
            if not allow_opt_out and nsec3_covers(
                entry,
                hashed_name(wildcard, zone, entry),
                zone,
            ):
                wildcard_cover = True
        return closest_match and next_cover and wildcard_cover
    if not nsecs:
        return False
    if not any(nsec_covers(entry, qname) for entry in nsecs):
        return False
    closest, _ = nsec_closest(qname, zone, nsecs)
    wildcard = dns.name.Name((b"*", *closest.labels))
    return any(nsec_covers(entry, wildcard) for entry in nsecs)


def nodata_proved(
    qname: dns.name.Name,
    qtype: int,
    zone: dns.name.Name,
    proofs: list[RRsetData],
) -> bool:
    """Return whether NSEC or NSEC3 proves NODATA."""
    nsec3s = [entry for entry in proofs if entry.rdtype == dns.rdatatype.NSEC3]
    nsecs = [entry for entry in proofs if entry.rdtype == dns.rdatatype.NSEC]
    if nsec3s:
        for entry in nsec3s:
            hashed = hashed_name(qname, zone, entry)
            if (
                entry.name == hashed
                and not type_in_bitmap(entry.records[0], qtype)
                and not type_in_bitmap(entry.records[0], dns.rdatatype.CNAME)
            ):
                return True
            if (
                qtype == dns.rdatatype.DS
                and entry.records[0].flags & 0x1
                and nsec3_covers(entry, hashed, zone)
            ):
                return True
        closest, _ = nsec3_closest(qname, zone, nsec3s)
        wildcard = dns.name.Name((b"*", *closest.labels))
        closest_match = any(
            entry.name == hashed_name(closest, zone, entry) for entry in nsec3s
        )
        wildcard_match = any(
            entry.name == hashed_name(wildcard, zone, entry)
            and not type_in_bitmap(entry.records[0], qtype)
            and not type_in_bitmap(entry.records[0], dns.rdatatype.CNAME)
            for entry in nsec3s
        )
        return closest_match and wildcard_match
    for entry in nsecs:
        if (
            entry.name == qname
            and not type_in_bitmap(entry.records[0], qtype)
            and not type_in_bitmap(entry.records[0], dns.rdatatype.CNAME)
        ):
            return True
        if (
            nsec_covers(entry, qname)
            and entry.records[0].next.is_subdomain(qname)
            and not type_in_bitmap(entry.records[0], qtype)
            and not type_in_bitmap(entry.records[0], dns.rdatatype.CNAME)
        ):
            return True
    closest, _ = nsec_closest(qname, zone, nsecs)
    wildcard = dns.name.Name((b"*", *closest.labels))
    return any(
        entry.name == wildcard
        and not type_in_bitmap(entry.records[0], qtype)
        and not type_in_bitmap(entry.records[0], dns.rdatatype.CNAME)
        for entry in nsecs
    )


def wildcard_no_closer_proved(
    qname: dns.name.Name,
    wildcard: dns.name.Name,
    zone: dns.name.Name,
    proofs: list[RRsetData],
) -> bool:
    """Return whether proofs exclude a closer wildcard match."""
    base = wildcard.parent()
    next_label = qname.relativize(base).labels[-1]
    next_closer = dns.name.Name((next_label, *base.labels))
    for entry in proofs:
        if entry.rdtype == dns.rdatatype.NSEC and nsec_covers(entry, next_closer):
            return True
        if entry.rdtype == dns.rdatatype.NSEC3 and nsec3_covers(
            entry,
            hashed_name(next_closer, zone, entry),
            zone,
        ):
            return True
    return False
