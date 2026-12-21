"""In-memory DNS record and delegation caches."""

from __future__ import annotations

import heapq
import time

import dns.flags
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdtypes.ANY.CNAME
import msgspec

from . import adblock
from .model import (
    Delegation,
    NegativeEntry,
    NegativeKey,
    Purpose,
    QueryKey,
    RecordSource,
    RefreshTag,
    ResolutionResult,
    RRsetData,
    canonical_name,
    refresh_delay,
)
from .roots import ROOT_HINT_DELEGATION
from .state import STATE

MAX_STALE_AGE = 7 * 24 * 3600.0
MAX_CACHE_ENTRIES = 100_000
MAX_NEGATIVE_TTL = 3600
MAX_ALIASES = 16


class CachePolicy(msgspec.Struct, frozen=True):
    """Cache freshness and validation policy."""

    allow_stale: bool
    purpose: Purpose
    require_validation: bool = False


def enforce_limit() -> None:
    """Remove the oldest entries when the combined cache exceeds its limit."""
    mappings = (
        ("answer", STATE.answers),
        ("nxdomain", STATE.nxdomain),
        ("nodata", STATE.nodata),
        ("delegation", STATE.delegations),
    )
    excess = sum(len(mapping) for _, mapping in mappings) - MAX_CACHE_ENTRIES
    if excess <= 0:
        return
    candidates = (
        (kind, key, entry, mapping)
        for kind, mapping in mappings
        for key, entry in mapping.items()
        if (kind != "delegation" or key != dns.name.root)
        and RefreshTag(kind, key) not in STATE.refreshing
    )
    oldest = heapq.nsmallest(
        excess,
        candidates,
        key=lambda candidate: candidate[2].last_used or candidate[2].received_at,
    )
    for kind, key, _, mapping in oldest:
        mapping.pop(key)
        tag = RefreshTag(kind, key)
        STATE.refresh_backoff.pop(tag, None)
        STATE.refresh_failures.pop(tag, None)
        STATE.stats["cache_evictions"] += 1


def _stale_allowed(entry: RRsetData | NegativeEntry, now: float) -> bool:
    return entry.usable and now - entry.expires_at <= MAX_STALE_AGE


def _last_used(
    purpose: Purpose,
    existing: RRsetData | NegativeEntry | Delegation | None,
    now: float,
) -> float:
    return now if purpose == "client" else getattr(existing, "last_used", 0.0)


def store_rrset(entry: RRsetData, purpose: Purpose) -> RRsetData:
    """Store an RRset and invalidate conflicting entries."""
    if entry.ttl <= 0:
        return entry
    now = time.monotonic()
    key = entry.key
    existing = STATE.answers.get(key)
    if (
        existing is not None
        and existing.fresh(now)
        and entry.credibility < existing.credibility
    ):
        return existing
    entry.last_used = _last_used(purpose, existing, now)
    STATE.answers[key] = entry
    STATE.stats["rrsets_stored"] += 1

    nx = STATE.nxdomain.get(NegativeKey(entry.name, entry.rdclass))
    if nx is not None:
        nx.usable = False
    nodata = STATE.nodata.get(key)
    if nodata is not None:
        nodata.usable = False

    if entry.rdtype == dns.rdatatype.CNAME:
        for other in STATE.answers.values():
            if (
                other.name == entry.name
                and other.rdclass == entry.rdclass
                and other is not entry
                and other.rdtype
                not in {
                    dns.rdatatype.CNAME,
                    dns.rdatatype.RRSIG,
                    dns.rdatatype.NSEC,
                    dns.rdatatype.NSEC3,
                }
            ):
                other.usable = False
    elif entry.rdtype not in {
        dns.rdatatype.RRSIG,
        dns.rdatatype.NSEC,
        dns.rdatatype.NSEC3,
    }:
        cname = STATE.answers.get(
            QueryKey(entry.name, dns.rdatatype.CNAME, entry.rdclass),
        )
        if cname is not None and cname is not entry:
            cname.usable = False
    return entry


def get_rrset(key: QueryKey, policy: CachePolicy) -> RRsetData | None:
    """Return a usable cached RRset."""
    now = time.monotonic()
    entry = STATE.answers.get(key)
    if entry is None:
        return None
    if policy.require_validation and (
        entry.validation == "unknown"
        or (entry.validation == "secure" and not entry.secure_now())
    ):
        return None
    if not entry.fresh(now) and not (policy.allow_stale and _stale_allowed(entry, now)):
        return None
    if policy.purpose == "client":
        entry.last_used = now
    STATE.stats["cache_hits" if entry.fresh(now) else "stale_hits"] += 1
    return entry


def _negative_entry(
    denied_name: dns.name.Name,
    query_type: int,
    soa: RRsetData,
    purpose: Purpose,
    existing: NegativeEntry | None,
) -> NegativeEntry | None:
    now = time.monotonic()
    minimum = getattr(soa.records[0], "minimum", soa.ttl)
    ttl = min(soa.ttl, minimum, MAX_NEGATIVE_TTL)
    if ttl <= 0:
        return None
    negative_soa = msgspec.structs.replace(
        soa,
        ttl=ttl,
        received_at=now,
        expires_at=now + ttl,
        refresh_at=now + refresh_delay(ttl),
        last_used=0.0,
    )
    last_used = _last_used(purpose, existing, now)
    return NegativeEntry(
        canonical_name(denied_name),
        query_type,
        negative_soa,
        now,
        now + ttl,
        negative_soa.refresh_at,
        last_used,
        soa.source,
    )


def store_nxdomain(
    denied_name: dns.name.Name,
    query_type: int,
    soa: RRsetData,
    purpose: Purpose,
) -> NegativeEntry | None:
    """Cache an NXDOMAIN response."""
    name = canonical_name(denied_name)
    key = NegativeKey(name, soa.rdclass)
    entry = _negative_entry(name, query_type, soa, purpose, STATE.nxdomain.get(key))
    if entry is None:
        return None
    STATE.nxdomain[key] = entry
    for answer in STATE.answers.values():
        if answer.name == name and answer.rdclass == soa.rdclass:
            answer.usable = False
    for nodata_key, nodata in STATE.nodata.items():
        if nodata_key.name == name and nodata_key.rdclass == soa.rdclass:
            nodata.usable = False
    return entry


def store_nodata(
    key: QueryKey,
    soa: RRsetData,
    purpose: Purpose,
) -> NegativeEntry | None:
    """Cache a NODATA response."""
    entry = _negative_entry(key.name, key.rdtype, soa, purpose, STATE.nodata.get(key))
    if entry is None:
        return None
    STATE.nodata[key] = entry
    answer = STATE.answers.get(key)
    if answer is not None:
        answer.usable = False
    return entry


def _negative_result(
    key: QueryKey,
    entry: NegativeEntry,
    rcode: int,
    policy: CachePolicy,
) -> ResolutionResult | None:
    now = time.monotonic()
    if policy.require_validation and (
        entry.validation == "unknown"
        or (entry.validation == "secure" and not entry.secure_now())
    ):
        return None
    if not entry.fresh(now) and not (policy.allow_stale and _stale_allowed(entry, now)):
        return None
    if policy.purpose == "client":
        entry.last_used = now
    stale = not entry.fresh(now)
    return ResolutionResult(
        key,
        rcode,
        authority=(entry.soa, *entry.proofs),
        stale=stale,
    )


def synthesize_cname(
    name: dns.name.Name,
    dname: RRsetData,
) -> tuple[dns.name.Name, RRsetData]:
    """Synthesize a CNAME from a DNAME."""
    owner_labels = len(dname.name.labels)
    target = dname.records[0].target
    new_name = dns.name.Name(name.labels[:-owner_labels] + target.labels)
    record = dns.rdtypes.ANY.CNAME.CNAME(
        dname.rdclass,
        dns.rdatatype.CNAME,
        target,
    )
    cname = RRsetData.from_records(
        name,
        dname.rdclass,
        dns.rdatatype.CNAME,
        [(record, dname.ttl)],
        RecordSource(
            f"{dname.source} (DNAME synthesis)",
            received_at=dname.received_at,
        ),
    )
    cname.validation = dname.validation
    cname.dnssec_not_after = dname.dnssec_not_after
    return new_name, cname


def _dname_result(key: QueryKey, policy: CachePolicy) -> ResolutionResult | None:
    ancestor = key.name if key.name == dns.name.root else key.name.parent()
    while True:
        dname = get_rrset(QueryKey(ancestor, dns.rdatatype.DNAME, key.rdclass), policy)
        if dname is not None:
            new_name, synthetic = synthesize_cname(key.name, dname)
            return ResolutionResult(
                key,
                dns.rcode.NOERROR,
                answers=(dname, synthetic),
                next_name=None if key.rdtype == dns.rdatatype.CNAME else new_name,
                stale=not dname.fresh(time.monotonic()),
            )
        if ancestor == dns.name.root:
            return None
        ancestor = ancestor.parent()


def _direct_result(key: QueryKey, policy: CachePolicy) -> ResolutionResult | None:
    direct = get_rrset(key, policy)
    if direct is not None:
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(direct,),
            stale=not direct.fresh(time.monotonic()),
        )
    if key.rdtype == dns.rdatatype.CNAME:
        return None
    cname = get_rrset(QueryKey(key.name, dns.rdatatype.CNAME, key.rdclass), policy)
    if cname is None:
        return None
    return ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(cname,),
        next_name=cname.records[0].target,
        stale=not cname.fresh(time.monotonic()),
    )


def _negative_cached_result(
    key: QueryKey,
    policy: CachePolicy,
) -> ResolutionResult | None:
    nx = STATE.nxdomain.get(NegativeKey(key.name, key.rdclass))
    if nx is not None:
        result = _negative_result(key, nx, dns.rcode.NXDOMAIN, policy)
        if result is not None:
            return result
    nodata = STATE.nodata.get(key)
    if nodata is None:
        return None
    return _negative_result(key, nodata, dns.rcode.NOERROR, policy)


def cached_result(key: QueryKey, policy: CachePolicy) -> ResolutionResult | None:
    """Return a cached response for one query."""
    result = _dname_result(key, policy)
    if result is None:
        result = _direct_result(key, policy)
    if result is None:
        result = _negative_cached_result(key, policy)
    if result is not None:
        result.cached = True
    return result


def cached_chain(key: QueryKey, policy: CachePolicy) -> ResolutionResult | None:
    """Return a cached response including alias chains."""
    answers: list[RRsetData] = []
    current = key
    seen: set[dns.name.Name] = set()
    stale = False
    for _ in range(MAX_ALIASES + 1):
        if current.name in seen:
            return None
        seen.add(current.name)
        result = cached_result(current, policy)
        if result is None:
            return None
        answers.extend(result.answers)
        blocked = adblock.blocked_result(key, tuple(answers))
        if blocked is not None:
            return blocked
        stale = stale or result.stale
        if result.next_name is None:
            return ResolutionResult(
                key,
                result.rcode,
                tuple(answers),
                result.authority,
                stale=stale,
                cached=True,
            )
        current = QueryKey(result.next_name, key.rdtype, key.rdclass)
    return None


def store_delegation(entry: Delegation, purpose: Purpose) -> None:
    """Store a zone delegation."""
    now = time.monotonic()
    existing = STATE.delegations.get(entry.zone)
    entry.last_used = _last_used(purpose, existing, now)
    STATE.delegations[entry.zone] = entry
    STATE.stats["delegations_stored"] += 1


def closest_delegation(name: dns.name.Name, purpose: Purpose) -> Delegation:
    """Return the closest usable delegation."""
    now = time.monotonic()
    candidates = [
        entry
        for zone, entry in STATE.delegations.items()
        if name.is_subdomain(zone) and entry.fresh(now)
    ]
    if not candidates:
        return ROOT_HINT_DELEGATION
    entry = max(candidates, key=lambda candidate: len(candidate.zone.labels))
    if purpose == "client":
        entry.last_used = now
    return entry


def coverage(key: QueryKey) -> float:
    """Return the fraction of resolution stages covered by cached delegations."""
    zone = closest_delegation(key.name, "internal")
    if zone is ROOT_HINT_DELEGATION:
        return 0.0
    return len(zone.zone.labels) / (len(key.name.labels) + 1)


def mark_delegation_unusable(name: dns.name.Name) -> None:
    """Mark a delegation as unusable."""
    entry = STATE.delegations.get(canonical_name(name))
    if entry is not None:
        entry.usable = False
