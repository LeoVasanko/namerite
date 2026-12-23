"""Iterative DNS resolution."""

from __future__ import annotations

import logging
import time
from functools import partial
from typing import TYPE_CHECKING

import dns.flags
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import msgspec
import trio

from . import access, adblock, forward, hosts, transport
from . import dnssec as validation
from .cache import (
    MAX_ALIASES,
    CachePolicy,
    cached_chain,
    cached_result,
    closest_delegation,
    coverage,
    mark_delegation_unusable,
    store_delegation,
    store_nodata,
    store_nxdomain,
    store_rrset,
    synthesize_cname,
)
from .errors import EXPECTED_ERRORS, expected_error_group
from .model import (
    Delegation,
    FlightKey,
    Inflight,
    InvalidResponseError,
    NameserverAddress,
    Purpose,
    QueryKey,
    ResolutionContext,
    ResolutionError,
    ResolutionLimitError,
    ResolutionOptions,
    ResolutionResult,
    ResolutionTimeoutError,
    ResolverHealth,
    RRsetData,
    UnexpectedResolutionError,
    UpstreamError,
    canonical_name,
    error_with_trace,
    refresh_delay,
)
from .roots import ROOT_HINT_DELEGATION
from .state import STATE
from .wire import collect_rrsets

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from .model import NegativeEntry

logger = logging.getLogger(__name__)

DNSSEC = True
CLIENT_TIMEOUT = 10.0
HEALTHY_DELAY = 4.0
CACHE_HIT_DECAY = 0.99
CACHE_STATS_REQUESTS = 100
MAX_RESOLUTION_STEPS = 64
MAX_DELEGATIONS = 32
MAX_ADDRESSES_PER_ZONE = 16


class ResponseContext(msgspec.Struct):
    """Upstream response and its resolution state."""

    message: dns.message.Message
    zone: Delegation
    source: str
    resolution: ResolutionContext


def _context(purpose: Purpose) -> ResolutionContext:
    return ResolutionContext(
        trio.current_time() + CLIENT_TIMEOUT,
        purpose,
        dnssec=DNSSEC,
    )


def _record_resolution(score: float) -> None:
    STATE.cache_hit_rate = (
        CACHE_HIT_DECAY * STATE.cache_hit_rate + (1 - CACHE_HIT_DECAY) * score
    )
    STATE.stats["resolution_queries"] += 1
    if STATE.stats["resolution_queries"] % CACHE_STATS_REQUESTS == 0:
        access.log_cache_stats()


def _one_more_label(ancestor: dns.name.Name, target: dns.name.Name) -> dns.name.Name:
    if ancestor == target:
        return target
    count = min(len(target.labels), len(ancestor.labels) + 1)
    return dns.name.Name(target.labels[-count:])


def _soa_for_zone(
    authority: dict[QueryKey, RRsetData],
    zone: Delegation,
) -> RRsetData | None:
    return authority.get(QueryKey(zone.zone, dns.rdatatype.SOA))


def _applicable_dname(
    answers: dict[QueryKey, RRsetData],
    name: dns.name.Name,
    zone: Delegation,
) -> RRsetData | None:
    candidates = [
        entry
        for entry in answers.values()
        if entry.rdtype == dns.rdatatype.DNAME
        and entry.name != name
        and entry.name.is_subdomain(zone.zone)
        and name.is_subdomain(entry.name)
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda entry: len(entry.name.labels))


def _delegation_from_ns(
    ns_entry: RRsetData,
    parent_zone: dns.name.Name | None,
    message: dns.message.Message,
    source: str,
    purpose: Purpose,
) -> Delegation:
    now = time.monotonic()
    additional = collect_rrsets(message.additional, source=source, credibility=1)
    ns_names = tuple(canonical_name(record.target) for record in ns_entry.records)
    addresses = []
    for nsname in ns_names:
        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            glue = additional.get(QueryKey(nsname, rdtype, ns_entry.rdclass))
            if glue is None:
                continue
            addresses.extend(
                [
                    NameserverAddress(nsname, rdtype, record.address, glue.expires_at)
                    for record in glue.records
                ],
            )
    ttl = ns_entry.ttl
    entry = Delegation(
        ns_entry.name,
        parent_zone,
        ns_names,
        addresses,
        ttl,
        now,
        now + ttl,
        now + refresh_delay(ttl),
        0.0,
        source,
    )
    store_delegation(entry, purpose)
    return entry


def _process_referral(
    response: ResponseContext,
    query_name: dns.name.Name,
    target: dns.name.Name,
) -> Delegation | None:
    authority = collect_rrsets(
        response.message.authority,
        source=response.source,
        credibility=2,
    )
    referring_zone = response.zone
    candidates = []
    for entry in authority.values():
        zonecut = entry.name
        if entry.rdtype != dns.rdatatype.NS or not entry.records:
            continue
        if zonecut == referring_zone.zone:
            continue
        if not zonecut.is_subdomain(referring_zone.zone):
            continue
        if not query_name.is_subdomain(zonecut) or not target.is_subdomain(zonecut):
            continue
        candidates.append(entry)
    if not candidates:
        return None
    selected = max(candidates, key=lambda entry: len(entry.name.labels))
    return _delegation_from_ns(
        selected,
        referring_zone.zone,
        response.message,
        response.source,
        response.resolution.purpose,
    )


def _required_referral(
    response: ResponseContext,
    query_name: dns.name.Name,
    target: dns.name.Name,
) -> Delegation:
    referral = _process_referral(response, query_name, target)
    if referral is None:
        msg = "referral is outside the current resolution path"
        raise InvalidResponseError(msg)
    return referral


async def _accept_rrset(
    entry: RRsetData,
    zone: Delegation,
    context: ResolutionContext,
    message: dns.message.Message,
) -> None:
    if context.dnssec:
        await validation.validate_entry(entry, zone.zone, context, message)
    store_rrset(entry, context.purpose)


async def _negative_details(
    response: ResponseContext,
    current: dns.name.Name,
    qtype: int,
) -> tuple[NegativeEntry | None, RRsetData | None, tuple[RRsetData, ...]]:
    message = response.message
    zone = response.zone
    context = response.resolution
    authority = collect_rrsets(
        message.authority,
        source="negative response",
        credibility=3 if message.flags & dns.flags.AA else 2,
    )
    soa = _soa_for_zone(authority, zone)
    proofs = tuple(
        entry
        for entry in authority.values()
        if entry.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}
    )
    not_after = float("inf")
    security = None
    if context.dnssec:
        security = await validation.zone_security(zone.zone, context)
        soa, proofs, not_after = validation.validate_negative(
            message,
            security,
            current,
            qtype,
        )
    if message.rcode() == dns.rcode.NXDOMAIN:
        negative = store_nxdomain(current, qtype, soa, context.purpose) if soa else None
    else:
        negative = (
            store_nodata(QueryKey(current, qtype), soa, context.purpose)
            if soa
            else None
        )
    if negative is not None:
        negative.validation = (
            soa.validation
            if soa is not None
            else security.status
            if security is not None
            else "unknown"
        )
        negative.dnssec_not_after = not_after
        negative.proofs = proofs
    return negative, soa, proofs


def _negative_authority(
    negative: NegativeEntry | None,
    soa: RRsetData | None,
    proofs: tuple[RRsetData, ...],
) -> tuple[RRsetData, ...]:
    if negative is not None:
        return negative.soa, *negative.proofs
    if soa is not None:
        return soa, *proofs
    return proofs


async def _apply_dname(
    response: ResponseContext,
    answers: dict[QueryKey, RRsetData],
    current: dns.name.Name,
) -> tuple[dns.name.Name, RRsetData, RRsetData] | None:
    dname = _applicable_dname(answers, current, response.zone)
    if dname is None:
        return None
    await _accept_rrset(
        dname,
        response.zone,
        response.resolution,
        response.message,
    )
    new_name, synthetic = synthesize_cname(current, dname)
    return new_name, dname, synthetic


async def _cname_answer(
    response: ResponseContext,
    answers: dict[QueryKey, RRsetData],
    collected: list[RRsetData],
    current: dns.name.Name,
    key: QueryKey,
) -> ResolutionResult | None:
    direct = answers.get(QueryKey(current, key.rdtype, key.rdclass))
    application = await _apply_dname(response, answers, current)
    if application is not None:
        _, dname, synthetic = application
        collected.append(dname)
        if direct is None:
            direct = synthetic
    if direct is None:
        return None
    await _accept_rrset(
        direct,
        response.zone,
        response.resolution,
        response.message,
    )
    collected.append(direct)
    return ResolutionResult(
        key,
        dns.rcode.NOERROR,
        tuple(collected),
        raw=response.message,
    )


async def _process_answer(
    response: ResponseContext,
    key: QueryKey,
) -> ResolutionResult:
    message = response.message
    zone = response.zone
    context = response.resolution
    credibility = 3 if message.flags & dns.flags.AA else 2
    answers = collect_rrsets(
        message.answer,
        source=response.source,
        credibility=credibility,
    )
    authority = collect_rrsets(
        message.authority,
        source=response.source,
        credibility=credibility,
    )
    collected: list[RRsetData] = []
    current = key.name

    for _ in range(MAX_ALIASES + 1):
        if not current.is_subdomain(zone.zone):
            return ResolutionResult(
                key,
                dns.rcode.NOERROR,
                tuple(collected),
                next_name=current,
                raw=message,
            )

        if key.rdtype == dns.rdatatype.CNAME:
            result = await _cname_answer(response, answers, collected, current, key)
            if result is not None:
                return result
        else:
            application = await _apply_dname(response, answers, current)
            if application is not None:
                current, dname, synthetic = application
                collected.extend((dname, synthetic))
                continue

            direct = answers.get(QueryKey(current, key.rdtype, key.rdclass))
            if direct is not None:
                await _accept_rrset(direct, zone, context, message)
                collected.append(direct)
                return ResolutionResult(
                    key,
                    dns.rcode.NOERROR,
                    tuple(collected),
                    raw=message,
                )

            cname = answers.get(QueryKey(current, dns.rdatatype.CNAME, key.rdclass))
            if cname is not None:
                await _accept_rrset(cname, zone, context, message)
                collected.append(cname)
                current = canonical_name(cname.records[0].target)
                continue
        break

    soa = _soa_for_zone(authority, zone)
    if collected and message.rcode() == dns.rcode.NOERROR and soa is None:
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            tuple(collected),
            next_name=current,
            raw=message,
        )

    negative, soa, proofs = await _negative_details(response, current, key.rdtype)
    return ResolutionResult(
        key,
        message.rcode(),
        tuple(collected),
        _negative_authority(negative, soa, proofs),
        raw=message,
    )


async def _process_intermediate(
    response: ResponseContext,
    candidate: dns.name.Name,
    original: QueryKey,
) -> ResolutionResult | None:
    message = response.message
    zone = response.zone
    context = response.resolution
    credibility = 3 if message.flags & dns.flags.AA else 2
    answers = collect_rrsets(
        message.answer,
        source=response.source,
        credibility=credibility,
    )
    dname = _applicable_dname(answers, original.name, zone)
    if dname is not None:
        return await _process_answer(response, original)

    if message.rcode() == dns.rcode.NXDOMAIN:
        return None

    direct = answers.get(QueryKey(candidate, dns.rdatatype.A, original.rdclass))
    if direct is not None:
        await _accept_rrset(direct, zone, context, message)
    cname = answers.get(QueryKey(candidate, dns.rdatatype.CNAME, original.rdclass))
    if cname is not None:
        await _accept_rrset(cname, zone, context, message)
    if not message.answer:
        await _negative_details(response, candidate, dns.rdatatype.A)
    return None


async def _resolve_nameserver(
    nsname: dns.name.Name,
    zone: Delegation,
    context: ResolutionContext,
) -> list[str]:
    addresses = []
    previous_purpose = context.purpose
    previous_dnssec = context.dnssec
    try:
        context.purpose = "internal"
        context.dnssec = False
        for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            trace_start = len(context.trace)
            try:
                result = await _resolve(QueryKey(nsname, rdtype), context)
            except ResolutionError:
                del context.trace[trace_start:]
                continue
            for rrset in result.answers:
                if rrset.rdtype != rdtype:
                    continue
                for record in rrset.records:
                    address = record.address
                    if address not in addresses:
                        addresses.append(address)
                    if not any(
                        existing.address == address for existing in zone.addresses
                    ):
                        zone.addresses.append(
                            NameserverAddress(
                                nsname,
                                rdtype,
                                address,
                                rrset.expires_at,
                            ),
                        )
    finally:
        context.purpose = previous_purpose
        context.dnssec = previous_dnssec
    return addresses


async def _zone_addresses(zone: Delegation, context: ResolutionContext) -> list[str]:
    now = time.monotonic()
    addresses = [
        address.address for address in zone.addresses if address.expires_at > now
    ]
    previous_ns_resolution = context.ns_resolution
    target = min(
        MAX_ADDRESSES_PER_ZONE,
        max(2, transport.MAX_SERVER_ATTEMPTS),
    )
    try:
        for nsname in zone.ns_names:
            if len(addresses) >= target:
                break
            if any(
                address.nsname == nsname and address.expires_at > now
                for address in zone.addresses
            ):
                continue
            if nsname in context.ns_resolution:
                continue
            context.ns_resolution = (*previous_ns_resolution, nsname)
            addresses.extend(await _resolve_nameserver(nsname, zone, context))
    finally:
        context.ns_resolution = previous_ns_resolution
    return list(dict.fromkeys(addresses))[:MAX_ADDRESSES_PER_ZONE]


async def _query_zone(
    zone: Delegation,
    key: QueryKey,
    context: ResolutionContext,
    exclude: set[str],
) -> tuple[dns.message.Message, str]:
    addresses = await _zone_addresses(zone, context)
    nsnames = {address.address: address.nsname for address in zone.addresses}
    return await transport.query_authoritative(
        key,
        addresses,
        context,
        exclude=exclude,
        target=transport.AuthorityTarget(zone.zone, nsnames),
    )


async def _ds_answer(
    response: ResponseContext,
    candidate: dns.name.Name,
    key: QueryKey,
) -> ResolutionResult | None:
    message = response.message
    if key.rdtype != dns.rdatatype.DS or candidate != key.name or message.answer:
        return None
    authority = collect_rrsets(
        message.authority,
        source=response.source,
        credibility=3 if message.flags & dns.flags.AA else 2,
    )
    ds_entry = authority.get(key)
    if ds_entry is None:
        return None
    await _accept_rrset(
        ds_entry,
        response.zone,
        response.resolution,
        message,
    )
    return ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(ds_entry,),
        raw=message,
    )


async def _next_delegation(
    response: ResponseContext,
    candidate: dns.name.Name,
    key: QueryKey,
) -> Delegation | None:
    message = response.message
    if message.rcode() != dns.rcode.NOERROR or message.answer:
        return None
    if key.rdtype == dns.rdatatype.DS:
        return None
    if not any(rrset.rdtype == dns.rdatatype.NS for rrset in message.authority):
        return None
    referral = _required_referral(response, candidate, key.name)
    response.resolution.delegation_count += 1
    if response.resolution.delegation_count > MAX_DELEGATIONS:
        msg = "delegation limit exceeded"
        raise ResolutionLimitError(msg)
    return referral


async def _iterate(key: QueryKey, context: ResolutionContext) -> ResolutionResult:
    candidate = None
    excluded: dict[dns.name.Name, set[str]] = {}

    for _ in range(MAX_RESOLUTION_STEPS):
        lookup_name = key.name.parent() if key.rdtype == dns.rdatatype.DS else key.name
        zone = closest_delegation(lookup_name, context.purpose)
        if (
            candidate is None
            or candidate == zone.zone
            or not candidate.is_subdomain(zone.zone)
        ):
            candidate = _one_more_label(zone.zone, key.name)
        query_key = QueryKey(
            candidate,
            key.rdtype if candidate == key.name else dns.rdatatype.A,
            key.rdclass,
        )
        excluded_for_zone = excluded.setdefault(zone.zone, set())
        source = ""
        trace_start = len(context.trace)
        try:
            message, source, _ = await _query_zone(
                zone,
                query_key,
                context,
                excluded_for_zone,
            )
            response = ResponseContext(message, zone, source, context)
            result = await _ds_answer(response, candidate, key)
            if result is not None:
                return result
            referral = await _next_delegation(response, candidate, key)
            if referral is not None:
                candidate = None
                continue
            if candidate != key.name:
                result = await _process_intermediate(response, candidate, key)
                if result is not None:
                    return result
                candidate = _one_more_label(candidate, key.name)
                continue
            return await _process_answer(response, key)
        except InvalidResponseError as exc:
            if not source:
                raise
            del context.trace[trace_start:]
            excluded_for_zone.add(source)
            transport.note_bad_response(source, str(exc))
            continue
    msg = "resolution step limit exceeded"
    raise ResolutionLimitError(msg)


class _CandidateResult(msgspec.Struct):
    upstream: forward.Upstream
    result: ResolutionResult | None = None
    error: BaseException | None = None


def _candidate_health(upstream: forward.Upstream) -> ResolverHealth:
    return STATE.resolver_health.setdefault(upstream, ResolverHealth())


def _candidate_health_delay(upstream: forward.Upstream, delay: float) -> None:
    health = _candidate_health(upstream)
    previous = health.delay
    if previous == delay:
        return
    health.delay = delay
    if delay == 0.0 and health.announced == "healthy":
        health.announced = "dead"
        logger.info("🩺 Resolver %s dead (will keep trying)", upstream.host)
    elif delay == HEALTHY_DELAY and health.announced == "dead":
        health.announced = "healthy"
        logger.info("🩺 Resolver %s recovered", upstream.host)


def _candidate_failed(upstream: forward.Upstream, error: BaseException) -> None:
    health = _candidate_health(upstream)
    message = str(error) or type(error).__name__
    if (
        isinstance(
            error,
            (
                ResolutionTimeoutError,
                dns.exception.Timeout,
                trio.TooSlowError,
                TimeoutError,
            ),
        )
        or "TooSlowError" in message
        or "timed out" in message
    ):
        _candidate_health_delay(upstream, max(0.0, health.delay - 2.0))
    else:
        _candidate_health_delay(upstream, max(0.0, health.delay - 0.5))


async def _run_candidate(  # noqa: PLR0913,PLR0917
    upstream: forward.Upstream,
    key: QueryKey,
    context: ResolutionContext,
    send: trio.abc.SendChannel,
    done: trio.Event,
    outcome: _CandidateResult,
) -> None:
    try:
        outcome.result = await _resolve_candidate(upstream, key, context)
    except Exception as exc:  # noqa: BLE001
        outcome.error = exc
    finally:
        send.send_nowait(outcome)
        done.set()


async def _schedule_candidates(
    key: QueryKey,
    context: ResolutionContext,
    candidates: list[forward.Upstream],
    send: trio.abc.SendChannel,
) -> None:
    delays = {upstream: _candidate_health(upstream).delay for upstream in candidates}
    with send:
        async with trio.open_nursery() as nursery:
            previous = None
            previous_result = None
            previous_delay = 0.0
            previous_deadline = 0.0
            for upstream in candidates:
                if previous is not None:
                    with trio.move_on_after(previous_delay) as delay_scope:
                        await previous.wait()
                    if (
                        not delay_scope.cancelled_caught
                        and previous_result.result is not None
                    ):
                        await trio.sleep(
                            max(0.0, previous_deadline - trio.current_time()),
                        )
                previous_delay = delays[upstream]
                previous_deadline = trio.current_time() + previous_delay
                previous = trio.Event()
                previous_result = _CandidateResult(upstream)
                nursery.start_soon(
                    _run_candidate,
                    upstream,
                    key,
                    context,
                    send,
                    previous,
                    previous_result,
                )


def _start_background(*args: object) -> None:
    if STATE.runtime.nursery is not None:
        STATE.runtime.nursery.start_soon(*args)
    else:
        trio.lowlevel.spawn_system_task(*args)


async def _race_candidates(
    key: QueryKey,
    context: ResolutionContext,
) -> ResolutionResult:
    candidates = _candidates(context)
    send, receive = trio.open_memory_channel[_CandidateResult](len(candidates))
    _start_background(_schedule_candidates, key, context, candidates, send)
    errors = []
    for _ in candidates:
        outcome = await receive.receive()
        upstream, result, error = outcome.upstream, outcome.result, outcome.error
        if result is not None:
            return result
        if not isinstance(error, EXPECTED_ERRORS):
            raise error
        errors.append((upstream, error))
    forward_error = next(
        (
            error
            for upstream, error in reversed(errors)
            if upstream.protocol != "direct"
        ),
        None,
    )
    direct_error = next(
        (
            error
            for upstream, error in reversed(errors)
            if upstream.protocol == "direct"
        ),
        None,
    )
    raise (forward_error or direct_error) from None


def _candidates(context: ResolutionContext) -> list[forward.Upstream]:
    if not context.allow_forward:
        return [forward.DIRECT_UPSTREAM]
    candidates = [
        upstream
        for upstream in forward.CONFIG.get("upstreams") or [forward.DIRECT_UPSTREAM]
        if upstream not in context.skip_upstreams
        and (
            upstream.protocol == "direct"
            or forward.CONFIG.setdefault("addresses", {}).get(upstream)
        )
    ]
    if not candidates:
        if context.skip_upstreams:
            return [forward.DIRECT_UPSTREAM]
        msg = "no recursive upstream is ready"
        raise UpstreamError(msg)
    return candidates


async def _resolve_upstream(
    upstream: forward.Upstream,
    key: QueryKey,
    context: ResolutionContext,
) -> ResolutionResult:
    if upstream.protocol == "direct":
        allow_forward = context.allow_forward
        context.allow_forward = False
        try:
            return await _iterate(key, context)
        finally:
            context.allow_forward = allow_forward
    return await forward.query_one(upstream, key, context)


async def _resolve_candidate(
    upstream: forward.Upstream,
    key: QueryKey,
    context: ResolutionContext,
) -> ResolutionResult:
    operation = transport.current_candidate_operation()
    if operation is not None:
        result = await _resolve_upstream(upstream, key, context)
        operation.answered = True
        return result
    operation = transport.CandidateOperation()
    token = transport.CANDIDATE_OPERATION.set(operation)
    try:
        try:
            result = await _resolve_upstream(upstream, key, context)
        except EXPECTED_ERRORS as exc:
            if operation.answered:
                _candidate_health_delay(upstream, HEALTHY_DELAY)
            else:
                _candidate_failed(upstream, exc)
            raise
        _candidate_health_delay(upstream, HEALTHY_DELAY)
        return result
    finally:
        transport.CANDIDATE_OPERATION.reset(token)


async def _resolve(
    key: QueryKey,
    context: ResolutionContext,
    *,
    force_refresh: bool = False,
) -> ResolutionResult:
    collected: list[RRsetData] = []
    current = key
    seen: set[dns.name.Name] = set()

    for _ in range(MAX_ALIASES + 1):
        if current.name in seen:
            msg = "CNAME/DNAME loop detected"
            raise InvalidResponseError(msg)
        seen.add(current.name)
        result = hosts.result(current)
        blocked = (
            None
            if result is not None
            else adblock.blocked_result(
                key,
                tuple(collected),
                name=current.name,
            )
        )
        if blocked is not None:
            return blocked
        if result is None:
            result = (
                None
                if force_refresh and current == key
                else cached_result(
                    current,
                    CachePolicy(
                        allow_stale=context.purpose == "client",
                        purpose=context.purpose,
                        require_validation=context.dnssec,
                    ),
                )
            )
        if result is None:
            result = await _race_candidates(current, context)
        collected.extend(result.answers)
        blocked = adblock.blocked_result(key, tuple(collected))
        if blocked is not None:
            blocked.trace = result.trace
            return blocked
        if result.next_name is None:
            return ResolutionResult(
                key,
                result.rcode,
                tuple(collected),
                result.authority,
                stale=result.stale,
                raw=result.raw,
                trace=result.trace,
            )
        current = QueryKey(result.next_name, key.rdtype, key.rdclass)
    msg = "alias depth limit exceeded"
    raise ResolutionLimitError(msg)


def _touch_result(result: ResolutionResult) -> None:
    now = time.monotonic()
    for entry in (*result.answers, *result.authority):
        entry.last_used = now


async def _complete_flight(
    key: QueryKey,
    flight: Inflight,
    purpose: Purpose,
    *,
    force_refresh: bool,
    context: ResolutionContext,
) -> None:
    try:
        flight.result = await _resolve(key, context, force_refresh=force_refresh)
        flight.result.trace = flight.result.trace or tuple(context.trace)
    except (*EXPECTED_ERRORS, ExceptionGroup) as exc:
        if isinstance(exc, ExceptionGroup) and not expected_error_group(exc):
            raise
        stale = (
            None
            if force_refresh
            else cached_chain(
                key,
                CachePolicy(
                    allow_stale=True,
                    purpose=purpose,
                    require_validation=context.dnssec,
                ),
            )
        )
        if stale is not None:
            stale.stale = True
            stale.trace = tuple(context.trace)
            flight.result = stale
            STATE.stats["stale_answers"] += 1
        else:
            flight.error = error_with_trace(exc, tuple(context.trace[-1:]))


async def _run_flight(
    flight_key: FlightKey,
    flight: Inflight,
    purpose: Purpose,
    *,
    validation_depth: int,
) -> None:
    key = flight_key.key
    use_dnssec = flight_key.dnssec
    force_refresh = flight_key.force_refresh
    context = _context(purpose)
    context.dnssec = use_dnssec
    context.validation_depth = validation_depth
    context.allow_forward = flight_key.allow_forward
    try:
        await _complete_flight(
            key,
            flight,
            purpose,
            force_refresh=force_refresh,
            context=context,
        )
    except Exception as exc:
        if isinstance(exc, UnexpectedResolutionError):
            flight.error = exc
        else:
            logger.exception(
                "unexpected error resolving %s %s",
                key.name,
                key.type_name,
            )
            flight.error = UnexpectedResolutionError(
                exc,
                tuple(context.trace[-1:]),
                reported=True,
            )
    finally:
        flight.trace = tuple(
            context.trace[-1:] if flight.error is not None else context.trace,
        )
        existing = STATE.inflight.get(flight_key)
        if existing is flight:
            STATE.inflight.pop(flight_key, None)
        flight.event.set()


def _adblock_result(key: QueryKey) -> ResolutionResult | None:
    return adblock.blocked_result(key)


async def resolve_query(  # noqa: C901
    name: str | dns.name.Name,
    rdtype: int | str = dns.rdatatype.A,
    rdclass: int | str = dns.rdataclass.IN,
    *,
    options: ResolutionOptions | None = None,
) -> ResolutionResult:
    """Resolve one DNS query iteratively."""
    options = ResolutionOptions() if options is None else options
    key = QueryKey.make(name, rdtype, rdclass)
    cached = hosts.result(key)
    if cached is None:
        cached = _adblock_result(key)
    use_dnssec = DNSSEC if options.dnssec is None else options.dnssec
    cache_coverage = coverage(key)
    if cached is None and not options.force_refresh:
        cached = cached_chain(
            key,
            CachePolicy(
                allow_stale=options.purpose == "client",
                purpose=options.purpose,
                require_validation=use_dnssec,
            ),
        )
    if cached is not None:
        _record_resolution(1.0)
        if options.purpose == "client":
            _touch_result(cached)
        return cached
    flight_key = FlightKey(
        key,
        use_dnssec,
        options.force_refresh,
        options.allow_forward,
    )
    if not access.allowed(options.client_ip):
        return ResolutionResult(key, dns.rcode.REFUSED, diagnostic="ratelimit")
    _record_resolution(cache_coverage)
    flight = STATE.inflight.get(flight_key)
    if flight is None:
        flight = Inflight(trio.Event())
        STATE.inflight[flight_key] = flight
        STATE.runtime.nursery.start_soon(
            partial(
                _run_flight,
                validation_depth=options.validation_depth,
            ),
            flight_key,
            flight,
            options.purpose,
        )
    try:
        with trio.fail_after(CLIENT_TIMEOUT):
            await flight.event.wait()
    except trio.TooSlowError as exc:
        msg = f"resolution of {key.name} {key.type_name} timed out"
        raise ResolutionTimeoutError(msg) from exc
    if options.purpose == "client" and flight.result is not None:
        _touch_result(flight.result)
    if flight.error is not None:
        if isinstance(flight.error, (ResolutionError, UnexpectedResolutionError)):
            raise flight.error
        raise UnexpectedResolutionError(flight.error, flight.trace) from flight.error
    if flight.result is None:
        msg = "resolution ended without a result"
        raise ResolutionError(msg)
    return flight.result


def cached_query(
    name: str | dns.name.Name,
    rdtype: int | str,
    rdclass: int | str = dns.rdataclass.IN,
) -> ResolutionResult | None:
    """Return a cached query result when available."""
    key = QueryKey.make(name, rdtype, rdclass)
    fixed = hosts.result(key)
    if fixed is not None:
        _record_resolution(1.0)
        return fixed
    blocked = _adblock_result(key)
    if blocked is not None:
        _record_resolution(1.0)
        return blocked
    result = cached_chain(
        key,
        CachePolicy(
            allow_stale=True,
            purpose="client",
            require_validation=DNSSEC,
        ),
    )
    _record_resolution(1.0 if result is not None else coverage(key))
    return result


async def _prime_root(context: ResolutionContext) -> ResolutionResult:
    key = QueryKey(dns.name.root, dns.rdatatype.NS)
    message, source, _ = await _query_zone(ROOT_HINT_DELEGATION, key, context, set())
    if message.rcode() != dns.rcode.NOERROR or not message.flags & dns.flags.AA:
        msg = "root priming response was not authoritative"
        raise InvalidResponseError(msg)
    answers = collect_rrsets(message.answer, source=source, credibility=3)
    root_ns = answers.get(key)
    if root_ns is None:
        msg = "root priming response omitted the root NS RRset"
        raise InvalidResponseError(msg)
    if context.dnssec:
        await validation.validate_entry(root_ns, dns.name.root, context, message)
    _delegation_from_ns(root_ns, None, message, source, "internal")
    STATE.stats["root_priming_successes"] += 1
    return ResolutionResult(
        key,
        dns.rcode.NOERROR,
        raw=message,
        trace=tuple(context.trace),
    )


async def _run_public(
    callback: Callable[..., Awaitable[ResolutionResult]],
    context: ResolutionContext,
    *args: object,
) -> ResolutionResult:
    try:
        return await callback(*args, context)
    except EXPECTED_ERRORS as exc:
        raise error_with_trace(exc, tuple(context.trace[-1:])) from exc
    except ExceptionGroup as exc:
        if expected_error_group(exc):
            raise error_with_trace(exc, tuple(context.trace[-1:])) from exc
        raise UnexpectedResolutionError(exc, tuple(context.trace[-1:])) from exc
    except Exception as exc:
        raise UnexpectedResolutionError(exc, tuple(context.trace[-1:])) from exc


async def prime_root() -> ResolutionResult:
    """Prime the root nameserver delegation."""
    return await _run_public(_prime_root, _context("internal"))


async def _refresh_delegation(
    name: str | dns.name.Name,
    context: ResolutionContext,
) -> ResolutionResult:
    zone_name = canonical_name(name)
    if zone_name == dns.name.root:
        await prime_root()
        return None
    current = STATE.delegations.get(zone_name)
    parent_name = zone_name.parent() if current is None else current.parent_zone
    if parent_name is None:
        await prime_root()
        return None
    zone = closest_delegation(parent_name, "refresh")
    key = QueryKey(zone_name, dns.rdatatype.A)
    excluded: set[str] = set()
    for _ in range(MAX_DELEGATIONS + 1):
        source = ""
        trace_start = len(context.trace)
        try:
            message, source, _ = await _query_zone(zone, key, context, excluded)
            if message.rcode() == dns.rcode.NOERROR and not message.answer:
                referral = _process_referral(
                    ResponseContext(message, zone, source, context),
                    zone_name,
                    zone_name,
                )
                if referral is not None:
                    if referral.zone == zone_name:
                        return ResolutionResult(
                            key,
                            message.rcode(),
                            raw=message,
                            trace=tuple(context.trace),
                        )
                    zone = referral
                    continue
            if message.rcode() == dns.rcode.NXDOMAIN:
                mark_delegation_unusable(zone_name)
            msg = f"parent returned no referral for {zone_name}"
            raise UpstreamError(msg)
        except InvalidResponseError as exc:
            if not source:
                raise
            del context.trace[trace_start:]
            excluded.add(source)
            transport.note_bad_response(source, str(exc))
    msg = "delegation refresh limit exceeded"
    raise ResolutionLimitError(msg)


async def refresh_delegation(name: str | dns.name.Name) -> ResolutionResult:
    """Refresh one zone delegation."""
    return await _run_public(_refresh_delegation, _context("refresh"), name)
