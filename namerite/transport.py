"""Upstream DNS transport and server selection."""

from __future__ import annotations

import contextlib
import logging
import socket
from typing import TYPE_CHECKING

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import msgspec
import trio

from . import probes, random
from ._sessions import (
    Disconnected,
    Peer,
    Pool,
    Session,
    Unavailable,
    read_exactly,
    read_frame,
)
from .errors import EXPECTED_ERRORS
from .model import (
    EndpointHealth,
    EndpointKey,
    InvalidResponseError,
    QueryKey,
    ResolutionContext,
    ResolutionTimeoutError,
    UpstreamEndpoint,
    UpstreamError,
    UpstreamStep,
    monotonic,
)
from .roots import PREFERRED_ROOT_IPV4
from .state import STATE
from .wire import make_upstream_query, valid_response

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

QUERY_TIMEOUT = 0.5
TCP_TIMEOUT = 1.5
MAX_QUERIES = 200
MAX_SERVER_ATTEMPTS = 4
RACE_DELAY = 0.1
FAILURE_BACKOFF_BASE = 0.5
FAILURE_BACKOFF_MAX = 30.0
MAX_PROBES = 16
PROBES_PER_RACE = 4
ERRORS = (
    *EXPECTED_ERRORS,
    OSError,
    EOFError,
    trio.BrokenResourceError,
    trio.ClosedResourceError,
    trio.TooSlowError,
    dns.exception.DNSException,
    InvalidResponseError,
)
TIMEOUTS = (dns.exception.Timeout, trio.TooSlowError, TimeoutError)
log = logging.getLogger(__name__)
_receive_exactly = read_exactly


class CandidateOperation(msgspec.Struct):
    """Outcome shared by nested candidate resolutions."""

    answered: bool = False


CANDIDATE_OPERATION = trio.lowlevel.RunVar("_candidate_operation", default=None)


def current_candidate_operation() -> CandidateOperation | None:
    """Return the active candidate operation, including outside Trio runs."""
    try:
        return CANDIDATE_OPERATION.get()
    except RuntimeError:
        return None


class AuthorityTarget(msgspec.Struct):
    """Authority zone and nameserver names."""

    zone: dns.name.Name | None = None
    nsnames: dict[str, dns.name.Name] = {}


def _health(address: str, transport: str) -> EndpointHealth:
    key = EndpointKey(address, transport)
    if key not in STATE.endpoints:
        STATE.endpoints[key] = EndpointHealth()
    return STATE.endpoints[key]


def note_bad_response(address: str, reason: str, protocol: str = "udp") -> None:
    """Record an invalid upstream response."""
    health = _health(address, protocol)
    health.last_error = reason
    STATE.stats["invalid_upstream_responses"] += 1


def _record_response(address: str, transport: str, rtt: float, rcode: int) -> None:
    operation = current_candidate_operation()
    if operation is not None:
        operation.answered = True
    health = _health(address, transport)
    health.rtt = rtt if health.rtt is None else health.rtt * 0.7 + rtt * 0.3
    health.failures = 0
    health.backoff_until = 0.0
    health.last_success = monotonic()
    health.successes += 1
    health.last_error = (
        ""
        if rcode in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}
        else dns.rcode.to_text(rcode)
    )
    if transport in {"dot", "doq"}:
        probes.succeeded(address, transport, established=transport == "doq")


def _record_failure(
    address: str,
    transport: str,
    reason: str,
    *,
    timed_out: bool = False,
) -> None:
    health = _health(address, transport)
    now = monotonic()
    health.failures += 1
    health.last_error = reason
    delay = min(
        FAILURE_BACKOFF_MAX,
        FAILURE_BACKOFF_BASE * (2 ** min(health.failures - 1, 6)),
    )
    health.backoff_until = now + delay * (0.8 + random.randbelow(4001) / 10_000)
    if transport in {"dot", "doq"}:
        probes.failed(address, transport, timed_out=timed_out)
    STATE.stats["upstream_failures"] += 1


def _ranked_endpoints(
    endpoints: list[UpstreamEndpoint | str],
    exclude: set[str] | None = None,
) -> list[UpstreamEndpoint]:
    if exclude is not None:
        expanded = []
        for address in endpoints:
            if address in exclude:
                continue
            protocols, _ = probes.selection(address)
            expanded.extend(
                UpstreamEndpoint(address, protocol) for protocol in protocols
            )
        endpoints = expanded
    now = monotonic()
    unique = list(dict.fromkeys(endpoints))
    available = [
        endpoint
        for endpoint in unique
        if _health(endpoint.address, endpoint.protocol).backoff_until <= now
    ]
    if not available:
        available = unique

    def score(endpoint: UpstreamEndpoint) -> float:
        health = _health(endpoint.address, endpoint.protocol)
        if health.rtt is not None:
            base = health.rtt
        elif endpoint.protocol == "udp" and endpoint.address in PREFERRED_ROOT_IPV4:
            base = 0.03
        elif endpoint.protocol in {"dot", "doq"}:
            base = 0.05
        else:
            base = 0.15
        return base + random.randbelow(5001) / 1_000_000

    available.sort(key=score)
    return available


async def _udp_exchange(
    query: dns.message.QueryMessage,
    address: str,
    context: ResolutionContext,
    *,
    port: int = 53,
    timeout: float = QUERY_TIMEOUT,  # noqa: ASYNC109
) -> dns.message.Message:
    context.charge_query(MAX_QUERIES)
    STATE.stats["upstream_udp_queries"] += 1
    health = _health(address, "udp")
    health.queries += 1
    started = trio.current_time()
    timeout = min(timeout, context.remaining())
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = trio.socket.socket(family, socket.SOCK_DGRAM)
    try:
        with trio.fail_after(timeout):
            await sock.connect((address, port))
            await sock.send(query.to_wire())
            while True:
                wire = await sock.recv(65535)
                try:
                    response = dns.message.from_wire(
                        wire,
                        one_rr_per_rrset=True,
                        raise_on_truncation=True,
                    )
                except dns.message.Truncated as exc:
                    response = exc.message()
                    if not response.question or not query.is_response(response):
                        STATE.stats["mismatched_upstream_datagrams"] += 1
                        continue
                except dns.exception.FormError, ValueError:
                    STATE.stats["malformed_upstream_datagrams"] += 1
                    continue
                if valid_response(query, response, match_case=True):
                    _record_response(
                        address,
                        "udp",
                        trio.current_time() - started,
                        response.rcode(),
                    )
                    return response
                STATE.stats["mismatched_upstream_datagrams"] += 1
    except ERRORS as exc:
        _record_failure(address, "udp", str(exc) or type(exc).__name__)
        raise
    finally:
        sock.close()


udp_exchange = _udp_exchange


async def _tcp_exchange(
    query: dns.message.QueryMessage,
    address: str,
    context: ResolutionContext,
    *,
    port: int = 53,
    timeout: float = TCP_TIMEOUT,  # noqa: ASYNC109
) -> dns.message.Message:
    context.charge_query(MAX_QUERIES)
    STATE.stats["upstream_tcp_queries"] += 1
    health = _health(address, "tcp")
    health.queries += 1
    started = trio.current_time()
    timeout = min(timeout, context.remaining())
    try:
        with trio.fail_after(timeout):
            stream = await trio.open_tcp_stream(address, port)
            async with stream:
                await stream.send_all(query.to_wire(prepend_length=True))
                wire = await read_frame(stream)
                response = dns.message.from_wire(wire, one_rr_per_rrset=True)
                if response.flags & dns.flags.TC or not valid_response(query, response):
                    msg = "truncated or mismatched TCP response"
                    raise InvalidResponseError(msg)
                _record_response(
                    address,
                    "tcp",
                    trio.current_time() - started,
                    response.rcode(),
                )
                return response
    except ERRORS as exc:
        _record_failure(address, "tcp", str(exc) or type(exc).__name__)
        raise


tcp_exchange = _tcp_exchange


class _Result(msgspec.Struct, frozen=True):
    address: str
    protocol: str
    response: dns.message.Message | None = None
    error: str = ""
    probe: bool = False


class _Service:
    """Own the connection pool and independent, bounded discovery tasks."""

    def __init__(self, nursery: trio.Nursery, **limits: float) -> None:
        self.pool = Pool(nursery, **limits)
        self.nursery = nursery
        self.jobs: dict[tuple[str, str], tuple[trio.CancelScope, trio.Event]] = {}

    def probe(
        self,
        key: QueryKey,
        endpoint: UpstreamEndpoint,
        send: trio.abc.SendChannel,
    ) -> bool:
        identity = endpoint.address, endpoint.protocol
        if self.pool.closed or identity in self.jobs or len(self.jobs) >= MAX_PROBES:
            return False
        scope, done = trio.CancelScope(), trio.Event()
        channel = send.clone()
        try:
            self.nursery.start_soon(self._probe, identity, key, endpoint, channel)
        except BaseException:
            channel.close()
            raise
        self.jobs[identity] = scope, done
        probes.initiated(*identity)
        return True

    async def _probe(
        self,
        identity: tuple[str, str],
        key: QueryKey,
        endpoint: UpstreamEndpoint,
        send: trio.abc.SendChannel,
    ) -> None:
        scope, done = self.jobs[identity]
        result = _Result(*identity, error="probe cancelled", probe=True)
        try:
            with scope:
                await trio.lowlevel.checkpoint_if_cancelled()
                result = await _attempt(key, endpoint, None, self.pool)
        except Exception as exc:
            log.exception("Discovery failed for %s/%s", *identity)
            result = _Result(*identity, error=str(exc), probe=True)
            probes.failed(*identity, timed_out=False)
        finally:
            del self.jobs[identity]
            done.set()
            with send, contextlib.suppress(trio.BrokenResourceError):
                send.send_nowait(result)

    async def aclose(self) -> None:
        self.pool.stop()
        jobs = tuple(self.jobs.values())
        for scope, _ in jobs:
            scope.cancel()
        for _, done in jobs:
            await done.wait()
        await self.pool.aclose()


_service_var = trio.lowlevel.RunVar("_upstream_service", default=None)


@contextlib.asynccontextmanager
async def open_upstreams(**limits: float) -> AsyncIterator[_Service]:
    """Enter once around the resolver's request nursery."""
    if _service_var.get() is not None:
        msg = "upstream service already started"
        raise RuntimeError(msg)
    async with trio.open_nursery() as nursery:
        service = _Service(nursery, **limits)
        token = _service_var.set(service)
        try:
            yield service
        finally:
            try:
                with trio.CancelScope(shield=True):
                    await service.aclose()
            finally:
                _service_var.reset(token)


def _service() -> _Service:
    service = _service_var.get()
    if (
        service is not None
        and service.pool.closed
        and service.nursery is not STATE.runtime.nursery
    ):
        service = None
    if service is None:
        service = _Service(STATE.runtime.nursery)
        _service_var.set(service)
    if service.pool.closed:
        msg = "upstream service closing"
        raise Unavailable(msg)
    return service


def retained_session(
    address: str,
    port: int,
    protocol: str,
    server_name: str | None = None,
    *,
    verify: bool = False,
) -> Session:
    """Return a pooled encrypted session for one upstream identity."""
    return _service().pool.get(Peer(address, port, protocol, server_name, verify))


def retained_doq_connection(
    address: str,
    port: int = 853,
    server_name: str | None = None,
    *,
    h3: bool = False,
    verify: bool = False,
) -> Session:
    """Return a pooled DoQ or HTTP/3 session."""
    return retained_session(
        address,
        port,
        "h3" if h3 else "doq",
        server_name,
        verify=verify,
    )


_doq_connection = retained_doq_connection


async def close_encrypted_sessions() -> None:
    """Close admission before waiting for workers."""
    from . import forward  # noqa: PLC0415

    service = _service_var.get()
    if service is None:
        service = _Service(STATE.runtime.nursery)
        _service_var.set(service)
    with trio.CancelScope(shield=True):
        await service.aclose()
    await forward.close_encrypted_sessions()


async def _encrypted(
    key: QueryKey,
    endpoint: UpstreamEndpoint,
    context: ResolutionContext | None,
    pool: Pool,
) -> dns.message.Message:
    address, protocol = endpoint.address, endpoint.protocol
    timeout = probes.ENCRYPTED_TIMEOUT
    if context is not None:
        context.charge_query(MAX_QUERIES)
        timeout = min(timeout, context.remaining())
    query = make_upstream_query(key)
    if protocol == "doq":
        query.id = 0
    started = trio.current_time()
    try:
        with trio.fail_after(timeout):
            session = pool.get(Peer(address, 853, protocol))
            STATE.stats[f"upstream_{protocol}_queries"] += 1
            _health(address, protocol).queries += 1
            wire = await session.exchange(query.to_wire())
            response = dns.message.from_wire(wire, one_rr_per_rrset=True)
            if (
                response.flags & dns.flags.TC
                or not query.is_response(response)
                or not valid_response(query, response)
            ):
                msg = f"mismatched {protocol} reply"
                raise InvalidResponseError(msg)
            response.time = trio.current_time() - started
            _record_response(address, protocol, response.time, response.rcode())
            return response
    except Unavailable:
        if context is None:
            probes.failed(address, protocol, timed_out=False)
        raise
    except ERRORS as exc:
        timed_out = isinstance(exc, TIMEOUTS)
        if isinstance(exc, Disconnected):
            if (
                exc.session.failure_recorded
                or pool.sessions.get(exc.session.peer) is not None
            ):
                raise
            exc.session.failure_recorded = True
            timed_out = isinstance(exc.session.error, TIMEOUTS)
        _record_failure(
            address,
            protocol,
            str(exc) or type(exc).__name__,
            timed_out=timed_out,
        )
        raise


async def _dot_exchange(
    key: QueryKey,
    address: str,
    context: ResolutionContext,
) -> dns.message.Message:
    return await _encrypted(
        key,
        UpstreamEndpoint(address, "dot"),
        context,
        _service().pool,
    )


async def _doq_exchange(
    key: QueryKey,
    address: str,
    context: ResolutionContext,
) -> dns.message.Message:
    return await _encrypted(
        key,
        UpstreamEndpoint(address, "doq"),
        context,
        _service().pool,
    )


async def _exchange(
    key: QueryKey,
    address: str,
    context: ResolutionContext,
    *,
    use_edns: bool,
) -> dns.message.Message:
    query = make_upstream_query(key, use_edns=use_edns, randomize_case=True)
    response = await _udp_exchange(query, address, context)
    if response.flags & dns.flags.TC:
        STATE.stats["tcp_fallbacks"] += 1
        return await _tcp_exchange(
            make_upstream_query(key, use_edns=use_edns),
            address,
            context,
        )
    return response


async def _attempt(
    key: QueryKey,
    endpoint: UpstreamEndpoint,
    context: ResolutionContext | None,
    pool: Pool,
) -> _Result:
    address, protocol = endpoint.address, endpoint.protocol
    discovery = context is None
    try:
        if protocol in ("dot", "doq"):
            response = await _encrypted(key, endpoint, context, pool)
        elif protocol == "tcp":
            response = await _tcp_exchange(make_upstream_query(key), address, context)
        elif protocol == "udp" and not discovery:
            query = make_upstream_query(key, randomize_case=True)
            response = await _udp_exchange(query, address, context)
            if response.flags & dns.flags.TC:
                STATE.stats["tcp_fallbacks"] += 1
                protocol = "tcp"
                response = await _tcp_exchange(
                    make_upstream_query(key),
                    address,
                    context,
                )
            if response.rcode() == dns.rcode.FORMERR:
                STATE.stats["edns_fallbacks"] += 1
                protocol = "udp"
                query = make_upstream_query(key, use_edns=False, randomize_case=True)
                response = await _udp_exchange(query, address, context)
                if response.flags & dns.flags.TC:
                    STATE.stats["tcp_fallbacks"] += 1
                    protocol = "tcp"
                    response = await _tcp_exchange(
                        make_upstream_query(key, use_edns=False),
                        address,
                        context,
                    )
        else:
            msg = f"unsupported endpoint {protocol}"
            raise ValueError(msg)
        if response.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            return _Result(address, protocol, response, probe=discovery)
        error = dns.rcode.to_text(response.rcode())
    except ERRORS as exc:
        error = str(exc) or type(exc).__name__
    return _Result(address, protocol, error=error, probe=discovery)


async def _race_attempt(
    key: QueryKey,
    endpoint: UpstreamEndpoint,
    context: ResolutionContext,
    pool: Pool,
    send: trio.abc.SendChannel,
) -> None:
    result = await _attempt(key, endpoint, context, pool)
    send.send_nowait(result)


def _record_step(
    context: ResolutionContext,
    target: AuthorityTarget,
    address: str,
    protocol: str,
) -> None:
    step = UpstreamStep(address, protocol, target.zone, target.nsnames.get(address))
    if not context.trace or context.trace[-1] != step:
        context.trace.append(step)


def _plan(
    addresses: list[str],
    exclude: set[str],
) -> tuple[list[UpstreamEndpoint], list[UpstreamEndpoint]]:
    regular, discovery = [], []
    for address in dict.fromkeys(addresses):
        if address in exclude:
            continue
        primary, candidates = probes.selection(address)
        regular.extend(UpstreamEndpoint(address, protocol) for protocol in primary)
        discovery.extend(
            UpstreamEndpoint(address, protocol)
            for protocol in candidates
            if protocol in ("doq", "dot")
        )
    ranked = _ranked_endpoints(regular)[:MAX_SERVER_ATTEMPTS]
    extra = [
        endpoint for endpoint in dict.fromkeys(discovery) if endpoint not in ranked
    ]
    return ranked, extra


async def query_authoritative(  # noqa: C901
    key: QueryKey,
    addresses: list[str],
    context: ResolutionContext,
    *,
    exclude: set[str] | None = None,
    target: AuthorityTarget | None = None,
) -> tuple[dns.message.Message, str, str]:
    """Return the first useful reply, staggering only while earlier attempts run."""
    target = target if target is not None else AuthorityTarget()
    attempts, candidates = _plan(addresses, exclude or set())
    if not attempts:
        msg = "no nameserver addresses available"
        raise UpstreamError(msg)
    service = _service()
    send, receive = trio.open_memory_channel[_Result](len(attempts) + PROBES_PER_RACE)
    errors = []
    last = attempts[0]
    with send, receive:
        with trio.move_on_after(context.remaining()) as deadline:
            await trio.lowlevel.checkpoint_if_cancelled()
            pending = 0
            for endpoint in candidates:
                if service.probe(key, endpoint, send):
                    pending += 1
                    if pending == PROBES_PER_RACE:
                        break
            async with trio.open_nursery() as nursery:
                index = 0
                next_start = -float("inf")
                while pending or index < len(attempts):
                    if index < len(attempts) and trio.current_time() >= next_start:
                        endpoint = attempts[index]
                        nursery.start_soon(
                            _race_attempt,
                            key,
                            endpoint,
                            context,
                            service.pool,
                            send,
                        )
                        index += 1
                        pending += 1
                        next_start = trio.current_time() + RACE_DELAY
                    wake = next_start if index < len(attempts) else float("inf")
                    with trio.move_on_at(wake) as delay:
                        result = await receive.receive()
                    if delay.cancelled_caught:
                        continue
                    pending -= 1
                    last = result
                    if result.response is not None:
                        _record_step(context, target, result.address, result.protocol)
                        nursery.cancel_scope.cancel()
                        return result.response, result.address, result.protocol
                    errors.append(f"{result.address}/{result.protocol}: {result.error}")
                    if not result.probe:
                        next_start = -float("inf")
    _record_step(context, target, last.address, last.protocol)
    if deadline.cancelled_caught:
        msg = "authoritative query race timed out"
        raise ResolutionTimeoutError(msg)
    raise UpstreamError("; ".join(errors))
