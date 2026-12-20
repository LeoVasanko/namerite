"""Upstream DNS transport and server selection."""

from __future__ import annotations

import contextlib
import socket
import time

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.quic
import dns.rcode
import msgspec
import trio
from dns.quic._common import UnexpectedEOF

from . import probes, random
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
)
from .roots import PREFERRED_ROOT_IPV4
from .state import STATE, DoqSession
from .wire import make_upstream_query, valid_response

QUERY_TIMEOUT = 1.5
TCP_TIMEOUT = 3.0
MAX_QUERIES = 200
MAX_SERVER_ATTEMPTS = 4
RACE_DELAY = 0.15
FAILURE_BACKOFF_BASE = 0.5
FAILURE_BACKOFF_MAX = 30.0


class AuthorityTarget(msgspec.Struct):
    """Authority zone and nameserver names."""

    zone: dns.name.Name | None = None
    nsnames: dict[str, dns.name.Name] = {}


def _health(address: str, transport: str) -> EndpointHealth:
    key = EndpointKey(address, transport)
    if key not in STATE.endpoints:
        STATE.endpoints[key] = EndpointHealth()
    return STATE.endpoints[key]


def note_bad_response(address: str, reason: str) -> None:
    """Record an invalid upstream response."""
    health = _health(address, "udp")
    health.last_error = reason
    STATE.stats["invalid_upstream_responses"] += 1


def _record_response(address: str, transport: str, rtt: float, rcode: int) -> None:
    health = _health(address, transport)
    health.rtt = rtt if health.rtt is None else health.rtt * 0.7 + rtt * 0.3
    health.failures = 0
    health.backoff_until = 0.0
    health.last_success = time.monotonic()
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
    now = time.monotonic()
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
    addresses: list[str],
    exclude: set[str],
) -> list[UpstreamEndpoint]:
    now = time.monotonic()
    endpoints = []
    for address in addresses:
        if address in exclude:
            continue
        protocols, _ = probes.selection(address)
        endpoints.extend(UpstreamEndpoint(address, protocol) for protocol in protocols)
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


async def _receive_exactly(stream: trio.abc.Stream, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = await stream.receive_some(count - len(chunks))
        if not chunk:
            msg = "DNS TCP peer closed the connection"
            raise EOFError(msg)
        chunks.extend(chunk)
    return bytes(chunks)


async def _udp_exchange(
    query: dns.message.QueryMessage,
    address: str,
    context: ResolutionContext,
) -> dns.message.Message:
    context.charge_query(MAX_QUERIES)
    STATE.stats["upstream_udp_queries"] += 1
    health = _health(address, "udp")
    health.queries += 1
    started = time.monotonic()
    timeout = min(QUERY_TIMEOUT, context.remaining())
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = trio.socket.socket(family, socket.SOCK_DGRAM)
    try:
        with trio.fail_after(timeout):
            await sock.connect((address, 53))
            await sock.send(query.to_wire())
            while True:
                wire = await sock.recv(65535)
                try:
                    response = dns.message.from_wire(wire, one_rr_per_rrset=True)
                except dns.exception.FormError, ValueError:
                    STATE.stats["malformed_upstream_datagrams"] += 1
                    continue
                if valid_response(query, response):
                    _record_response(
                        address,
                        "udp",
                        time.monotonic() - started,
                        response.rcode(),
                    )
                    return response
                STATE.stats["mismatched_upstream_datagrams"] += 1
    except EXPECTED_ERRORS as exc:
        _record_failure(address, "udp", str(exc) or type(exc).__name__)
        raise
    finally:
        sock.close()


async def _tcp_exchange(
    query: dns.message.QueryMessage,
    address: str,
    context: ResolutionContext,
) -> dns.message.Message:
    context.charge_query(MAX_QUERIES)
    STATE.stats["upstream_tcp_queries"] += 1
    health = _health(address, "tcp")
    health.queries += 1
    started = time.monotonic()
    timeout = min(TCP_TIMEOUT, context.remaining())
    try:
        with trio.fail_after(timeout):
            stream = await trio.open_tcp_stream(address, 53)
            async with stream:
                await stream.send_all(query.to_wire(prepend_length=True))
                length = int.from_bytes(await _receive_exactly(stream, 2), "big")
                wire = await _receive_exactly(stream, length)
                response = dns.message.from_wire(wire, one_rr_per_rrset=True)
                if not valid_response(query, response):
                    msg = "TCP response does not match the query"
                    raise InvalidResponseError(msg)
                _record_response(
                    address,
                    "tcp",
                    time.monotonic() - started,
                    response.rcode(),
                )
                return response
    except EXPECTED_ERRORS as exc:
        _record_failure(address, "tcp", str(exc) or type(exc).__name__)
        raise


async def _dot_exchange(
    key: QueryKey,
    address: str,
    context: ResolutionContext,
) -> dns.message.Message:
    context.charge_query(MAX_QUERIES)
    STATE.stats["upstream_dot_queries"] += 1
    health = _health(address, "dot")
    health.queries += 1
    started = time.monotonic()
    query = make_upstream_query(key)
    try:
        response = await dns.asyncquery.tls(
            query,
            address,
            timeout=min(probes.ENCRYPTED_TIMEOUT, context.remaining()),
            port=853,
            one_rr_per_rrset=True,
            server_hostname=None,
            verify=False,
        )
        if not valid_response(query, response):
            msg = "DoT response does not match the query"
            raise InvalidResponseError(msg)
        _record_response(address, "dot", time.monotonic() - started, response.rcode())
    except EXPECTED_ERRORS as exc:
        _record_failure(
            address,
            "dot",
            str(exc) or type(exc).__name__,
            timed_out=isinstance(
                exc,
                (dns.exception.Timeout, trio.TooSlowError, TimeoutError),
            ),
        )
        raise
    else:
        return response


class _DoqConnection(dns.quic.TrioQuicConnection):
    async def make_stream(
        self,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> dns.quic.TrioQuicStream:
        if not self._connection.tls._early_data_offered:  # noqa: SLF001
            return await super().make_stream(timeout)
        if self._done:
            raise UnexpectedEOF
        stream_id = self._connection.get_next_available_stream_id(False)  # noqa: FBT003
        stream = dns.quic.TrioQuicStream(self, stream_id)
        self._streams[stream_id] = stream
        return stream

    async def run(self) -> None:
        try:
            await super().run()
        finally:
            self._run_done.set()

    async def _worker(self) -> None:
        with contextlib.suppress(EXPECTED_ERRORS):
            await super()._worker()


class _DoqManager(dns.quic.TrioQuicManager):
    def __init__(
        self,
        nursery: trio.Nursery,
        server_name: str | None = None,
        *,
        h3: bool = False,
    ) -> None:
        super().__init__(nursery, verify_mode=False, server_name=server_name, h3=h3)
        self._connection_factory = _DoqConnection


def _doq_key(address: str, port: int, *, h3: bool = False) -> str:
    return f"{address}:{port}:{'h3' if h3 else 'doq'}"


def _doq_connection(
    address: str,
    port: int = 853,
    server_name: str | None = None,
    *,
    h3: bool = False,
) -> dns.quic.TrioQuicConnection:
    key = _doq_key(address, port, h3=h3)
    if key not in STATE.doq_managers:
        manager = _DoqManager(STATE.runtime.nursery, server_name, h3=h3)
        connection = manager.connect(address, port)
        STATE.doq_managers[key] = DoqSession(manager, connection)
    return STATE.doq_managers[key].connection


def retained_doq_connection(
    address: str,
    port: int = 853,
    server_name: str | None = None,
    *,
    h3: bool = False,
) -> dns.quic.TrioQuicConnection:
    """Return a retained DoQ connection for an upstream endpoint."""
    return _doq_connection(address, port, server_name, h3=h3)


async def close_encrypted_sessions() -> None:
    """Close all retained DoQ sessions."""
    from . import forward  # noqa: PLC0415

    for session in list(STATE.doq_managers.values()):
        await session.manager.__aexit__(None, None, None)
    STATE.doq_managers.clear()
    await forward.close_encrypted_sessions()


async def _doq_exchange(
    key: QueryKey,
    address: str,
    context: ResolutionContext,
) -> dns.message.Message:
    context.charge_query(MAX_QUERIES)
    STATE.stats["upstream_doq_queries"] += 1
    health = _health(address, "doq")
    health.queries += 1
    started = time.monotonic()
    query = make_upstream_query(key)
    try:
        response = await dns.asyncquery.quic(
            query,
            address,
            timeout=min(probes.ENCRYPTED_TIMEOUT, context.remaining()),
            port=853,
            one_rr_per_rrset=True,
            connection=_doq_connection(address),
            verify=False,
        )
        if not valid_response(query, response):
            msg = "DoQ response does not match the query"
            raise InvalidResponseError(msg)
        _record_response(address, "doq", time.monotonic() - started, response.rcode())
    except EXPECTED_ERRORS as exc:
        key = _doq_key(address, 853)
        if key in STATE.doq_managers:
            session = STATE.doq_managers[key]
            await session.connection.close()
        _record_failure(
            address,
            "doq",
            str(exc) or type(exc).__name__,
            timed_out=isinstance(
                exc,
                (dns.exception.Timeout, trio.TooSlowError, TimeoutError),
            ),
        )
        raise
    else:
        return response


async def _exchange(
    key: QueryKey,
    address: str,
    context: ResolutionContext,
    *,
    use_edns: bool,
) -> dns.message.Message:
    query = make_upstream_query(key, use_edns=use_edns)
    response = await _udp_exchange(query, address, context)
    if response.flags & dns.flags.TC:
        STATE.stats["tcp_fallbacks"] += 1
        response = await _tcp_exchange(query, address, context)
    return response


async def _attempt(
    key: QueryKey,
    endpoint: UpstreamEndpoint,
    context: ResolutionContext,
    send: trio.abc.SendChannel,
) -> None:
    try:
        if endpoint.delay:
            await trio.sleep(min(endpoint.delay, context.remaining()))
        if endpoint.protocol == "dot":
            response = await _dot_exchange(key, endpoint.address, context)
        elif endpoint.protocol == "doq":
            response = await _doq_exchange(key, endpoint.address, context)
        else:
            response = await _exchange(key, endpoint.address, context, use_edns=True)
            if response.rcode() == dns.rcode.FORMERR:
                STATE.stats["edns_fallbacks"] += 1
                response = await _exchange(
                    key,
                    endpoint.address,
                    context,
                    use_edns=False,
                )
        if response.rcode() in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
            await send.send((True, response, endpoint.address, endpoint.protocol))
        else:
            await send.send(
                (
                    False,
                    (
                        f"{endpoint.address}/{endpoint.protocol}: "
                        f"{dns.rcode.to_text(response.rcode())}"
                    ),
                    endpoint.address,
                    endpoint.protocol,
                ),
            )
    except EXPECTED_ERRORS as exc:
        await send.send(
            (
                False,
                f"{endpoint.address}/{endpoint.protocol}: {exc or type(exc).__name__}",
                endpoint.address,
                endpoint.protocol,
            ),
        )


def _record_step(
    context: ResolutionContext,
    target: AuthorityTarget,
    address: str,
    protocol: str,
) -> None:
    step = UpstreamStep(address, protocol, target.zone, target.nsnames.get(address))
    if not context.trace or context.trace[-1] != step:
        context.trace.append(step)


def _trace_failure(
    context: ResolutionContext,
    target: AuthorityTarget,
    trace_start: int,
    attempts: list[UpstreamEndpoint],
    last_failure: UpstreamStep | None,
) -> None:
    del context.trace[trace_start:]
    if last_failure is not None:
        _record_step(context, target, last_failure.address, last_failure.protocol)
    else:
        _record_step(context, target, attempts[0].address, attempts[0].protocol)


async def query_authoritative(
    key: QueryKey,
    addresses: list[str],
    context: ResolutionContext,
    *,
    exclude: set[str] | None = None,
    target: AuthorityTarget | None = None,
) -> tuple[dns.message.Message, str, str]:
    """Query an authoritative zone using the best endpoint."""
    exclude = set() if exclude is None else exclude
    target = AuthorityTarget() if target is None else target
    trace_start = len(context.trace)
    probe_endpoints = []
    for address in addresses:
        if address in exclude:
            continue
        _, protocols = probes.selection(address)
        for protocol in protocols:
            probes.initiated(address, protocol)
            probe_endpoints.append(UpstreamEndpoint(address, protocol))
    ranked = _ranked_endpoints(addresses, exclude)
    attempts = ranked[:MAX_SERVER_ATTEMPTS]
    if not attempts:
        msg = "no nameserver addresses available"
        raise UpstreamError(msg)

    total_attempts = len(attempts) + len(probe_endpoints)
    send, receive = trio.open_memory_channel(max(1, total_attempts))
    for endpoint in probe_endpoints:
        STATE.runtime.nursery.start_soon(
            _attempt,
            key,
            endpoint,
            context,
            send,
        )
    async with trio.open_nursery() as nursery:
        for index, endpoint in enumerate(attempts):
            nursery.start_soon(
                _attempt,
                key,
                msgspec.structs.replace(endpoint, delay=index * RACE_DELAY),
                context,
                send,
            )
        errors = []
        last_failure = None
        try:
            with trio.fail_after(context.remaining()):
                for _ in range(total_attempts):
                    succeeded, payload, *rest = await receive.receive()
                    if succeeded:
                        del context.trace[trace_start:]
                        _record_step(context, target, rest[0], rest[1])
                        nursery.cancel_scope.cancel()
                        return payload, rest[0], rest[1]
                    errors.append(payload)
                    last_failure = UpstreamStep(
                        rest[0],
                        rest[1],
                        target.zone,
                        target.nsnames.get(rest[0]),
                    )
        except trio.TooSlowError as exc:
            _trace_failure(context, target, trace_start, attempts, last_failure)
            msg = "authoritative query race timed out"
            raise ResolutionTimeoutError(msg) from exc
        finally:
            nursery.cancel_scope.cancel()
    _trace_failure(context, target, trace_start, attempts, last_failure)
    raise UpstreamError("; ".join(errors[-total_attempts:]))
