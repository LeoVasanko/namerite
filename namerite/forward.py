"""Forwarding to a recursive upstream resolver."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from typing import NoReturn, Self
from urllib.parse import urlsplit

import dns.asyncquery
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import msgspec
import trio

from . import transport
from .cache import store_nodata, store_nxdomain, store_rrset
from .errors import EXPECTED_ERRORS
from .model import (
    QueryKey,
    ResolutionContext,
    ResolutionResult,
    UpstreamError,
    UpstreamStep,
)
from .state import STATE
from .wire import collect_rrsets, make_upstream_query, valid_response

FORWARD_TIMEOUT = 4.0
MAX_PORT = 65535
HTTP_DEFAULT_PORT = 80
HTTP_OK = 200


class Upstream(msgspec.Struct, frozen=True):
    """Recursive upstream connection parameters."""

    protocol: str
    host: str
    port: int
    path: str = "/dns-query"


CONFIG: dict[str, object] = {"upstreams": [], "health": {}, "dot_connections": {}}


class _RetainedStream(msgspec.Struct):
    stream: object

    async def sendall(self, data: bytes, timeout: float | None) -> None:  # noqa: ASYNC109
        if timeout is None:
            await self.stream.send_all(data)
        else:
            with trio.fail_after(timeout):
                await self.stream.send_all(data)

    async def recv(self, size: int, timeout: float | None) -> bytes:  # noqa: ASYNC109
        if timeout is None:
            return await self.stream.receive_some(size)
        with trio.fail_after(timeout):
            return await self.stream.receive_some(size)

    async def close(self) -> None:
        await self.stream.aclose()

    async def getpeername(self) -> tuple:
        return self.stream.transport_stream.socket.getpeername()

    async def getsockname(self) -> tuple:
        return self.stream.transport_stream.socket.getsockname()

    async def getpeercert(self, _timeout: float | None) -> object:
        return getattr(self.stream, "certificate", None)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args: object) -> None:
        await self.close()


class DotSession(msgspec.Struct):
    """A retained DoT stream and its query lock."""

    stream: _RetainedStream
    lock: trio.Lock


def _error(message: str) -> NoReturn:
    raise ValueError(message)


def _port(value: int | None, default: int) -> int:
    port = default if value is None else value
    if not 1 <= port <= MAX_PORT:
        msg = "upstream port must be between 1 and 65535"
        raise ValueError(msg)
    return port


def _plain_host(value: str) -> tuple[str, int]:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return value, 53
    try:
        parsed = urlsplit(f"dns://{value}")
        host = parsed.hostname
        port = _port(parsed.port, 53)
    except ValueError as exc:
        msg = f"invalid upstream {value!r}"
        raise ValueError(msg) from exc
    if host is None:
        msg = f"invalid upstream {value!r}"
        raise ValueError(msg)
    return host, port


def _parse(value: str) -> Upstream:
    if "://" not in value:
        if "/" in value:
            value = f"https://{value}"
        else:
            host, port = _plain_host(value)
            return Upstream("udp", host, port)
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"dns", "udp", "dot", "doq", "http", "https"}:
            _error(f"unsupported upstream scheme {scheme!r}")
        if parsed.username or parsed.password or parsed.fragment:
            _error(f"invalid upstream {value!r}")
        host = parsed.hostname
        if host is None:
            _error(f"invalid upstream {value!r}")
        protocol = "udp" if scheme in {"dns", "udp"} else scheme
        default_port = {"udp": 53, "dot": 853, "doq": 853, "http": 80, "https": 443}[
            protocol
        ]
        port = _port(parsed.port, default_port)
        path = parsed.path or "/dns-query"
        if parsed.query:
            path = f"{path}?{parsed.query}"
    except ValueError as exc:
        msg = f"invalid upstream {value!r}"
        raise ValueError(msg) from exc
    return Upstream(protocol, host, port, path)


def configure(value: str | list[str] | tuple[str, ...] | None) -> None:
    """Add recursive upstreams from their command-line representations."""
    if value is None:
        CONFIG["upstreams"] = []
        CONFIG["health"] = {}
        return
    values = [value] if isinstance(value, str) else value
    for item in values:
        if not item.strip():
            msg = "upstream must not be empty"
            raise ValueError(msg)
        upstream = _parse(item.strip())
        upstreams = CONFIG.setdefault("upstreams", [])
        if upstream not in upstreams:
            upstreams.append(upstream)


async def _addresses(upstream: Upstream) -> list[str]:
    kind = socket.SOCK_DGRAM if upstream.protocol == "doq" else socket.SOCK_STREAM
    info = await trio.socket.getaddrinfo(upstream.host, upstream.port, type=kind)
    return list(dict.fromkeys(item[4][0] for item in info))


def _authority(upstream: Upstream) -> str:
    host = f"[{upstream.host}]" if ":" in upstream.host else upstream.host
    if upstream.port != HTTP_DEFAULT_PORT:
        host = f"{host}:{upstream.port}"
    return host


def _http_sync(
    query: dns.message.Message,
    upstream: Upstream,
    address: str,
    timeout: float,
) -> dns.message.Message:
    connection = http.client.HTTPConnection(address, upstream.port, timeout=timeout)
    try:
        connection.request(
            "POST",
            upstream.path,
            body=query.to_wire(),
            headers={
                "Host": _authority(upstream),
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if response.status != HTTP_OK:
            msg = f"DoH upstream returned HTTP {response.status}"
            raise UpstreamError(msg)
        return dns.message.from_wire(response.read(), one_rr_per_rrset=True)
    except http.client.HTTPException as exc:
        raise UpstreamError(str(exc) or type(exc).__name__) from exc


async def _dot_connection(address: str, upstream: Upstream) -> DotSession:
    key = (address, upstream.port)
    sessions = CONFIG.setdefault("dot_connections", {})
    if key not in sessions:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        stream = await trio.open_ssl_over_tcp_stream(
            address,
            upstream.port,
            ssl_context=context,
        )
        sessions[key] = DotSession(_RetainedStream(stream), trio.Lock())
    return sessions[key]


async def _close_dot_session(key: tuple[str, int], session: DotSession) -> None:
    sessions = CONFIG.setdefault("dot_connections", {})
    if sessions.get(key) is session:
        sessions.pop(key, None)
    await session.stream.close()


async def _endpoint(
    query: dns.message.Message,
    upstream: Upstream,
    address: str | None,
    context: ResolutionContext,
) -> dns.message.Message:
    timeout = min(FORWARD_TIMEOUT, context.remaining())
    if upstream.protocol == "udp":
        STATE.stats["upstream_udp_queries"] += 1
        response = await dns.asyncquery.udp(
            query,
            address,
            port=upstream.port,
            timeout=timeout,
            one_rr_per_rrset=True,
        )
        if response.flags & dns.flags.TC:
            STATE.stats["upstream_tcp_queries"] += 1
            response = await dns.asyncquery.tcp(
                query,
                address,
                port=upstream.port,
                timeout=timeout,
                one_rr_per_rrset=True,
            )
    elif upstream.protocol == "dot":
        STATE.stats["upstream_dot_queries"] += 1
        session = await _dot_connection(address, upstream)
        try:
            async with session.lock:
                response = await dns.asyncquery.tls(
                    query,
                    address,
                    port=upstream.port,
                    timeout=timeout,
                    one_rr_per_rrset=True,
                    sock=session.stream,
                )
        except EXPECTED_ERRORS:
            await _close_dot_session((address, upstream.port), session)
            raise
    elif upstream.protocol == "doq":
        STATE.stats["upstream_doq_queries"] += 1
        response = await dns.asyncquery.quic(
            query,
            address,
            port=upstream.port,
            timeout=timeout,
            one_rr_per_rrset=True,
            connection=transport.retained_doq_connection(
                address,
                upstream.port,
                server_name=upstream.host,
            ),
            verify=False,
        )
    elif upstream.protocol == "https":
        STATE.stats["upstream_doh_queries"] += 1
        host = f"[{upstream.host}]" if ":" in upstream.host else upstream.host
        url = f"https://{host}:{upstream.port}{upstream.path}"
        response = await dns.asyncquery.https(
            query,
            url,
            port=upstream.port,
            path=upstream.path,
            timeout=timeout,
            one_rr_per_rrset=True,
            client=transport.retained_doq_connection(
                upstream.host,
                upstream.port,
                server_name=upstream.host,
                h3=True,
            ),
        )
    else:
        STATE.stats["upstream_doh_queries"] += 1
        response = await trio.to_thread.run_sync(
            _http_sync,
            query,
            upstream,
            address,
            timeout,
        )
    if not valid_response(query, response):
        msg = "recursive upstream response does not match the query"
        raise UpstreamError(msg)
    if response.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        msg = f"recursive upstream returned {dns.rcode.to_text(response.rcode())}"
        raise UpstreamError(msg)
    return response


def _negative(
    key: QueryKey,
    response: dns.message.Message,
    authority: tuple,
    context: ResolutionContext,
) -> None:
    soa = next(
        (entry for entry in authority if entry.rdtype == dns.rdatatype.SOA),
        None,
    )
    if soa is None:
        return
    if response.rcode() == dns.rcode.NXDOMAIN:
        negative = store_nxdomain(key.name, key.rdtype, soa, context.purpose)
    elif not response.answer:
        negative = store_nodata(key, soa, context.purpose)
    else:
        return
    if negative is not None:
        negative.validation = soa.validation
        negative.dnssec_not_after = soa.dnssec_not_after
        negative.proofs = tuple(
            entry
            for entry in authority
            if entry.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}
        )


def _result(
    key: QueryKey,
    response: dns.message.Message,
    upstream: Upstream,
    address: str | None,
    context: ResolutionContext,
) -> ResolutionResult:
    source = f"recursive {upstream.host}"
    answers = tuple(
        collect_rrsets(response.answer, source=source, credibility=3).values(),
    )
    authority = tuple(
        collect_rrsets(response.authority, source=source, credibility=2).values(),
    )
    secure = bool(response.flags & dns.flags.AD)
    for entry in (*answers, *authority):
        entry.validation = "secure" if secure else "insecure"
        store_rrset(entry, context.purpose)
    _negative(key, response, authority, context)
    step = UpstreamStep(
        address or upstream.host,
        "doh" if upstream.protocol in {"http", "https"} else upstream.protocol,
        None,
        None,
    )
    return ResolutionResult(
        key,
        response.rcode(),
        answers=answers,
        authority=authority,
        raw=response,
        trace=(step,),
    )


async def _attempt(
    query: dns.message.Message,
    upstream: Upstream,
    address: str,
    context: ResolutionContext,
    send: trio.abc.SendChannel,
) -> None:
    try:
        response = await _endpoint(query, upstream, address, context)
    except EXPECTED_ERRORS as exc:
        await send.send((False, exc, address))
    else:
        await send.send((True, response, address))


async def _query_upstream(
    key: QueryKey,
    query: dns.message.Message,
    upstream: Upstream,
    context: ResolutionContext,
) -> ResolutionResult:
    if upstream.protocol == "https":
        with trio.fail_after(min(FORWARD_TIMEOUT, context.remaining())):
            response = await _endpoint(query, upstream, None, context)
            return _result(key, response, upstream, None, context)
    addresses = await _addresses(upstream)
    if not addresses:
        msg = "recursive upstream has no addresses"
        raise UpstreamError(msg)
    send, receive = trio.open_memory_channel(len(addresses))
    last_error = None
    async with trio.open_nursery() as nursery:
        for address in addresses:
            nursery.start_soon(_attempt, query, upstream, address, context, send)
        with trio.fail_after(min(FORWARD_TIMEOUT, context.remaining())):
            for _ in addresses:
                succeeded, payload, address = await receive.receive()
                if succeeded:
                    nursery.cancel_scope.cancel()
                    return _result(key, payload, upstream, address, context)
                last_error = payload
    raise last_error


async def query(key: QueryKey, context: ResolutionContext) -> ResolutionResult:
    """Resolve one query through the configured recursive upstreams."""
    if not CONFIG.get("upstreams"):
        msg = "no recursive upstream configured"
        raise RuntimeError(msg)
    query = make_upstream_query(key)
    query.flags |= dns.flags.RD | dns.flags.AD
    health = CONFIG.setdefault("health", {})
    last_error = None
    for upstream in CONFIG["upstreams"]:
        failures, backoff_until = health.get(upstream, (0, 0.0))
        if backoff_until > time.monotonic():
            continue
        try:
            result = await _query_upstream(key, query, upstream, context)
        except EXPECTED_ERRORS as exc:
            failures += 1
            delay = min(60.0, 2.0 ** min(failures, 6))
            health[upstream] = (failures, time.monotonic() + delay)
            last_error = exc
            continue
        health.pop(upstream, None)
        return result
    if last_error is not None:
        raise last_error
    msg = "all recursive upstreams are backing off"
    raise UpstreamError(msg)


async def close_encrypted_sessions() -> None:
    """Close all retained DoT streams."""
    sessions = CONFIG.setdefault("dot_connections", {})
    for session in list(sessions.values()):
        await session.stream.close()
    sessions.clear()
