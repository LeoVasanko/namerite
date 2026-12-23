"""UDP, TCP, TLS, and HTTP listeners."""

from __future__ import annotations

import logging
import socket
import ssl
import sys
import time
from functools import partial
from typing import Self

import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import msgspec
import trio

from . import (
    access,
    adblock,
    doh,
    doq,
    forward,
    maintenance,
    resolver,
    systemd,
    tls,
    transport,
)
from .errors import EXPECTED_ERRORS
from .model import (
    QueryKey,
    ResolutionOptions,
    ResolutionResult,
    ResolutionTimeoutError,
    UnexpectedResolutionError,
    UpstreamStep,
)
from .state import STATE
from .wire import (
    build_response,
    error_response,
    minimal_any_result,
    supported_query,
)

logger = logging.getLogger(__name__)

DNS_TCP_LENGTH_BYTES = 2
TCP_IDLE_TIMEOUT = 30.0
LISTEN_ADDRESSES = ("0.0.0.0", "::")  # noqa: S104
CERT_RELOAD_INTERVAL = 60.0
_IPV6_RECVPKTINFO = getattr(socket, "IPV6_RECVPKTINFO", 49)
_IPV6_PKTINFO = getattr(socket, "IPV6_PKTINFO", 50)
_IP_PKTINFO = getattr(socket, "IP_PKTINFO", 8)
_IP_RECVPKTINFO = (
    _IP_PKTINFO
    if sys.platform.startswith("linux")
    else getattr(socket, "IP_RECVPKTINFO", 25)
)
_SUPPORTS_PKTINFO = hasattr(socket.socket, "recvmsg")
_UDP_WRITE_LOCK = trio.Lock()


class ListenError(Exception):
    """One or more listeners could not be bound."""


def formerr_wire(data: bytes) -> bytes:
    """Build a FORMERR response for malformed DNS bytes."""
    identifier = (
        int.from_bytes(data[:DNS_TCP_LENGTH_BYTES], "big")
        if len(data) >= DNS_TCP_LENGTH_BYTES
        else 0
    )
    response = dns.message.Message(identifier)
    response.flags = dns.flags.QR | dns.flags.RA
    response.set_rcode(dns.rcode.FORMERR)
    return response.to_wire()


def _request_key(
    query: dns.message.Message,
) -> tuple[QueryKey | None, dns.message.Message | None]:
    if dns.opcode.from_flags(query.flags) != dns.opcode.QUERY:
        return None, error_response(query, dns.rcode.NOTIMP)
    if not supported_query(query):
        return None, error_response(query, dns.rcode.FORMERR)
    question = query.question[0]
    key = QueryKey.make(question.name, question.rdtype, question.rdclass)
    if key.rdclass != dns.rdataclass.IN or key.rdtype in {
        dns.rdatatype.AXFR,
        dns.rdatatype.IXFR,
    }:
        return None, error_response(query, dns.rcode.REFUSED)
    return key, None


async def _lookup_request(
    key: QueryKey,
    query: dns.message.Message,
    client_ip: str | None,
) -> ResolutionResult | None:
    if key.rdtype == dns.rdatatype.ANY:
        return minimal_any_result(key)
    if query.flags & dns.flags.RD:
        if client_ip is None:
            return await resolver.resolve_query(key.name, key.rdtype, key.rdclass)
        return await resolver.resolve_query(
            key.name,
            key.rdtype,
            key.rdclass,
            options=ResolutionOptions(client_ip=client_ip),
        )
    return resolver.cached_query(key.name, key.rdtype, key.rdclass)


_TIMEOUT_ERRORS = (
    ResolutionTimeoutError,
    dns.exception.Timeout,
    trio.TooSlowError,
    TimeoutError,
)


def _error_diagnostic(error: Exception) -> str:
    message = str(error) or type(error).__name__
    if (
        isinstance(error, _TIMEOUT_ERRORS)
        or "TooSlowError" in message
        or "timed out" in message
    ):
        return "timeout"
    return message


def _request_failure(
    query: dns.message.Message,
    key: QueryKey,
    error: Exception,
    trace: list[UpstreamStep] | None,
) -> tuple[dns.message.Message, ResolutionResult | None]:
    STATE.stats["servfail_responses"] += 1
    failure_trace = tuple(trace or ()) or getattr(error, "trace", ())
    if trace is not None and not trace:
        trace.extend(failure_trace)
    return error_response(query, dns.rcode.SERVFAIL), ResolutionResult(
        key,
        dns.rcode.SERVFAIL,
        trace=failure_trace,
        unexpected_error=not isinstance(error, EXPECTED_ERRORS),
        diagnostic=_error_diagnostic(error),
    )


async def handle_request(
    query: dns.message.Message,
    *,
    tcp: bool,
    trace: list[UpstreamStep] | None = None,
    client_ip: str | None = None,
) -> tuple[dns.message.Message, ResolutionResult | None]:
    """Resolve or reject one client request."""
    key, error = _request_key(query)
    if error is not None:
        return error, None
    try:
        result = await _lookup_request(key, query, client_ip)
        if result is None:
            return error_response(query, dns.rcode.REFUSED), None
        if trace is not None:
            trace.extend(result.trace)
        response = build_response(query, result, tcp=tcp)
        if result.stale:
            maintenance.refresh_used(result.key)
    except UnexpectedResolutionError as exc:
        if not exc.reported:
            logger.exception(
                "unexpected error resolving %s %s",
                key.name,
                key.type_name,
            )
        failure = exc
    except EXPECTED_ERRORS as exc:
        failure = exc
    except Exception as exc:
        logger.exception("unexpected error resolving %s %s", key.name, key.type_name)
        failure = exc
    else:
        return response, result
    return _request_failure(query, key, failure, trace)


async def handle_message(
    query: dns.message.Message,
    *,
    tcp: bool,
    client_ip: str | None = None,
) -> dns.message.Message:
    """Resolve a query and return only its response message."""
    response, _ = await handle_request(query, tcp=tcp, client_ip=client_ip)
    return response


def _cached_response(
    query: dns.message.Message,
) -> tuple[dns.message.Message, ResolutionResult | None] | None:
    key, error = _request_key(query)
    if error is not None:
        return error, None
    result = (
        minimal_any_result(key)
        if key.rdtype == dns.rdatatype.ANY
        else resolver.cached_query(key.name, key.rdtype, key.rdclass)
    )
    if result is None:
        return None
    response = build_response(query, result, tcp=False)
    if result.stale:
        maintenance.refresh_used(result.key)
    return response, result


def _raw_socket(sock: trio.socket.SocketType) -> socket.socket:
    return socket.socket(fileno=sock.fileno())


async def _recv_udp(
    sock: trio.socket.SocketType,
) -> tuple[bytes, tuple, tuple[int, int, bytes] | None]:
    if not _SUPPORTS_PKTINFO or not hasattr(sock, "fileno"):
        data, address = await sock.recvfrom(65535)
        return data, address, None
    await trio.lowlevel.wait_readable(sock)
    raw = _raw_socket(sock)
    try:
        data, ancillary, _, address = raw.recvmsg(65535, 1024)
    finally:
        raw.detach()
    packet_info = next(
        (
            (level, kind, value)
            for level, kind, value in ancillary
            if (level == socket.IPPROTO_IPV6 and kind == _IPV6_PKTINFO)
            or (level == socket.IPPROTO_IP and kind == _IP_PKTINFO)
        ),
        None,
    )
    return data, address, packet_info


async def _send_udp_response(
    sock: trio.socket.SocketType,
    address: tuple,
    event: access.AccessEvent,
    response_wire: bytes,
    packet_info: tuple[int, int, bytes] | None = None,
) -> None:
    try:
        if packet_info is not None and _SUPPORTS_PKTINFO:
            ancillary = [packet_info]
            async with _UDP_WRITE_LOCK:
                await trio.lowlevel.wait_writable(sock)
                raw = _raw_socket(sock)
                try:
                    raw.sendmsg([response_wire], ancillary, 0, address)
                finally:
                    raw.detach()
        else:
            await sock.sendto(response_wire, address)
        STATE.stats["udp_responses"] += 1
    except OSError as exc:
        logger.debug("could not send UDP response to %s: %s", address, exc)
    access.log("53u", access.source_ip(address), event)


async def _udp_reply(
    sock: trio.socket.SocketType,
    data: bytes,
    address: tuple,
    started: float,
    packet_info: tuple[int, int, bytes] | None = None,
) -> None:
    query = None
    result = None
    trace = []
    try:
        query = dns.message.from_wire(data)
    except dns.exception.FormError, ValueError:
        response_wire = formerr_wire(data)
    else:
        response, result = await handle_request(
            query,
            tcp=False,
            trace=trace,
            client_ip=access.source_ip(address),
        )
        response_wire = response.wire
    await _send_udp_response(
        sock,
        address,
        access.AccessEvent(query, started, result, trace),
        response_wire,
        packet_info,
    )


async def _udp_loop(sock: trio.socket.SocketType, nursery: trio.Nursery) -> None:
    while True:
        data, address, packet_info = await _recv_udp(sock)
        started = time.monotonic()
        STATE.stats["udp_queries"] += 1
        try:
            query = dns.message.from_wire(data)
        except dns.exception.FormError, ValueError:
            pass
        else:
            cached = _cached_response(query)
            if cached is not None:
                response, result = cached
                await _send_udp_response(
                    sock,
                    address,
                    access.AccessEvent(query, started, result, result.trace),
                    response.wire,
                    packet_info,
                )
                continue
        nursery.start_soon(_udp_reply, sock, data, address, started, packet_info)


async def _receive_exactly(stream: trio.abc.Stream, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = await stream.receive_some(count - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def _peer_address(stream: object) -> access.PeerAddress:
    current = stream
    while current is not None:
        if hasattr(current, "socket"):
            return current.socket.getpeername()
        current = getattr(current, "transport_stream", None) or getattr(
            current,
            "stream",
            None,
        )
    return None


async def _tcp_client(stream: trio.SocketStream, protocol: str = "53t") -> None:
    async with stream:
        while True:
            try:
                with trio.move_on_after(TCP_IDLE_TIMEOUT):
                    length = int.from_bytes(await _receive_exactly(stream, 2), "big")
                    if length == 0:
                        return
                    data = await _receive_exactly(stream, length)
            except EOFError, trio.TooSlowError:
                return
            started = time.monotonic()
            STATE.stats["tcp_queries"] += 1
            query = None
            result = None
            trace = []
            try:
                query = dns.message.from_wire(data)
            except dns.exception.FormError, ValueError:
                response_wire = formerr_wire(data)
            else:
                response, result = await handle_request(
                    query,
                    tcp=True,
                    trace=trace,
                    client_ip=access.source_ip(_peer_address(stream)),
                )
                response_wire = response.wire
            await stream.send_all(len(response_wire).to_bytes(2, "big") + response_wire)
            STATE.stats["tcp_responses"] += 1
            access.log(
                protocol,
                access.source_ip(_peer_address(stream)),
                access.AccessEvent(query, started, result, trace),
            )


def _ssl_context(tls_dir: str | None, *, https: bool = False) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(*tls.material(tls_dir))
    if https:
        context.set_alpn_protocols(["http/1.1"])
    return context


async def _reload_certificates(
    tls_dir: str,
    *configurations: doq.QuicConfiguration,
    https: bool,
) -> None:
    while True:
        await trio.sleep(CERT_RELOAD_INTERVAL)
        try:
            STATE.runtime.dot_ssl_context = _ssl_context(tls_dir, https=https)
            for configuration in configurations:
                configuration.load_cert_chain(*tls.material(tls_dir))
        except OSError as exc:
            logger.warning("could not reload certificates: %s", exc)


async def _dot_client(stream: trio.SocketStream) -> None:
    try:
        tls_stream = trio.SSLStream(
            stream,
            STATE.runtime.dot_ssl_context,
            server_side=True,
        )
        await tls_stream.do_handshake()
        await _tcp_client(tls_stream, protocol="DoT")
    except (
        ssl.SSLError,
        OSError,
        trio.BrokenResourceError,
        trio.ClosedResourceError,
    ) as exc:
        logger.debug("DoT client connection failed: %s", exc)


async def _https_client(stream: trio.SocketStream) -> None:
    try:
        tls_stream = trio.SSLStream(
            stream,
            STATE.runtime.dot_ssl_context,
            server_side=True,
        )
        await tls_stream.do_handshake()
        await doh.handle_connection(
            tls_stream,
            b"",
            peer=_peer_address(stream),
        )
    except (
        ssl.SSLError,
        OSError,
        trio.BrokenResourceError,
        trio.ClosedResourceError,
    ) as exc:
        logger.debug("HTTPS client connection failed: %s", exc)


class _PrefixedStream:
    def __init__(self, stream: trio.SocketStream, prefix: bytes) -> None:
        self.stream = stream
        self.prefix = bytearray(prefix)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def receive_some(self, max_bytes: int | None = None) -> bytes:
        if self.prefix:
            if max_bytes is None:
                max_bytes = len(self.prefix)
            data = bytes(self.prefix[:max_bytes])
            del self.prefix[:max_bytes]
            return data
        return await self.stream.receive_some(max_bytes)

    async def send_all(self, data: bytes) -> None:
        await self.stream.send_all(data)

    async def send_eof(self) -> None:
        await self.stream.send_eof()

    async def aclose(self) -> None:
        await self.stream.aclose()


async def _port_53_client(stream: trio.SocketStream) -> None:
    try:
        prefix = await _receive_exactly(stream, 5)
    except EOFError, trio.BrokenResourceError, trio.ClosedResourceError:
        return
    if prefix in {b"POST ", b"GET /"}:
        await doh.handle_connection(stream, prefix)
    else:
        await _tcp_client(_PrefixedStream(stream, prefix))


async def _udp_socket(host: str, port: int) -> trio.socket.SocketType:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = trio.socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if _SUPPORTS_PKTINFO:
            sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_RECVPKTINFO, 1)
    elif _SUPPORTS_PKTINFO:
        sock.setsockopt(socket.IPPROTO_IP, _IP_RECVPKTINFO, 1)
    await sock.bind((host, port))
    return sock


class BoundListeners(msgspec.Struct):
    """Sockets and listeners acquired during startup."""

    sockets: list = []
    tcp: list = []
    quic: list = []

    async def close(self) -> None:
        """Close every acquired listener."""
        for sock in self.sockets:
            sock.close()
        for _, listeners in self.tcp:
            for listener in listeners:
                await listener.aclose()
        for _, _, sock in self.quic:
            sock.close()


async def _bind_tcp(host: str, targets: list[tuple]) -> tuple[list, list]:
    bound = []
    errors = []
    for port, handler in targets:
        try:
            listeners = await trio.open_tcp_listeners(port, host=host)
        except OSError as exc:
            errors.append(f"{host}:{port}/tcp: {exc}")
        else:
            bound.append((handler, listeners))
    return bound, errors


async def _bind_udp(
    host: str,
    dns_port: int,
    quic_ports: list[int],
) -> tuple[list, list, list]:
    sockets = []
    quic = []
    errors = []
    try:
        sock = await _udp_socket(host, dns_port)
    except OSError as exc:
        errors.append(f"{host}:{dns_port}/udp: {exc}")
    else:
        sockets.append(sock)
    for port in quic_ports:
        sock = doq.listener_socket(host)
        try:
            await sock.bind((host, port))
        except OSError as exc:
            errors.append(f"{host}:{port}/udp: {exc}")
            sock.close()
        else:
            quic.append((host, port, sock))
    return sockets, quic, errors


async def _bind_listeners(
    dns_port: int,
    encrypted_port: int,
    https_port: int,
    *,
    https: bool,
) -> BoundListeners:
    bound = BoundListeners()
    errors = []
    for host in LISTEN_ADDRESSES:
        targets = [(dns_port, _port_53_client), (encrypted_port, _dot_client)]
        if https:
            targets.append((https_port, _https_client))
        tcp, tcp_errors = await _bind_tcp(host, targets)
        bound.tcp.extend(tcp)
        errors.extend(tcp_errors)
        quic_ports = [encrypted_port]
        if https:
            quic_ports.append(https_port)
        sockets, quic, udp_errors = await _bind_udp(host, dns_port, quic_ports)
        bound.sockets.extend(sockets)
        bound.quic.extend(quic)
        errors.extend(udp_errors)
    if errors:
        await bound.close()
        raise ListenError("could not bind listeners:\n" + "\n".join(errors))
    return bound


async def serve(
    tls_dir: str | None = None,
    *,
    https: bool = False,
    high_ports: bool = False,
) -> None:
    """Run all DNS listeners on all interfaces."""
    offset = 1000 if high_ports else 0
    dns_port = 53 + offset
    encrypted_port = 853 + offset
    https_port = 443 + offset
    await forward.prepare()
    bound = await _bind_listeners(
        dns_port,
        encrypted_port,
        https_port,
        https=https,
    )
    try:
        async with trio.open_nursery() as nursery:
            STATE.runtime.nursery = nursery
            STATE.runtime.dot_ssl_context = _ssl_context(tls_dir, https=https)
            configuration = doq.make_configuration(tls_dir)
            configurations = [configuration]
            if https:
                https_configuration = doq.make_configuration(tls_dir, https=True)
                configurations.append(https_configuration)
            if tls_dir:
                nursery.start_soon(
                    partial(
                        _reload_certificates,
                        tls_dir,
                        *configurations,
                        https=https,
                    ),
                )
            nursery.start_soon(maintenance.run)
            nursery.start_soon(adblock.run)
            nursery.start_soon(forward.run)
            for handler, listeners in bound.tcp:
                nursery.start_soon(trio.serve_listeners, handler, listeners)
            for sock in bound.sockets:
                nursery.start_soon(_udp_loop, sock, nursery)
            for host, port, sock in bound.quic:
                selected = (
                    configuration if port == encrypted_port else https_configuration
                )
                nursery.start_soon(doq.serve_listener, host, selected, sock)
            systemd.notify_ready()
            await trio.sleep_forever()
    finally:
        await transport.close_encrypted_sessions()
        await bound.close()
