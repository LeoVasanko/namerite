"""DNS-over-QUIC listener and stream handling."""

from __future__ import annotations

import logging
import socket
import time
from typing import TYPE_CHECKING

import dns.exception
import dns.message
import msgspec
import trio
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived as H3DataReceived
from aioquic.h3.events import HeadersReceived as H3HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import (
    ConnectionTerminated,
    ProtocolNegotiated,
    StreamDataReceived,
    StreamReset,
)
from aioquic.quic.packet import QuicPacketType, pull_quic_header

from . import access, doh, server, tls
from .state import STATE

if TYPE_CHECKING:
    from .model import ResolutionResult, UpstreamStep

logger = logging.getLogger(__name__)

DNS_TCP_LENGTH_BYTES = 2
QUIC_INITIAL_MIN_SIZE = 1200


class PeerKey(msgspec.Struct, frozen=True, cache_hash=True):
    """DoQ listener and peer address key."""

    host: str
    address: access.PeerAddress


class H3Request(msgspec.Struct):
    """HTTP/3 request state."""

    method: str
    path: str
    headers: dict[str, str]
    started: float
    body: bytes = b""


class Peer(msgspec.Struct):
    """QUIC peer stream state."""

    connection: QuicConnection
    streams: dict[int, bytearray] = {}
    started: dict[int, float] = {}
    http: H3Connection | None = None
    requests: dict[int, H3Request] = {}


async def _send_datagrams(sock: trio.socket.SocketType, peer: Peer) -> None:
    for datagram, address in peer.connection.datagrams_to_send(time.time()):
        await sock.sendto(datagram, address)


async def _query_frame(
    frame: bytes,
    client_ip: str | None = None,
) -> tuple[
    dns.message.Message | None,
    bytes,
    ResolutionResult | None,
    list[UpstreamStep],
]:
    query = None
    result = None
    trace = []
    try:
        query = dns.message.from_wire(frame)
    except dns.exception.FormError, ValueError:
        response_wire = server.formerr_wire(frame)
    else:
        response, result = await server.handle_request(
            query,
            tcp=True,
            trace=trace,
            client_ip=client_ip,
        )
        response_wire = response.wire
    return query, response_wire, result, trace


async def _handle_stream_data(
    key: PeerKey,
    peer: Peer,
    event: StreamDataReceived,
) -> None:
    started = peer.started.setdefault(event.stream_id, time.monotonic())
    buffer = peer.streams.setdefault(event.stream_id, bytearray())
    buffer.extend(event.data)
    while len(buffer) >= DNS_TCP_LENGTH_BYTES:
        size = int.from_bytes(buffer[:DNS_TCP_LENGTH_BYTES], "big")
        frame_size = size + DNS_TCP_LENGTH_BYTES
        if len(buffer) < frame_size:
            break
        frame = bytes(buffer[DNS_TCP_LENGTH_BYTES:frame_size])
        del buffer[:frame_size]
        query, response_wire, result, trace = await _query_frame(
            frame,
            access.source_ip(key.address),
        )
        peer.connection.send_stream_data(
            event.stream_id,
            len(response_wire).to_bytes(DNS_TCP_LENGTH_BYTES, "big") + response_wire,
            end_stream=True,
        )
        access.log(
            "DoQ",
            access.source_ip(key.address),
            access.AccessEvent(query, started, result, trace),
        )
        peer.streams.pop(event.stream_id, None)
        peer.started.pop(event.stream_id, None)
    if event.end_stream and event.stream_id in peer.streams:
        if buffer:
            logger.debug("discarding incomplete DoQ query stream %d", event.stream_id)
        peer.streams.pop(event.stream_id, None)
        peer.started.pop(event.stream_id, None)


class H3Response(msgspec.Struct):
    """HTTP/3 response and its access-log data."""

    status: int
    started: float
    query: dns.message.Message | None = None
    result: ResolutionResult | None = None
    trace: tuple[UpstreamStep, ...] = ()
    body: bytes = b""


async def _send_http_response(
    key: PeerKey,
    peer: Peer,
    stream_id: int,
    response: H3Response,
) -> None:
    headers = [
        (b":status", str(response.status).encode()),
        (b"content-length", str(len(response.body)).encode()),
        (b"cache-control", b"no-store"),
    ]
    if response.body:
        headers.append((b"content-type", b"application/dns-message"))
    peer.http.send_headers(stream_id, headers, end_stream=not response.body)
    if response.body:
        peer.http.send_data(stream_id, response.body, end_stream=True)
    access.log(
        "DoH3",
        access.source_ip(key.address),
        access.AccessEvent(
            response.query,
            response.started,
            response.result,
            response.trace,
            http_status=response.status,
        ),
    )
    peer.requests.pop(stream_id, None)


async def _resolve_http(
    key: PeerKey,
    peer: Peer,
    stream_id: int,
    request: H3Request,
) -> None:
    try:
        wire = doh.Reader.parse_query(
            request.method,
            request.path,
            request.headers,
            request.body,
        )
        query = dns.message.from_wire(wire)
    except doh.BadRequestError, dns.exception.FormError, ValueError:
        await _send_http_response(
            key,
            peer,
            stream_id,
            H3Response(400, request.started),
        )
        return
    trace = []
    response, result = await server.handle_request(
        query,
        tcp=True,
        trace=trace,
        client_ip=access.source_ip(key.address),
    )
    await _send_http_response(
        key,
        peer,
        stream_id,
        H3Response(
            200,
            request.started,
            query,
            result,
            tuple(trace),
            response.wire,
        ),
    )


async def _handle_http_event(key: PeerKey, peer: Peer, event: object) -> None:
    stream_id = event.stream_id
    if isinstance(event, H3HeadersReceived):
        request = peer.requests.get(stream_id)
        if event.is_trailers:
            if event.stream_ended and request is not None:
                await _resolve_http(key, peer, stream_id, request)
            return
        try:
            raw_headers = dict(event.headers)
            request = H3Request(
                raw_headers.pop(b":method").decode(),
                raw_headers.pop(b":path").decode(),
                {name.decode(): value.decode() for name, value in raw_headers.items()},
                time.monotonic(),
            )
        except KeyError, UnicodeDecodeError:
            await _send_http_response(
                key,
                peer,
                stream_id,
                H3Response(400, time.monotonic()),
            )
            return
        peer.requests[stream_id] = request
        if event.stream_ended:
            await _resolve_http(key, peer, stream_id, request)
    elif isinstance(event, H3DataReceived):
        request = peer.requests.get(stream_id)
        if request is None:
            return
        request.body += event.data
        if len(request.body) > doh.MAX_BODY:
            await _send_http_response(
                key,
                peer,
                stream_id,
                H3Response(400, request.started),
            )
        elif event.stream_ended:
            await _resolve_http(key, peer, stream_id, request)


async def _handle_events(key: PeerKey, peer: Peer) -> None:
    while True:
        event = peer.connection.next_event()
        if event is None:
            return
        if isinstance(event, ProtocolNegotiated):
            if event.alpn_protocol == "h3":
                peer.http = H3Connection(peer.connection)
            continue
        if isinstance(event, ConnectionTerminated):
            STATE.doq_connections.pop(key, None)
            return
        if isinstance(event, StreamReset):
            peer.streams.pop(event.stream_id, None)
            peer.started.pop(event.stream_id, None)
            peer.requests.pop(event.stream_id, None)
        if peer.http is not None:
            for http_event in peer.http.handle_event(event):
                await _handle_http_event(key, peer, http_event)
        elif isinstance(event, StreamDataReceived):
            await _handle_stream_data(key, peer, event)


def listener_socket(host: str) -> trio.socket.SocketType:
    """Create a QUIC UDP socket for an address family."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = trio.socket.socket(family, socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    return sock


def _accept_datagram(
    configuration: QuicConfiguration,
    key: PeerKey,
    data: bytes,
) -> Peer | None:
    if len(data) < QUIC_INITIAL_MIN_SIZE:
        return None
    try:
        header = pull_quic_header(Buffer(data=data))
    except ValueError, TypeError:
        return None
    if header.packet_type != QuicPacketType.INITIAL:
        return None
    peer = Peer(
        QuicConnection(
            configuration=configuration,
            original_destination_connection_id=header.destination_cid,
        ),
    )
    STATE.doq_connections[key] = peer
    return peer


async def _expire_connections(host: str, sock: trio.socket.SocketType) -> float:
    now = time.time()
    interval = 1.0
    for key, peer in list(STATE.doq_connections.items()):
        if key.host != host:
            continue
        expiration = peer.connection.get_timer()
        if expiration is not None:
            if expiration <= now:
                peer.connection.handle_timer(now)
                await _send_datagrams(sock, peer)
            interval = min(interval, max(0.001, expiration - now))
    return interval


async def _close_listener(host: str, sock: trio.socket.SocketType) -> None:
    for key, peer in list(STATE.doq_connections.items()):
        if key.host != host:
            continue
        peer.connection.close()
        await _send_datagrams(sock, peer)
        STATE.doq_connections.pop(key, None)
    sock.close()


def make_configuration(
    tls_dir: str | None,
    *,
    https: bool = False,
) -> QuicConfiguration:
    """Build the shared QUIC listener configuration."""
    protocols = ["h3"] if https else ["doq", "doq-i03"]
    configuration = QuicConfiguration(alpn_protocols=protocols, is_client=False)
    configuration.load_cert_chain(*tls.material(tls_dir))
    return configuration


async def serve_listener(
    host: str,
    configuration: QuicConfiguration,
    sock: trio.socket.SocketType,
) -> None:
    """Serve DoQ clients on one address."""
    try:
        while True:
            interval = await _expire_connections(host, sock)
            try:
                with trio.fail_after(interval):
                    data, address = await sock.recvfrom(2048)
            except trio.TooSlowError:
                continue
            key = PeerKey(host, address)
            peer = STATE.doq_connections.get(key)
            if peer is None:
                peer = _accept_datagram(configuration, key, data)
                if peer is None:
                    continue
            peer.connection.receive_datagram(data, address, time.time())
            await _handle_events(key, peer)
            await _send_datagrams(sock, peer)
    finally:
        await _close_listener(host, sock)
