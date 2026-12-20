from __future__ import annotations

import asyncio
import base64
import ssl
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import dns.asyncquery
import dns.flags
import dns.message
import dns.name
import dns.quic
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
import trio
from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived as H3DataReceived
from aioquic.h3.events import HeadersReceived as H3HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

from namerite import _sessions, forward, probes, resolver, server, transport
from namerite.model import (
    EndpointKey,
    QueryKey,
    ResolutionTimeoutError,
    UpstreamError,
)
from namerite.state import STATE
from tests.support import (
    PORT_OVERRIDES,
    LocalAuthoritative,
    resolution_context,
    runtime,
    start_service,
    use_udp_only,
)
from tests.test_resolver import prepare


def test_timeout_defaults():
    assert transport.QUERY_TIMEOUT == 0.5
    assert transport.TCP_TIMEOUT == 1.5
    assert probes.ENCRYPTED_TIMEOUT == 1.5
    assert _sessions.CONNECT_TIMEOUT == 1.5
    assert transport.RACE_DELAY == 0.1
    assert not hasattr(resolver, "RESOLUTION_TIMEOUT")
    assert resolver.CLIENT_TIMEOUT == 10.0
    assert forward.FORWARD_TIMEOUT == 4.0


async def http_exchange(port, requests, *, eof=False):
    stream = await trio.open_tcp_stream("127.0.0.1", port)
    async with stream:
        await stream.send_all(requests)
        if eof:
            await stream.send_eof()
        data = bytearray()
        while True:
            chunk = await stream.receive_some(65535)
            if not chunk:
                break
            data.extend(chunk)
    return bytes(data)


def post_wire(query, *, close=True):
    wire = query.to_wire()
    connection = "Connection: close\r\n" if close else ""
    return (
        "POST /any-path HTTP/1.1\r\nHost: localhost\r\n"
        "Content-Type: application/dns-message\r\n"
        f"Content-Length: {len(wire)}\r\n{connection}\r\n"
    ).encode() + wire


class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.status = None
        self.body = bytearray()
        self.done = asyncio.Event()

    def quic_event_received(self, event):
        for http_event in self.http.handle_event(event):
            if isinstance(http_event, H3HeadersReceived):
                self.status = int(dict(http_event.headers)[b":status"])
                if http_event.stream_ended:
                    self.done.set()
            elif isinstance(http_event, H3DataReceived):
                self.body.extend(http_event.data)
                if http_event.stream_ended:
                    self.done.set()

    async def get(self, path):
        stream_id = self._quic.get_next_available_stream_id()
        self.http.send_headers(
            stream_id,
            [
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", path.encode()),
            ],
            end_stream=True,
        )
        await asyncio.wait_for(self.done.wait(), timeout=2)
        return self.status, bytes(self.body)


async def h3_get(port, path):
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        verify_mode=False,
    )
    async with connect(
        "127.0.0.1",
        port,
        configuration=configuration,
        create_protocol=H3Client,
    ) as client:
        return await client.get(path)


@pytest.mark.trio
async def test_udp_tcp_dot_and_doh_listeners():
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        service = await start_service(nursery, high_ports=True)
        query = dns.message.make_query("example.test", "A")
        udp = await dns.asyncquery.udp(query, "127.0.0.1", port=service.port, timeout=2)
        tcp = await dns.asyncquery.tcp(query, "127.0.0.1", port=service.port, timeout=2)
        dot = await dns.asyncquery.tls(
            query,
            "127.0.0.1",
            port=service.encrypted_port,
            timeout=2,
            server_hostname=None,
            verify=False,
        )
        for response in (udp, tcp, dot):
            assert response.rcode() == dns.rcode.NOERROR
            assert response.answer[0][0].address == "192.0.2.123"
        bad = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
        data = await http_exchange(service.port, bad + post_wire(query))
        assert data.startswith(b"HTTP/1.1 400 Bad Request")
        assert b"HTTP/1.1 200 OK" in data
        data = await http_exchange(
            service.port,
            post_wire(query, close=False) + post_wire(query, close=False),
            eof=True,
        )
        assert data.count(b"HTTP/1.1 200 OK") == 2
        sock = trio.socket.socket(trio.socket.AF_INET, trio.socket.SOCK_DGRAM)
        await sock.sendto(b"\x01", ("127.0.0.1", service.port))
        wire = await sock.recv(2048)
        assert dns.message.from_wire(wire).rcode() == dns.rcode.FORMERR
        sock.close()


@pytest.mark.trio
async def test_doq_listener_and_encrypted_outbound_exchanges():
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        service = await start_service(nursery)
        query = dns.message.make_query("example.test", "A")
        sock = trio.socket.socket(trio.socket.AF_INET, trio.socket.SOCK_DGRAM)
        await sock.sendto(b"short", ("127.0.0.1", service.encrypted_port))
        await trio.testing.wait_all_tasks_blocked()
        sock.close()
        manager = dns.quic.TrioQuicManager(nursery, verify_mode=False, server_name=None)
        connection = manager.connect("127.0.0.1", service.encrypted_port)
        response = await dns.asyncquery.quic(
            query,
            "127.0.0.1",
            port=service.encrypted_port,
            connection=connection,
            timeout=2,
            verify=False,
        )
        assert response.rcode() == dns.rcode.NOERROR
        await manager.__aexit__(None, None, None)
        PORT_OVERRIDES[853] = service.encrypted_port
        PORT_OVERRIDES[853] = service.encrypted_port
        context = resolution_context()
        dot = await transport._dot_exchange(
            QueryKey.make("example.test", "A"), "127.0.0.1", context
        )
        doq = await transport._doq_exchange(
            QueryKey.make("example.test", "A"), "127.0.0.1", context
        )
        assert dot.rcode() == dns.rcode.NOERROR
        assert doq.rcode() == dns.rcode.NOERROR
        assert transport._doq_connection("127.0.0.1") is not None
        assert STATE.probe_states[EndpointKey("127.0.0.1", "dot")].status == "success"
        assert (
            STATE.probe_states[EndpointKey("127.0.0.1", "doq")].session == "established"
        )


@pytest.mark.trio
async def test_udp_tcp_truncation_and_edns_fallbacks():
    calls = 0

    async def truncated(query):
        nonlocal calls
        calls += 1
        response = dns.message.make_response(query)
        if calls == 1:
            response.flags |= dns.flags.TC
        else:
            response.answer.append(
                dns.rrset.from_text(
                    query.question[0].name, 60, "IN", "A", "192.0.2.123"
                )
            )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(truncated).start(nursery)
        PORT_OVERRIDES[53] = authority.port
        use_udp_only()
        context = resolution_context()
        response = await transport._exchange(
            QueryKey.make("example.test", "A"), "127.0.0.1", context, use_edns=True
        )
        assert response.answer
        assert calls == 2
        assert STATE.stats["tcp_fallbacks"] == 1
        calls = 0

        async def formerr(query):
            nonlocal calls
            calls += 1
            response = dns.message.make_response(query)
            if calls == 1:
                response.set_rcode(dns.rcode.FORMERR)
            return response

        authority.handler = formerr
        response, address, protocol = await transport.query_authoritative(
            QueryKey.make("fallback.test", "A"),
            ["127.0.0.1"],
            context,
            target=transport.AuthorityTarget(dns.name.root),
        )
        assert address == "127.0.0.1"
        assert protocol == "udp"
        assert STATE.stats["edns_fallbacks"] == 1


@pytest.mark.trio
async def test_udp_ignores_malformed_and_mismatched_datagrams():
    async def handler(query):
        mismatch = dns.message.make_response(query)
        mismatch.id ^= 1
        return [b"not-dns", mismatch, dns.message.make_response(query)]

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        PORT_OVERRIDES[53] = authority.port
        context = resolution_context()
        response = await transport._udp_exchange(
            dns.message.make_query("example.test", "A"), "127.0.0.1", context
        )
        assert response.rcode() == dns.rcode.NOERROR
        assert STATE.stats["malformed_upstream_datagrams"] == 1
        assert STATE.stats["mismatched_upstream_datagrams"] == 1


@pytest.mark.trio
async def test_query_failures_and_health_tracking():
    async with runtime() as nursery:
        authority = await LocalAuthoritative(lambda _: None).start(nursery)
        PORT_OVERRIDES[53] = authority.port
        transport.QUERY_TIMEOUT = 0.02
        resolver.CLIENT_TIMEOUT = 0.05
        use_udp_only()
        with pytest.raises(ResolutionTimeoutError):
            await transport.query_authoritative(
                QueryKey.make("example.test", "A"),
                ["127.0.0.1"],
                resolution_context(timeout=0.1),
            )
        with pytest.raises(UpstreamError, match="no nameserver"):
            await transport.query_authoritative(
                QueryKey.make("example.test", "A"), [], resolution_context()
            )
        transport.note_bad_response("192.0.2.1", "bad referral")
        assert (
            STATE.endpoints[EndpointKey("192.0.2.1", "udp")].last_error
            == "bad referral"
        )
        transport._record_response("192.0.2.1", "udp", 0.02, dns.rcode.NOERROR)
        transport._record_response("192.0.2.1", "udp", 0.04, dns.rcode.SERVFAIL)
        health = STATE.endpoints[EndpointKey("192.0.2.1", "udp")]
        assert health.successes == 2
        assert health.last_error == "SERVFAIL"
        transport._record_failure("192.0.2.1", "dot", "offline", timed_out=True)
        assert STATE.probe_states[EndpointKey("192.0.2.1", "dot")].status == "timeout"
        assert health.rtt > 0
        endpoints = transport._ranked_endpoints(
            ["192.0.2.1", "192.0.2.2"], {"192.0.2.2"}
        )
        assert [endpoint.address for endpoint in endpoints] == ["192.0.2.1"]


class ChunkStream:
    def __init__(self, chunks):
        self.chunks = list(chunks)

    async def receive_some(self, count=None):
        return self.chunks.pop(0) if self.chunks else b""


@pytest.mark.trio
async def test_receive_exactly_and_http_detection(monkeypatch):
    stream = ChunkStream([b"a", b"bc"])
    assert await transport._receive_exactly(stream, 3) == b"abc"
    with pytest.raises(EOFError):
        await transport._receive_exactly(ChunkStream([b"a"]), 2)

    class PeerStream(ChunkStream):
        def __init__(self, prefix):
            super().__init__([prefix])
            self.socket = SimpleNamespace(getpeername=lambda: ("203.0.113.1", 1234))

    handler = AsyncMock()
    monkeypatch.setattr(server.doh, "handle_connection", handler)
    for prefix in (b"GET /", b"POST "):
        await server._port_53_client(PeerStream(prefix))
        assert handler.await_args.args[1] == prefix
        handler.reset_mock()
    peer = PeerStream(b"GET /")
    assert server._peer_address(peer) == ("203.0.113.1", 1234)
    assert server._peer_address(SimpleNamespace(transport_stream=peer)) == (
        "203.0.113.1",
        1234,
    )


@pytest.mark.trio
async def test_https_h1_and_h3_listeners():
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        service = await start_service(nursery, https=True, high_ports=True)
        query = dns.message.make_query("example.test", "A")
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(["http/1.1"])
        raw = await trio.open_tcp_stream("127.0.0.1", service.https_port)
        stream = trio.SSLStream(raw, context, server_hostname="localhost")
        async with stream:
            await stream.do_handshake()
            assert stream.selected_alpn_protocol() == "http/1.1"
            await stream.send_all(post_wire(query))
            data = await stream.receive_some(65535)
        assert data.startswith(b"HTTP/1.1 200 OK")
        dot = await dns.asyncquery.tls(
            query,
            "127.0.0.1",
            port=service.encrypted_port,
            timeout=2,
            server_hostname=None,
            verify=False,
        )
        assert dot.rcode() == dns.rcode.NOERROR

        encoded = base64.urlsafe_b64encode(query.to_wire()).rstrip(b"=").decode()
        status, body = await trio.to_thread.run_sync(
            lambda: asyncio.run(h3_get(service.https_port, f"/?dns={encoded}"))
        )
        assert status == 200
        assert dns.message.from_wire(body).rcode() == dns.rcode.NOERROR
