from __future__ import annotations

import base64
import runpy
import socket
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import namerite.__main__
import pytest
import trio
from namerite import __version__
from aioquic.quic.events import StreamDataReceived

from namerite import (
    access,
    cache,
    __main__ as cli,
    dnssec,
    doh,
    doq,
    maintenance,
    proofs,
    resolver,
    server,
    transport,
    wire,
)
from namerite.cache import CachePolicy
from namerite.model import (
    EndpointKey,
    FlightKey,
    Inflight,
    NegativeEntry,
    ProbeState,
    QueryKey,
    ResolutionError,
    ResolutionLimitError,
    ResolutionOptions,
    ResolutionResult,
    ResolutionTimeoutError,
    UnexpectedResolutionError,
    UpstreamStep,
    ZoneSecurity,
)
from namerite.state import STATE
from tests.support import (
    PORT_OVERRIDES,
    LocalAuthoritative,
    delegation,
    free_port,
    resolution_context,
    rrset,
    runtime,
    soa,
    use_udp_only,
)
from tests.test_doh import MemoryStream
from tests.test_dnssec_proofs import (
    make_key,
    negative_message,
    nsec3,
    security_for,
    signed,
)
from tests.test_resolver import prepare


def test_entrypoint_source():
    assert namerite.__main__.main is cli.main
    assert access.source_ip(("203.0.113.1", 5300)) == "203.0.113.1"


def test_cache_remaining_transitions():
    key = QueryKey.make("example.test", "A")
    authority = soa("example.test.")
    nx = cache.store_nxdomain(key.name, key.rdtype, authority, "internal")
    nodata = cache.store_nodata(key, authority, "internal")
    entry = rrset(key.name, "A", "192.0.2.1")
    cache.store_rrset(entry, "internal")
    assert not nx.usable
    assert not nodata.usable
    cache.store_nxdomain(key.name, key.rdtype, authority, "client")
    cache.store_nodata(key, authority, "client")
    assert (
        cache.store_nxdomain(key.name, key.rdtype, authority, "internal").last_used > 0
    )
    assert cache.store_nodata(key, authority, "internal").last_used > 0
    assert (
        cache.store_nxdomain(
            key.name, key.rdtype, soa("example.test.", minimum=0), "client"
        )
        is None
    )
    assert cache.store_nodata(key, soa("example.test.", minimum=0), "client") is None
    old = rrset(key.name, "A", "192.0.2.2")
    old.expires_at = time.monotonic() - cache.MAX_STALE_AGE - 1
    STATE.answers[key] = old
    assert cache.get_rrset(key, CachePolicy(allow_stale=True, purpose="client")) is None
    dname = rrset("example.test", "DNAME", "example.net.")
    dname.validation = "secure"
    dname.dnssec_not_after = 123.0
    _, synthetic = cache.synthesize_cname(
        dns.name.from_text("www.example.test."), dname
    )
    assert synthetic.validation == "secure"
    assert synthetic.dnssec_not_after == 123.0
    STATE.answers.clear()
    STATE.nxdomain.clear()
    STATE.nodata.clear()
    STATE.answers[QueryKey.make(key.name, "CNAME")] = rrset(
        key.name, "CNAME", "target.test."
    )
    cache.MAX_ALIASES = 0
    assert (
        cache.cached_chain(key, CachePolicy(allow_stale=False, purpose="client"))
        is None
    )
    assert cache.mark_delegation_unusable("absent.test") is None


def test_cli_defaults_nested_errors_and_main_guard(monkeypatch, capsys):
    monkeypatch.setattr(cli.server, "serve", AsyncMock())
    assert cli.main([]) == 0
    nested = ExceptionGroup(
        "outer",
        [ExceptionGroup("inner", [ValueError("inner")]), ResolutionError("nested")],
    )
    assert isinstance(cli._find_resolution_error(nested), ResolutionError)
    assert (
        cli._find_resolution_error(ExceptionGroup("other", [ValueError("other")]))
        is None
    )
    assert cli._contains_keyboard_interrupt(
        BaseExceptionGroup(
            "outer", [BaseExceptionGroup("inner", [KeyboardInterrupt()])]
        )
    )
    assert not cli._contains_keyboard_interrupt(
        ExceptionGroup("other", [ValueError("other")])
    )

    def fail_group():
        raise ExceptionGroup("bad", [RuntimeError("bad")])

    monkeypatch.setattr(cli.trio, "run", lambda *_: fail_group())
    with pytest.raises(ExceptionGroup):
        cli.main(["resolve", "example.test", "A"])

    class BaseFailure(BaseException):
        pass

    def fail_base_group():
        raise BaseExceptionGroup("bad", [BaseFailure()])

    monkeypatch.setattr(cli.trio, "run", lambda *_: fail_base_group())
    with pytest.raises(BaseExceptionGroup):
        cli.main(["resolve", "example.test", "A"])

    def fail_resolution():
        raise ResolutionError("direct")

    monkeypatch.setattr(cli.trio, "run", lambda *_: fail_resolution())
    assert cli.main(["resolve", "example.test", "A"]) == 2

    def interrupt():
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.trio, "run", lambda *_: interrupt())
    assert cli.main(["resolve", "example.test", "A"]) == 130
    monkeypatch.setattr(sys, "argv", ["namerite", "--version"])
    with pytest.raises(SystemExit):
        runpy.run_module("namerite.__main__", run_name="__main__")
    assert __version__ in capsys.readouterr().out


@pytest.mark.trio
async def test_cli_serve_wrapper(monkeypatch):
    monkeypatch.setattr(cli.server, "serve", AsyncMock())
    assert await cli._serve(cli._parser().parse_args(["serve"])) == 0


def test_proof_bitmap_and_fallbacks():
    exact = rrset("www.example.test", "NSEC", "z.example.test. TXT RRSIG NSEC")
    assert not proofs.type_in_bitmap(exact.records[0], 65535)
    zone = dns.name.from_text("example.test.")
    qname = dns.name.from_text("www.example.test.")
    assert proofs.nsec_closest(qname, zone, []) == (zone, qname)
    assert proofs.nsec3_closest(qname, zone, []) == (zone, qname)
    other = rrset("a.other.test", "NSEC", "z.other.test. A RRSIG NSEC")
    assert not proofs.nxdomain_proved(qname, zone, [other])
    hashed = dns.dnssec.nsec3_hash(qname, b"", 0, 1)
    opt_out = nsec3(b"\x00" * 20, b"\xff" * 20, flags=1, types="A RRSIG NSEC3")
    assert proofs.nodata_proved(qname, dns.rdatatype.DS, zone, [opt_out])
    assert not proofs.wildcard_no_closer_proved(
        qname, dns.name.from_text("*.example.test."), zone, []
    )


def test_wire_nsec_filter_and_edns_error():
    key = QueryKey.make("example.test", "A")
    nsec = rrset(key.name, "NSEC", "z.example.test. A RRSIG NSEC")
    result = ResolutionResult(key, dns.rcode.NOERROR, authority=(nsec,))
    query = dns.message.make_query(key.name, key.rdtype)
    assert not wire.build_response(query, result, tcp=False).authority
    query = dns.message.make_query(key.name, key.rdtype, use_edns=True, payload=1232)
    response = wire.error_response(query, dns.rcode.SERVFAIL)
    assert response.opt is not None
    assert response.payload == 1232


@pytest.mark.trio
async def test_doh_framing_limits_and_close_paths():
    with pytest.raises(doh.CorruptStreamError, match="headers too large"):
        await doh.Reader(
            MemoryStream(),
            b"GET / HTTP/1.1\r\n" + b"x" * doh.MAX_HEAD + b"\r\n\r\n",
            ("192.0.2.1", 1),
        ).request()
    with pytest.raises(doh.CorruptStreamError, match="line too long"):
        await doh.Reader(
            MemoryStream(),
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            + b"x" * doh.MAX_LINE
            + b"\r\n",
            ("192.0.2.1", 1),
        ).request()
    assert await doh.Reader(MemoryStream(), b"", ("192.0.2.1", 1)).request() is None
    wire = dns.message.make_query("example.test", "A").to_wire()
    request = (
        b"POST / HTTP/1.0\r\nContent-Type: application/dns-message\r\n"
        + f"Content-Length: {len(wire)}\r\n\r\n".encode()
        + wire
    )
    parsed = await doh.Reader(MemoryStream(), request, ("192.0.2.1", 1)).request()
    assert parsed.close
    encoded = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
    parsed = await doh.Reader(
        MemoryStream(),
        f"GET /?dns={encoded} HTTP/1.1\r\nConnection: close\r\n\r\n".encode(),
        ("192.0.2.1", 1),
    ).request()
    assert parsed.close


@pytest.mark.trio
async def test_doh_connection_close_and_disconnect():
    key = QueryKey.make("example.test", "A")
    STATE.answers[key] = rrset(key.name, "A", "192.0.2.1")
    query = dns.message.make_query(key.name, key.rdtype)
    query.flags = 0
    body = query.to_wire()
    prefix = (
        b"POST / HTTP/1.1\r\nContent-Type: application/dns-message\r\n"
        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        + body
    )

    class PeerStream(MemoryStream):
        def __init__(self, chunks):
            super().__init__(chunks)
            self.socket = SimpleNamespace(getpeername=lambda: ("127.0.0.1", 1234))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            await self.aclose()

    stream = PeerStream([])
    await doh.handle_connection(stream, prefix)
    assert bytes(stream.sent).startswith(b"HTTP/1.1 200 OK")
    assert stream.closed
    bad = PeerStream([])
    await doh.handle_connection(bad, b"GET / HTTP/1.1\r\nBroken\r\n\r\n")
    assert bad.closed


@pytest.mark.trio
async def test_doq_acceptance_timers_and_fragmented_streams(monkeypatch):
    configuration = object()
    key = doq.PeerKey("127.0.0.1", ("127.0.0.1", 1234))
    assert doq._accept_datagram(configuration, key, b"") is None
    assert doq._accept_datagram(configuration, key, b"not-quic" * 200) is None
    monkeypatch.setattr(
        doq,
        "pull_quic_header",
        lambda *_: SimpleNamespace(packet_type=doq.QuicPacketType.HANDSHAKE),
    )
    assert doq._accept_datagram(configuration, key, b"x" * 1200) is None
    sock = doq.listener_socket("::1")
    assert sock.family == socket.AF_INET6
    sock.close()

    class Connection:
        def __init__(self, events=()):
            self.events = list(events)
            self.sent = []
            self.closed = False

        def next_event(self):
            return self.events.pop(0) if self.events else None

        def send_stream_data(self, *args, **kwargs):
            self.sent.append((args, kwargs))

        def get_timer(self):
            return time.time() - 1

        def handle_timer(self, now):
            self.handled = now

        def datagrams_to_send(self, _):
            return []

        def close(self):
            self.closed = True

    connection = Connection()
    peer = doq.Peer(connection)
    STATE.doq_connections[key] = peer
    STATE.doq_connections[doq.PeerKey("other", key.address)] = doq.Peer(Connection())
    assert await doq._expire_connections(key.host, None) == 0.001
    assert connection.handled is not None

    class Sock:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    sock = Sock()
    await doq._close_listener(key.host, sock)
    assert connection.closed and sock.closed
    connection = Connection()
    peer = doq.Peer(connection)
    first = StreamDataReceived(data=b"\x00", stream_id=0, end_stream=False)
    second = StreamDataReceived(data=b"\x01\x01", stream_id=0, end_stream=True)
    await doq._handle_stream_data(key, peer, first)
    await doq._handle_stream_data(key, peer, second)
    assert connection.sent
    peer.streams[0] = bytearray()
    await doq._handle_stream_data(
        key, peer, StreamDataReceived(data=b"", stream_id=0, end_stream=True)
    )
    assert not peer.streams


@pytest.mark.trio
async def test_server_prefix_udp_and_ipv6_edges():
    class Stream(MemoryStream):
        def __init__(self, chunks):
            super().__init__(chunks)
            self.socket = SimpleNamespace(getpeername=lambda: ("127.0.0.1", 1234))

    inner = Stream([b"rest"])
    stream = server._PrefixedStream(inner, b"abc")
    assert await stream.receive_some(1) == b"a"
    assert await stream.receive_some() == b"bc"
    assert await stream.receive_some() == b"rest"
    await stream.send_all(b"out")
    await stream.send_eof()
    await stream.aclose()
    assert inner.sent == b"out" and inner.closed
    STATE.runtime.dot_ssl_context = server._ssl_context(None)
    await server._dot_client(Stream([]))
    await server._https_client(Stream([]))
    await server._port_53_client(Stream([]))
    await server._dot_client(Stream([b"GET"]))

    class FailingSocket:
        async def sendto(self, data, address):
            raise OSError("closed")

    await server._udp_reply(
        FailingSocket(), b"\x01", ("127.0.0.1", 1234), time.monotonic()
    )
    sock = await server._udp_socket("::1", free_port())
    assert sock.family == socket.AF_INET6
    sock.close()


@pytest.mark.trio
async def test_transport_ranking_timeout_and_rcode_failure():
    address = "192.0.2.1"
    for endpoint in STATE.endpoints.values():
        endpoint.backoff_until = time.monotonic() + 60
    assert transport._ranked_endpoints([address], set())
    transport._record_response(address, "dot", 0.01, dns.rcode.NOERROR)
    assert STATE.probe_states[EndpointKey(address, "dot")].status == "success"
    async with runtime() as nursery:
        authority = await LocalAuthoritative(lambda _: None).start(nursery)
        PORT_OVERRIDES[53] = authority.port
        transport.QUERY_TIMEOUT = 1.0
        use_udp_only()
        context = resolution_context(timeout=0.05)
        with pytest.raises(ExceptionGroup) as timeout_group:
            await transport.query_authoritative(
                QueryKey.make("example.test", "A"), ["127.0.0.1"], context
            )
        assert any(
            isinstance(error, ResolutionTimeoutError)
            for error in timeout_group.value.exceptions
        )

        async def refused(query):
            response = dns.message.make_response(query)
            response.set_rcode(dns.rcode.REFUSED)
            return response

        authority.handler = refused
        with pytest.raises(Exception, match="REFUSED"):
            await transport.query_authoritative(
                QueryKey.make("example.test", "A"), ["127.0.0.1"], resolution_context()
            )


@pytest.mark.trio
async def test_resolver_stale_and_failure_paths(monkeypatch):
    key = QueryKey.make("stale.test", "A")
    context = resolution_context()
    entry = rrset(key.name, "A", "192.0.2.1")
    entry.expires_at = time.monotonic() - 1
    STATE.answers[key] = entry
    monkeypatch.setattr(
        resolver, "_resolve", AsyncMock(side_effect=ResolutionError("offline"))
    )
    flight = Inflight(trio.Event())
    await resolver._complete_flight(
        key, flight, "client", force_refresh=False, context=context
    )
    assert flight.result.stale
    flight = Inflight(trio.Event())
    monkeypatch.setattr(
        resolver,
        "_resolve",
        AsyncMock(side_effect=ExceptionGroup("expected", [ResolutionError("offline")])),
    )
    await resolver._complete_flight(
        key, flight, "client", force_refresh=False, context=context
    )
    assert flight.result.stale
    STATE.answers.clear()
    flight = Inflight(trio.Event())
    await resolver._complete_flight(
        key, flight, "client", force_refresh=False, context=context
    )
    assert flight.error is not None
    unexpected = UnexpectedResolutionError(RuntimeError("worker"), reported=True)
    monkeypatch.setattr(resolver, "_complete_flight", AsyncMock(side_effect=unexpected))
    flight = Inflight(trio.Event())
    await resolver._run_flight(
        FlightKey(key, False, False), flight, "client", validation_depth=0
    )
    assert flight.error is unexpected
    assert flight.event.is_set()
    async with runtime():
        flight = Inflight(trio.Event(), error=OSError("other"))
        STATE.inflight[FlightKey(key, False, False)] = flight
        flight.event.set()
        with pytest.raises(UnexpectedResolutionError):
            await resolver.resolve_query(
                key.name, key.rdtype, options=ResolutionOptions(dnssec=False)
            )


@pytest.mark.trio
async def test_resolver_ds_referral_and_iteration_edges(monkeypatch):
    key = QueryKey.make("example.test", "DS")
    zone = delegation()
    context = resolution_context()
    message = dns.message.make_response(dns.message.make_query(key.name, "DS"))
    ds = rrset(key.name, "DS", "12345 8 2 " + "ab" * 32)
    message.authority.append(ds.to_rrset(time.monotonic()))
    response = resolver.ResponseContext(message, zone, "test", context)
    assert (await resolver._ds_answer(response, key.name, key)).answers[
        0
    ].rdtype == dns.rdatatype.DS
    assert (
        await resolver._ds_answer(response, dns.name.from_text("other.test."), key)
        is None
    )
    ns = rrset("example.test", "NS", "ns.example.test.")
    message.authority.append(ns.to_rrset(time.monotonic()))
    context.delegation_count = resolver.MAX_DELEGATIONS
    with pytest.raises(ResolutionLimitError):
        await resolver._next_delegation(
            response, key.name, QueryKey.make(key.name, "A")
        )

    async def invalid(_zone, _key, _context, _exclude):
        raise resolver.InvalidResponseError("bad")

    monkeypatch.setattr(resolver, "_query_zone", invalid)
    with pytest.raises(resolver.InvalidResponseError):
        await resolver._iterate(
            QueryKey.make("invalid.test", "A"), resolution_context()
        )
    resolver.MAX_ALIASES = 0
    STATE.answers[QueryKey.make("alias.test", "CNAME")] = rrset(
        "alias.test", "CNAME", "target.test."
    )
    with pytest.raises(ResolutionLimitError):
        await resolver._resolve(QueryKey.make("alias.test", "A"), resolution_context())


@pytest.mark.trio
async def test_resolver_minimization_and_refresh_chain(monkeypatch):
    async def handler(query):
        response = dns.message.make_response(query)
        if query.question[0].name == dns.name.from_text("www.child.test."):
            response.answer.append(
                dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "192.0.2.1")
            )
        else:
            response.authority.append(soa(".").to_rrset(time.monotonic()))
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("www.child.test", "A")
        assert result.answers[0].records[0].address == "192.0.2.1"
    calls = 0

    async def referrals(query):
        nonlocal calls
        calls += 1
        response = dns.message.make_response(query)
        zone = "test." if calls == 1 else "child.test."
        response.authority.append(
            dns.rrset.from_text(zone, 60, "IN", "NS", "ns.root.test.")
        )
        response.additional.append(
            dns.rrset.from_text("ns.root.test.", 60, "IN", "A", "127.0.0.1")
        )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(referrals).start(nursery)
        prepare(authority)
        result = await resolver.refresh_delegation("child.test")
        assert result.rcode == dns.rcode.NOERROR
        assert calls == 2
        calls = 0
        STATE.delegations.clear()
        STATE.delegations[dns.name.root] = delegation()
        resolver.MAX_DELEGATIONS = 0
        with pytest.raises(ResolutionLimitError):
            await resolver.refresh_delegation("child.test")


@pytest.mark.trio
async def test_tcp_framing_and_dot_failure(monkeypatch):
    class Stream(MemoryStream):
        def __init__(self, chunks):
            super().__init__(chunks)
            self.socket = SimpleNamespace(getpeername=lambda: ("127.0.0.1", 1234))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            await self.aclose()

    await server._tcp_client(Stream([b"\x00\x00"]))
    stream = Stream([b"\x00\x01\x00"])
    await server._tcp_client(stream)
    assert stream.sent

    def fail(*_, **__):
        raise OSError("TLS failure")

    monkeypatch.setattr(server.trio, "SSLStream", fail)
    await server._dot_client(object())


@pytest.mark.trio
async def test_serve_empty_shutdown(monkeypatch):
    monkeypatch.setattr(server.maintenance, "run", AsyncMock())
    monkeypatch.setattr(server.trio, "sleep_forever", AsyncMock())
    monkeypatch.setattr(server, "LISTEN_ADDRESSES", ())
    await server.serve()
