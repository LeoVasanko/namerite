from __future__ import annotations

import base64
import logging
import time
from unittest.mock import AsyncMock

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
import trio
from aioquic.h3.events import DataReceived as H3DataReceived
from aioquic.h3.events import HeadersReceived as H3HeadersReceived
from aioquic.quic.events import ConnectionTerminated, StreamDataReceived, StreamReset

from namerite import (
    access,
    cache,
    dnssec,
    doh,
    doq,
    maintenance,
    probes,
    resolver,
    server,
    transport,
)
from namerite.errors import EXPECTED_ERRORS
from namerite.model import (
    EndpointKey,
    Inflight,
    InvalidResponseError,
    NegativeKey,
    RefreshTag,
    QueryKey,
    ResolutionError,
    ResolutionResult,
    UnexpectedResolutionError,
    UpstreamError,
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
from tests.test_dnssec_proofs import make_key, negative_message, security_for, signed
from tests.test_resolver import prepare


@pytest.mark.trio
async def test_server_expected_and_unexpected_error_responses(monkeypatch, caplog):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    monkeypatch.setattr(
        resolver,
        "resolve_query",
        AsyncMock(side_effect=UnexpectedResolutionError(RuntimeError("server boom"))),
    )
    response, result = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.SERVFAIL
    assert result.unexpected_error
    assert "server boom" in caplog.text
    monkeypatch.setattr(
        resolver, "resolve_query", AsyncMock(side_effect=RuntimeError("direct boom"))
    )
    response, result = await server.handle_request(query, tcp=False)
    assert result.unexpected_error
    assert "direct boom" in caplog.text
    monkeypatch.setattr(
        resolver, "resolve_query", AsyncMock(side_effect=OSError("offline"))
    )
    response, result = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.SERVFAIL
    assert result.diagnostic == "offline"
    assert "resolution failed" not in caplog.text
    monkeypatch.setattr(
        resolver,
        "resolve_query",
        AsyncMock(
            side_effect=UnexpectedResolutionError(
                RuntimeError("already logged"), reported=True
            )
        ),
    )
    _, result = await server.handle_request(query, tcp=False)
    assert result.unexpected_error
    assert "already logged" not in caplog.text


@pytest.mark.trio
async def test_timeout_uses_only_access_log_with_diagnostic(monkeypatch, caplog):
    key = QueryKey.make("_dns.resolver.arpa", "SVCB")
    query = dns.message.make_query(key.name, key.rdtype)
    step = UpstreamStep("199.7.83.42", "udp", dns.name.root, None)
    error = UpstreamError("199.7.83.42/udp: TooSlowError", trace=(step,))
    monkeypatch.setattr(resolver, "resolve_query", AsyncMock(side_effect=error))
    response, result = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.SERVFAIL
    assert result.diagnostic == "timeout"
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log(
            "53u",
            "127.0.0.1",
            access.AccessEvent(
                query,
                time.monotonic() - 3.193,
                result,
                result.trace,
            ),
        )
    message = caplog.records[-1].message
    assert "199.7.83.42 ❌ timeout " in message
    assert message.endswith("ms")
    assert "⟫ -" not in message
    assert "resolution failed" not in caplog.text
    assert "Traceback" not in caplog.text


@pytest.mark.trio
async def test_dnssec_nested_queries_keep_locality(monkeypatch):
    context = resolution_context(dnssec=True)
    context.allow_forward = False
    STATE.trust_anchors[dns.name.root] = ()
    resolve = AsyncMock(return_value=ResolutionResult(QueryKey.make(".", "DNSKEY"), 0))
    monkeypatch.setattr(dnssec.resolver, "resolve_query", resolve)
    monkeypatch.setattr(
        dnssec,
        "_dnskey_from_result",
        lambda result, zone: rrset(zone, "DNSKEY", "1 2 3 AA=="),
    )
    monkeypatch.setattr(dnssec, "_match_ds_keys", lambda *args: frozenset())
    monkeypatch.setattr(dnssec, "_validate_signature", lambda *args: 0.0)
    await dnssec.zone_security(dns.name.root, context)
    assert not resolve.await_args.kwargs["options"].allow_forward


@pytest.mark.trio
async def test_transport_failures_and_exact_eof():
    async with runtime() as nursery:
        authority = await LocalAuthoritative(lambda _: None).start(nursery)
        PORT_OVERRIDES[53] = authority.port
        use_udp_only()
        with pytest.raises(EOFError):
            await transport._tcp_exchange(
                dns.message.make_query("example.test", "A"),
                "127.0.0.1",
                resolution_context(timeout=0.2),
            )

        async def mismatch(query):
            response = dns.message.make_response(query)
            response.id ^= 1
            return response

        authority.handler = mismatch
        with pytest.raises(InvalidResponseError):
            await transport._tcp_exchange(
                dns.message.make_query("example.test", "A"),
                "127.0.0.1",
                resolution_context(),
            )
        PORT_OVERRIDES[853] = free_port()
        silent = trio.socket.socket(trio.socket.AF_INET, trio.socket.SOCK_DGRAM)
        await silent.bind(("127.0.0.1", free_port()))
        PORT_OVERRIDES[853] = silent.getsockname()[1]
        probes.ENCRYPTED_TIMEOUT = 0.05
        with pytest.raises(EXPECTED_ERRORS):
            await transport._dot_exchange(
                QueryKey.make("example.test", "A"),
                "127.0.0.1",
                resolution_context(timeout=0.2),
            )
        with pytest.raises(EXPECTED_ERRORS):
            await transport._doq_exchange(
                QueryKey.make("example.test", "A"),
                "127.0.0.1",
                resolution_context(timeout=0.2),
            )
        assert STATE.probe_states[EndpointKey("127.0.0.1", "dot")].status in {
            "fail",
            "timeout",
        }
        assert STATE.probe_states[EndpointKey("127.0.0.1", "doq")].status in {
            "fail",
            "timeout",
        }
        service = transport._service()
        await transport.close_encrypted_sessions()
        assert not service.pool.sessions and not service.pool.workers
        silent.close()


@pytest.mark.trio
@pytest.mark.parametrize(
    "error",
    [OSError(113, "No route to host"), PermissionError(13, "Permission denied")],
    ids=["ehostunreach", "eacces"],
)
async def test_doq_worker_network_error_preserves_udp_race(monkeypatch, error):
    key = QueryKey.make("example.test", "A")
    response = dns.message.make_response(dns.message.make_query(key.name, key.rdtype))
    doq_finished = trio.Event()
    original_encrypted = transport._encrypted

    async def fail_recv(*args):
        raise error

    async def encrypted(*args):
        try:
            return await original_encrypted(*args)
        finally:
            doq_finished.set()

    async def udp_exchange(*args):
        await doq_finished.wait()
        return response

    monkeypatch.setattr(trio._socket._SocketType, "recv", fail_recv)
    monkeypatch.setattr(transport, "_encrypted", encrypted)
    monkeypatch.setattr(transport, "_udp_exchange", udp_exchange)
    monkeypatch.setattr(probes, "PROTOCOLS", ("doq",))
    async with runtime():
        service = transport._service()
        result, address, protocol = await transport.query_authoritative(
            key,
            ["127.0.0.1"],
            resolution_context(),
        )

    assert result is response
    assert (address, protocol) == ("127.0.0.1", "udp")
    assert STATE.probe_states[EndpointKey("127.0.0.1", "doq")].status == "fail"
    assert not service.pool.sessions and not service.pool.workers


@pytest.mark.trio
async def test_process_answer_aliases_and_negative_paths():
    zone = delegation(dns.name.from_text("example.test."))
    key = QueryKey.make("www.example.test", "A")
    context = resolution_context()
    message = dns.message.make_response(dns.message.make_query(key.name, key.rdtype))
    message.flags |= dns.flags.AA
    message.answer.append(dns.rrset.from_text(key.name, 60, "IN", "A", "192.0.2.1"))
    result = await resolver._process_answer(
        resolver.ResponseContext(message, zone, "test", context), key
    )
    assert result.answers[0].records[0].address == "192.0.2.1"
    cname_key = QueryKey.make("alias.example.test", "CNAME")
    message = dns.message.make_response(
        dns.message.make_query(cname_key.name, cname_key.rdtype)
    )
    message.answer.append(
        dns.rrset.from_text(cname_key.name, 60, "IN", "CNAME", "target.example.test.")
    )
    result = await resolver._process_answer(
        resolver.ResponseContext(message, zone, "test", context), cname_key
    )
    assert result.answers[0].rdtype == dns.rdatatype.CNAME
    dname_key = QueryKey.make("www.example.test", "A")
    message = dns.message.make_response(dns.message.make_query(dname_key.name, "A"))
    message.answer.append(
        dns.rrset.from_text("example.test.", 60, "IN", "DNAME", "example.net.")
    )
    result = await resolver._process_answer(
        resolver.ResponseContext(message, zone, "test", context), dname_key
    )
    assert result.next_name == dns.name.from_text("www.example.net.")
    outside = QueryKey.make("outside.test", "A")
    message = dns.message.make_response(dns.message.make_query(outside.name, "A"))
    message.answer.append(dns.rrset.from_text(outside.name, 60, "IN", "A", "192.0.2.2"))
    result = await resolver._process_answer(
        resolver.ResponseContext(message, zone, "test", context), outside
    )
    assert result.next_name == outside.name
    negative_key = QueryKey.make("missing.example.test", "A")
    message = dns.message.make_response(dns.message.make_query(negative_key.name, "A"))
    message.set_rcode(dns.rcode.NXDOMAIN)
    message.authority.append(soa("example.test.").to_rrset(time.monotonic()))
    result = await resolver._process_answer(
        resolver.ResponseContext(message, zone, "test", context), negative_key
    )
    assert result.rcode == dns.rcode.NXDOMAIN
    assert (
        resolver._soa_for_zone(
            {QueryKey.make("example.test", "SOA"): soa("example.test.")}, zone
        )
        is not None
    )
    dname = rrset("example.test", "DNAME", "example.net.")
    assert resolver._applicable_dname({dname.key: dname}, dname_key.name, zone) is dname
    assert resolver._negative_authority(None, None, ()) == ()


@pytest.mark.trio
async def test_process_intermediate_and_zone_addresses():
    zone = delegation(dns.name.from_text("example.test."))
    original = QueryKey.make("www.example.test", "A")
    candidate = dns.name.from_text("example.test.")
    context = resolution_context()
    message = dns.message.make_response(dns.message.make_query(candidate, "A"))
    message.answer.append(dns.rrset.from_text(candidate, 60, "IN", "A", "192.0.2.1"))
    message.answer.append(
        dns.rrset.from_text(candidate, 60, "IN", "CNAME", "www.example.test.")
    )
    assert (
        await resolver._process_intermediate(
            resolver.ResponseContext(message, zone, "test", context),
            candidate,
            original,
        )
        is None
    )
    empty = dns.message.make_response(dns.message.make_query(candidate, "A"))
    empty.authority.append(soa("example.test.").to_rrset(time.monotonic()))
    assert (
        await resolver._process_intermediate(
            resolver.ResponseContext(empty, zone, "test", context), candidate, original
        )
        is None
    )
    negative = dns.message.make_response(dns.message.make_query(candidate, "A"))
    negative.set_rcode(dns.rcode.NXDOMAIN)
    negative.authority.append(soa("example.test.").to_rrset(time.monotonic()))
    assert (
        await resolver._process_intermediate(
            resolver.ResponseContext(negative, zone, "test", context),
            candidate,
            original,
        )
        is None
    )
    addresses = await resolver._zone_addresses(zone, context)
    assert addresses == ["127.0.0.1"]
    zone.addresses[0].expires_at = 0
    context.ns_resolution = zone.ns_names
    context.purpose = "client"
    assert await resolver._zone_addresses(zone, context) == []
    assert context.purpose == "client"
    assert context.ns_resolution == zone.ns_names


@pytest.mark.trio
async def test_prime_root_validation_and_delegation_refresh(monkeypatch):
    async with runtime() as nursery:

        async def not_authoritative(query):
            return dns.message.make_response(query)

        authority = await LocalAuthoritative(not_authoritative).start(nursery)
        prepare(authority)
        monkeypatch.setattr(resolver, "ROOT_HINT_DELEGATION", delegation())
        with pytest.raises(InvalidResponseError):
            await resolver.prime_root()

        async def missing_ns(query):
            response = dns.message.make_response(query)
            response.flags |= dns.flags.AA
            return response

        authority.handler = missing_ns
        with pytest.raises(InvalidResponseError):
            await resolver.prime_root()

        async def referral(query):
            response = dns.message.make_response(query)
            response.authority.append(
                dns.rrset.from_text("child.test.", 60, "IN", "NS", "ns.root.test.")
            )
            response.additional.append(
                dns.rrset.from_text("ns.root.test.", 60, "IN", "A", "127.0.0.1")
            )
            return response

        authority.handler = referral
        result = await resolver.refresh_delegation("child.test")
        assert result.rcode == dns.rcode.NOERROR
        child = delegation(dns.name.from_text("child.test."))
        STATE.delegations[child.zone] = child

        async def nxdomain(query):
            response = dns.message.make_response(query)
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response

        authority.handler = nxdomain
        with pytest.raises(UpstreamError):
            await resolver.refresh_delegation(child.zone)
        assert not child.usable


@pytest.mark.trio
async def test_dnssec_wildcard_proof_paths(monkeypatch):
    private, public, zone = make_key("example.test.")
    monkeypatch.setattr(dnssec, "_validate_signature", lambda *_: time.time() + 3600)

    async def secure(_zone, _context):
        return security_for(zone, public)

    monkeypatch.setattr(dnssec, "zone_security", secure)
    entry = rrset("www.sub.example.test", "A", "192.0.2.1")
    monkeypatch.setattr(
        dnssec, "_wildcard", lambda _: dns.name.from_text("*.example.test.")
    )
    proof = rrset("a.example.test", "NSEC", "z.example.test. A RRSIG NSEC")
    message = negative_message(dns.rcode.NOERROR, proof)
    assert (
        await dnssec.validate_entry(entry, zone, resolution_context(), message)
        > time.time()
    )
    bad_proof = rrset("a.other.test", "NSEC", "z.other.test. A RRSIG NSEC")
    with pytest.raises(dnssec.DnssecBogusError):
        await dnssec.validate_entry(
            entry,
            zone,
            resolution_context(),
            negative_message(dns.rcode.NOERROR, bad_proof),
        )


@pytest.mark.trio
async def test_insecure_ds_chain(monkeypatch):
    root_private, root_public, root = make_key(".")
    parent = security_for(root, root_public)
    child = dns.name.from_text("insecure.")
    authority = signed(soa(root), root, root_private, root_public)
    proof = signed(
        rrset(child, "NSEC", "z. A RRSIG NSEC"), root, root_private, root_public
    )
    raw = negative_message(dns.rcode.NOERROR, authority, proof)
    ds_result = ResolutionResult(QueryKey.make(child, "DS"), dns.rcode.NOERROR, raw=raw)
    STATE.zone_security[root] = parent
    monkeypatch.setattr(
        dnssec.resolver, "resolve_query", AsyncMock(return_value=ds_result)
    )
    result = await dnssec.zone_security(child, resolution_context(dnssec=True))
    assert result.status == "insecure"


@pytest.mark.trio
async def test_doq_event_edges():
    class Connection:
        def __init__(self, events):
            self.events = list(events)
            self.sent = []

        def next_event(self):
            return self.events.pop(0) if self.events else None

        def send_stream_data(self, *args, **kwargs):
            self.sent.append((args, kwargs))

    key = doq.PeerKey("127.0.0.1", ("127.0.0.1", 1234))
    connection = Connection(
        [
            StreamDataReceived(data=b"\x00\x01\x01", stream_id=0, end_stream=True),
            StreamDataReceived(data=b"\x00\x05abc", stream_id=2, end_stream=True),
            StreamReset(stream_id=4, error_code=0),
            ConnectionTerminated(error_code=0, frame_type=None, reason_phrase="test"),
        ]
    )
    peer = doq.Peer(connection)
    peer.streams[4] = bytearray(b"left")
    peer.started[4] = time.monotonic()
    STATE.doq_connections[key] = peer
    await doq._handle_events(key, peer)
    assert connection.sent
    assert key not in STATE.doq_connections

    class Datagrams:
        def datagrams_to_send(self, _):
            return [(b"data", key.address)]

    class Sock:
        def __init__(self):
            self.sent = []

        async def sendto(self, data, address):
            self.sent.append((data, address))

    sock = Sock()
    await doq._send_datagrams(sock, doq.Peer(Datagrams()))
    assert sock.sent == [(b"data", key.address)]


@pytest.mark.trio
async def test_maintenance_refresh_callbacks_root_scan_and_run(monkeypatch):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    result = ResolutionResult(
        key, dns.rcode.NOERROR, raw=dns.message.make_response(query)
    )
    monkeypatch.setattr(resolver, "resolve_query", AsyncMock(return_value=result))
    assert await maintenance._refresh_answer(key) is result
    STATE.nxdomain[NegativeKey(key.name, key.rdclass)] = cache.store_nxdomain(
        key.name, key.rdtype, soa("example.test."), "client"
    )
    assert (
        await maintenance._refresh_nxdomain(NegativeKey(key.name, key.rdclass))
        is result
    )
    cold = rrset(key.name, "A", "192.0.2.1")
    cold.last_used = 0
    assert not maintenance._schedule(RefreshTag("cold", key), cold, lambda: None, query)
    async with runtime():
        root = delegation(ttl=1)
        root.refresh_at = 0
        STATE.delegations[dns.name.root] = root
        monkeypatch.setattr(resolver, "prime_root", AsyncMock(return_value=result))
        maintenance._scan()
        await trio.testing.wait_all_tasks_blocked()
        assert RefreshTag("delegation", dns.name.root) not in STATE.refreshing
        root.refresh_at = 0
        STATE.refresh_backoff[RefreshTag("delegation", dns.name.root)] = (
            time.monotonic() + 60
        )
        maintenance._scan()

        async def stop(_):
            raise RuntimeError("stop maintenance")

        monkeypatch.setattr(maintenance.trio, "sleep", stop)
        with pytest.raises(RuntimeError, match="stop maintenance"):
            await maintenance.run()


@pytest.mark.trio
async def test_resolver_answer_and_iteration_remaining_paths(monkeypatch):
    zone = delegation(dns.name.from_text("example.test."))
    context = resolution_context()
    key = QueryKey.make("www.example.test", "A")
    message = dns.message.make_response(dns.message.make_query(key.name, "A"))
    message.authority.extend(
        [
            rrset("example.test", "NS", "ns.example.test.").to_rrset(time.monotonic()),
            rrset("other.test", "NS", "ns.other.test.").to_rrset(time.monotonic()),
        ]
    )
    response = resolver.ResponseContext(message, zone, "test", context)
    assert resolver._process_referral(response, key.name, key.name) is None

    cname = rrset("www.example.test", "CNAME", "target.example.test.")
    dname = rrset("example.test", "DNAME", "example.net.")
    answers = {cname.key: cname, dname.key: dname}
    result = await resolver._cname_answer(
        response,
        answers,
        [],
        key.name,
        QueryKey.make(key.name, "CNAME"),
    )
    assert result.answers[-1] is cname

    empty = dns.message.make_response(dns.message.make_query(key.name, "CNAME"))
    response = resolver.ResponseContext(empty, zone, "test", context)
    assert (
        await resolver._process_answer(response, QueryKey.make(key.name, "CNAME"))
    ).rcode == dns.rcode.NOERROR

    resolver.MAX_ALIASES = 0
    dname_message = dns.message.make_response(dns.message.make_query(key.name, "A"))
    dname_message.answer.append(dname.to_rrset(time.monotonic()))
    response = resolver.ResponseContext(dname_message, zone, "test", context)
    result = await resolver._process_answer(response, key)
    assert result.next_name == dns.name.from_text("www.example.net.")
    assert await resolver._process_intermediate(response, key.name, key) is not None

    zone.addresses.append(zone.addresses[0])
    transport.MAX_SERVER_ATTEMPTS = 1
    assert await resolver._zone_addresses(zone, context) == ["127.0.0.1"]

    ds_key = QueryKey.make("example.test", "DS")
    empty = dns.message.make_response(dns.message.make_query(ds_key.name, "DS"))
    response = resolver.ResponseContext(empty, zone, "test", context)
    assert await resolver._ds_answer(response, ds_key.name, ds_key) is None
    assert await resolver._next_delegation(response, ds_key.name, ds_key) is None

    ds_message = dns.message.make_response(dns.message.make_query(ds_key.name, "DS"))
    ds_message.authority.append(
        rrset("example.test", "DS", "12345 8 2 " + "ab" * 32).to_rrset(time.monotonic())
    )

    async def answer(*_):
        return ds_message, "test", None

    monkeypatch.setattr(resolver, "_query_zone", answer)
    STATE.delegations[dns.name.root] = delegation()
    assert (await resolver._iterate(ds_key, context)).answers[
        0
    ].rdtype == dns.rdatatype.DS

    expected = ResolutionResult(key, dns.rcode.NOERROR)
    monkeypatch.setattr(
        resolver, "_process_intermediate", AsyncMock(return_value=expected)
    )
    assert await resolver._iterate(key, context) is expected

    monkeypatch.setattr(
        resolver,
        "_resolve",
        AsyncMock(side_effect=ExceptionGroup("bad", [RuntimeError("bad")])),
    )
    with pytest.raises(ExceptionGroup):
        await resolver._complete_flight(
            key,
            Inflight(trio.Event()),
            "client",
            force_refresh=False,
            context=context,
        )


@pytest.mark.trio
async def test_refresh_delegation_remaining_failures(monkeypatch):
    child = delegation(dns.name.from_text("child.test."))
    STATE.delegations[dns.name.root] = delegation()
    STATE.delegations[child.zone] = child
    context = resolution_context()
    message = dns.message.make_response(dns.message.make_query("child.test", "A"))

    async def answer(*_):
        return message, "test", None

    monkeypatch.setattr(resolver, "_query_zone", answer)
    with pytest.raises(UpstreamError):
        await resolver._refresh_delegation(child.zone, context)
    message.set_rcode(dns.rcode.NXDOMAIN)
    with pytest.raises(UpstreamError):
        await resolver._refresh_delegation(child.zone, context)
    assert not child.usable

    async def invalid(*_):
        raise InvalidResponseError("bad")

    monkeypatch.setattr(resolver, "_query_zone", invalid)
    with pytest.raises(InvalidResponseError):
        await resolver._refresh_delegation(child.zone, context)


@pytest.mark.trio
async def test_http3_rejections_data_and_trailers(monkeypatch):
    class Http:
        def __init__(self):
            self.headers = []
            self.data = []

        def send_headers(self, stream_id, headers, end_stream=False):
            self.headers.append((stream_id, dict(headers), end_stream))

        def send_data(self, stream_id, data, end_stream):
            self.data.append((stream_id, data, end_stream))

    key = doq.PeerKey("127.0.0.1", ("127.0.0.1", 1234))
    http = Http()
    peer = doq.Peer(object(), http=http)
    await doq._handle_http_event(
        key, peer, H3HeadersReceived([], stream_id=0, stream_ended=False)
    )
    assert http.headers[0][1][b":status"] == b"400"

    headers = [
        (b":method", b"POST"),
        (b":path", b"/"),
        (b"content-type", b"application/dns-message"),
    ]
    await doq._handle_http_event(
        key, peer, H3HeadersReceived(headers, stream_id=0, stream_ended=False)
    )
    await doq._handle_http_event(
        key, peer, H3DataReceived(b"x", stream_id=1, stream_ended=False)
    )
    await doq._handle_http_event(
        key, peer, H3DataReceived(b"partial", stream_id=0, stream_ended=False)
    )
    await doq._handle_http_event(
        key,
        peer,
        H3DataReceived(b"x" * (doh.MAX_BODY + 1), stream_id=0, stream_ended=False),
    )
    await doq._handle_http_event(
        key, peer, H3HeadersReceived(headers, stream_id=0, stream_ended=False)
    )
    await doq._handle_http_event(
        key, peer, H3DataReceived(b"bad", stream_id=0, stream_ended=True)
    )

    query = dns.message.make_query("example.test", "A")
    response = dns.message.make_response(query)
    response.wire = response.to_wire()
    result = ResolutionResult(QueryKey.make("example.test", "A"), dns.rcode.NOERROR)
    monkeypatch.setattr(
        doq.server,
        "handle_request",
        AsyncMock(return_value=(response, result)),
    )
    encoded = base64.urlsafe_b64encode(query.to_wire()).rstrip(b"=").decode()
    peer.requests[3] = doq.H3Request("GET", f"/?dns={encoded}", {}, time.monotonic())
    await doq._handle_http_event(
        key,
        peer,
        H3HeadersReceived([], stream_id=3, stream_ended=True, is_trailers=True),
    )
    await doq._handle_http_event(
        key, peer, H3HeadersReceived(headers, stream_id=4, stream_ended=False)
    )
    await doq._handle_http_event(
        key, peer, H3DataReceived(query.to_wire(), stream_id=4, stream_ended=True)
    )
    assert [item[1][b":status"] for item in http.headers] == [
        b"400",
        b"400",
        b"400",
        b"200",
        b"200",
    ]
    assert http.data
    await doq._handle_http_event(
        key,
        peer,
        H3HeadersReceived([], stream_id=99, stream_ended=False, is_trailers=True),
    )
    await doq._handle_http_event(key, peer, StreamReset(stream_id=99, error_code=0))
