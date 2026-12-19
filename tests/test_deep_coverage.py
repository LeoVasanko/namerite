from __future__ import annotations

import base64
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import pytest
import trio

from namerite import dnssec, doh, resolver, server, transport
from namerite.model import (
    FlightKey,
    Inflight,
    InvalidResponseError,
    QueryKey,
    ResolutionError,
    ResolutionLimitError,
    ResolutionOptions,
    ResolutionResult,
    ResolutionTimeoutError,
    UnexpectedResolutionError,
    UpstreamError,
    UpstreamStep,
    ZoneSecurity,
)
from namerite.roots import PREFERRED_ROOT_IPV4
from namerite.state import STATE
from tests.support import delegation, resolution_context, rrset, runtime, soa
from tests.test_dnssec_proofs import make_key, negative_message, security_for, signed


@pytest.mark.trio
async def test_negative_and_cname_helpers(monkeypatch):
    key = QueryKey.make("www.example.test", "A")
    entry = rrset(key.name, "A", "192.0.2.1")
    context = resolution_context(dnssec=True)
    monkeypatch.setattr(dnssec, "validate_entry", AsyncMock())
    await resolver._accept_rrset(entry, delegation(), context, dns.message.Message())
    assert STATE.answers[entry.key] is entry
    authority = soa("example.test.")
    negative = None
    assert resolver._negative_authority(negative, authority, ()) == (authority,)
    response = resolver.ResponseContext(
        dns.message.make_response(dns.message.make_query(key.name, "CNAME")),
        delegation(),
        "test",
        resolution_context(),
    )
    dname = rrset("example.test", "DNAME", "example.net.")
    response.message.answer.append(dname.to_rrset(time.monotonic()))
    cname_key = QueryKey.make("www.example.test", "CNAME")
    collected = []
    result = await resolver._cname_answer(
        response, {dname.key: dname}, collected, cname_key.name, cname_key
    )
    assert result is not None
    assert [item.rdtype for item in collected] == [
        dns.rdatatype.DNAME,
        dns.rdatatype.CNAME,
    ]
    empty = await resolver._cname_answer(response, {}, [], cname_key.name, cname_key)
    assert empty is None
    assert (
        await resolver._next_delegation(
            response, key.name, QueryKey.make(key.name, "DS")
        )
        is None
    )
    response.message.answer.append(
        rrset(key.name, "A", "192.0.2.1").to_rrset(time.monotonic())
    )
    assert await resolver._next_delegation(response, key.name, key) is None


@pytest.mark.trio
async def test_negative_details_dnssec_and_alias_loop(monkeypatch):
    key = QueryKey.make("missing.example.test", "A")
    zone = delegation(dns.name.from_text("example.test."))
    message = dns.message.make_response(dns.message.make_query(key.name, key.rdtype))
    authority = soa("example.test.")
    authority.validation = "insecure"
    message.authority.append(authority.to_rrset(time.monotonic()))

    async def insecure(_zone, _context):
        return ZoneSecurity(
            zone.zone, "insecure", frozenset(), time.monotonic() + 1, float("inf")
        )

    monkeypatch.setattr(dnssec, "zone_security", insecure)
    monkeypatch.setattr(
        dnssec, "validate_negative", lambda *_: (authority, (), float("inf"))
    )
    response = resolver.ResponseContext(
        message, zone, "test", resolution_context(dnssec=True)
    )
    negative, _, _ = await resolver._negative_details(response, key.name, key.rdtype)
    assert negative.validation == "insecure"

    async def loop(key, _context):
        target = rrset("other.test", "CNAME", "other.test.")
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(target,),
            next_name=dns.name.from_text("other.test."),
        )

    monkeypatch.setattr(resolver, "_iterate", loop)
    with pytest.raises(InvalidResponseError, match="loop"):
        await resolver._resolve(QueryKey.make("alias.test", "A"), resolution_context())
    async with runtime():
        flight_key = FlightKey(QueryKey.make("empty.test", "A"), False, False)
        flight = Inflight(trio.Event())
        flight.event.set()
        STATE.inflight[flight_key] = flight
        with pytest.raises(ResolutionError, match="without a result"):
            await resolver.resolve_query(
                flight_key.key.name,
                flight_key.key.rdtype,
                options=ResolutionOptions(dnssec=False),
            )


@pytest.mark.trio
async def test_nameserver_result_merging(monkeypatch):
    zone = delegation()
    nsname = zone.ns_names[0]
    context = resolution_context()

    async def addresses(key, _context):
        if key.rdtype == dns.rdatatype.AAAA:
            raise ResolutionError("no AAAA")
        entry = rrset(nsname, "A", "127.0.0.1", "127.0.0.2")
        entry.records = (*entry.records, entry.records[0])
        other = rrset(nsname, "TXT", '"ignored"')
        return ResolutionResult(key, dns.rcode.NOERROR, answers=(other, entry))

    monkeypatch.setattr(resolver, "_resolve", addresses)
    result = await resolver._resolve_nameserver(nsname, zone, context)
    assert result == ["127.0.0.1", "127.0.0.2"]
    assert len(zone.addresses) == 2


@pytest.mark.trio
async def test_prime_root_validation_and_exception_groups(monkeypatch):
    query = dns.message.make_query(dns.name.root, dns.rdatatype.NS)
    response = dns.message.make_response(query)
    response.flags |= dns.flags.AA
    response.answer.append(dns.rrset.from_text(".", 60, "IN", "NS", "ns.root.test."))
    response.additional.append(
        dns.rrset.from_text("ns.root.test.", 60, "IN", "A", "127.0.0.1")
    )
    monkeypatch.setattr(
        resolver, "_query_zone", AsyncMock(return_value=(response, "127.0.0.1", "udp"))
    )
    monkeypatch.setattr(dnssec, "validate_entry", AsyncMock())
    result = await resolver._prime_root(resolution_context(dnssec=True))
    assert result.rcode == dns.rcode.NOERROR
    expected = ExceptionGroup("expected", [ResolutionError("offline")])
    monkeypatch.setattr(resolver, "_prime_root", AsyncMock(side_effect=expected))
    with pytest.raises(ResolutionError):
        await resolver.prime_root()
    monkeypatch.setattr(
        resolver,
        "_prime_root",
        AsyncMock(side_effect=ExceptionGroup("bad", [RuntimeError("bad")])),
    )
    with pytest.raises(UnexpectedResolutionError):
        await resolver.prime_root()
    monkeypatch.setattr(
        resolver, "_prime_root", AsyncMock(side_effect=RuntimeError("bad"))
    )
    with pytest.raises(UnexpectedResolutionError):
        await resolver.prime_root()


@pytest.mark.trio
async def test_refresh_parent_and_invalid_referral(monkeypatch):
    zone = delegation(dns.name.from_text("child.test."))
    zone.parent_zone = None
    STATE.delegations[zone.zone] = zone
    monkeypatch.setattr(resolver, "prime_root", AsyncMock())
    assert await resolver.refresh_delegation(zone.zone) is None
    STATE.delegations.clear()
    STATE.delegations[dns.name.root] = delegation()
    monkeypatch.setattr(
        resolver,
        "_process_referral",
        Mock(side_effect=InvalidResponseError("bad referral")),
    )
    query = dns.message.make_query(zone.zone, "A")
    monkeypatch.setattr(
        resolver,
        "_query_zone",
        AsyncMock(return_value=(dns.message.make_response(query), "127.0.0.1", "udp")),
    )
    resolver.MAX_DELEGATIONS = 1
    with pytest.raises(ResolutionLimitError):
        await resolver.refresh_delegation(zone.zone)
    assert STATE.stats["invalid_upstream_responses"] >= 1


def test_transport_scores_and_attempt_protocols(monkeypatch):
    preferred = next(iter(PREFERRED_ROOT_IPV4))
    endpoints = transport._ranked_endpoints([preferred, "192.0.2.254"], set())
    assert endpoints[0].address == preferred
    transport.probes.succeeded("192.0.0.254", "dot")
    assert transport._ranked_endpoints(["192.0.0.254"], set())[0].protocol == "dot"
    transport._record_response("192.0.0.254", "dot", 0.01, dns.rcode.NOERROR)
    endpoints = transport._ranked_endpoints([preferred, "192.0.0.254"], set())
    assert endpoints[0].address == "192.0.0.254"
    assert endpoints[0].protocol == "dot"


@pytest.mark.trio
async def test_attempt_protocols_and_server_edges(monkeypatch):
    key = QueryKey.make("example.test", "A")
    response = dns.message.make_response(dns.message.make_query(key.name, key.rdtype))
    send, receive = trio.open_memory_channel(2)
    for protocol, exchange in (
        ("dot", transport._dot_exchange),
        ("doq", transport._doq_exchange),
    ):
        monkeypatch.setattr(
            transport, exchange.__name__, AsyncMock(return_value=response)
        )
        await transport._attempt(
            key,
            transport.UpstreamEndpoint("127.0.0.1", protocol, delay=0.001),
            resolution_context(),
            send,
        )
    assert (await receive.receive())[0] is True
    assert (await receive.receive())[0] is True
    response = dns.message.make_response(dns.message.make_query("example.test", "A"))
    key_obj, error = server._request_key(response)
    assert key_obj is None and error.rcode() == dns.rcode.FORMERR
    step = UpstreamStep("192.0.2.1", "udp", dns.name.root, None)
    key = QueryKey.make("example.test", "A")
    response, result = server._request_failure(
        dns.message.make_query(key.name, key.rdtype), key, RuntimeError("boom"), [step]
    )
    assert result.trace == (step,)
    trace = []
    error = ResolutionError("bad", trace=(step,))
    server._request_failure(
        dns.message.make_query(key.name, key.rdtype), key, error, trace
    )
    assert trace == [step]
    assert server._peer_address(object()) is None

    class Wrapper:
        def __init__(self, peer):
            self.stream = peer

    peer = SimpleNamespace(
        socket=SimpleNamespace(getpeername=lambda: ("127.0.0.1", 1234))
    )
    assert server._peer_address(Wrapper(peer)) == ("127.0.0.1", 1234)


def test_dnssec_error_paths(monkeypatch):
    private, public, zone = make_key("example.test.")
    signed(rrset("www.example.test", "A", "192.0.2.1"), zone, private, public)
    ds = dns.dnssec.make_ds(zone, public, "SHA256")
    keys = rrset(zone, "DNSKEY", public.to_text())
    assert dnssec._match_ds_keys(
        zone, [ds.replace(digest_type=255), ds], keys
    ) == frozenset({public})
    security = security_for(zone, public)
    authority = signed(soa(zone), zone, private, public)
    proof = signed(rrset(".", "NSEC", "z. A RRSIG NSEC"), zone, private, public)
    with pytest.raises(dnssec.DnssecBogusError, match="invalid negative proof"):
        dnssec.validate_negative(
            negative_message(dns.rcode.NXDOMAIN, authority, proof),
            security,
            dns.name.from_text("outside.test."),
            dns.rdatatype.A,
        )
    STATE.zone_security[dns.name.root] = security_for(dns.name.root, public)
    monkeypatch.setattr(
        dnssec.resolver,
        "resolve_query",
        AsyncMock(
            return_value=ResolutionResult(
                QueryKey.make("child.test", "DS"), dns.rcode.NOERROR
            )
        ),
    )
    with pytest.raises(dnssec.DnssecBogusError, match="no DS proof message"):
        trio.run(
            dnssec.zone_security,
            dns.name.from_text("child.test"),
            resolution_context(dnssec=True),
        )


def test_doh_get_response_validation():
    query = dns.message.make_response(dns.message.make_query("example.test", "A"))
    encoded = base64.urlsafe_b64encode(query.to_wire()).rstrip(b"=").decode()
    with pytest.raises(doh.BadRequestError):
        doh.Reader.parse_query("GET", f"/?dns={encoded}", {}, b"")


@pytest.mark.trio
async def test_encrypted_invalid_responses_and_probe_scheduling(monkeypatch):
    key = QueryKey.make("example.test", "A")
    response = dns.message.make_response(dns.message.make_query(key.name, "A"))
    response.id ^= 1
    monkeypatch.setattr(
        transport.dns.asyncquery, "tls", AsyncMock(return_value=response)
    )
    with pytest.raises(InvalidResponseError):
        await transport._dot_exchange(key, "127.0.0.1", resolution_context())
    monkeypatch.setattr(transport, "_doq_connection", lambda _: object())
    monkeypatch.setattr(
        transport.dns.asyncquery, "quic", AsyncMock(return_value=response)
    )
    with pytest.raises(InvalidResponseError):
        await transport._doq_exchange(key, "127.0.0.1", resolution_context())

    response = dns.message.make_response(dns.message.make_query(key.name, "A"))

    async def attempt(_key, endpoint, _context, send):
        await send.send((True, response, endpoint.address, endpoint.protocol))

    monkeypatch.setattr(transport, "_attempt", attempt)
    monkeypatch.setattr(transport.probes, "selection", lambda _: (["udp"], ["dot"]))
    context = resolution_context()
    async with runtime():
        result, address, protocol = await transport.query_authoritative(
            key, ["127.0.0.1"], context
        )
    assert result is response
    assert tuple(context.trace) == (UpstreamStep(address, protocol, None, None),)


@pytest.mark.trio
async def test_query_trace_failure_timeout_and_nameserver_retry(monkeypatch):
    key = QueryKey.make("example.test", "A")

    async def fail(_key, endpoint, _context, send):
        await send.send((False, "offline", endpoint.address, endpoint.protocol))

    monkeypatch.setattr(transport, "_attempt", fail)
    monkeypatch.setattr(transport.probes, "selection", lambda _: (["udp"], []))
    context = resolution_context()
    async with runtime():
        with pytest.raises(UpstreamError):
            await transport.query_authoritative(
                key, ["127.0.0.1", "192.0.2.1"], context
            )
    assert len(context.trace) == 1
    assert context.trace[0].address in {"127.0.0.1", "192.0.2.1"}

    async def slow(*_):
        await trio.sleep(1)

    monkeypatch.setattr(transport, "_attempt", slow)
    context = resolution_context(timeout=0.01)
    async with runtime():
        with pytest.raises(ExceptionGroup) as error:
            await transport.query_authoritative(key, ["127.0.0.1"], context)
    assert isinstance(error.value.exceptions[0], ResolutionTimeoutError)
    assert tuple(context.trace) == (UpstreamStep("127.0.0.1", "udp", None, None),)

    nsname = dns.name.from_text("ns.example.test.")
    zone = delegation(dns.name.from_text("example.test."))
    failed = UpstreamStep("192.0.2.1", "udp", zone.zone, nsname)
    winner = UpstreamStep("2001:db8::53", "udp", zone.zone, nsname)

    async def resolve(key, context):
        if key.rdtype == dns.rdatatype.A:
            context.trace.append(failed)
            raise ResolutionError("offline")
        context.trace.append(winner)
        entry = rrset(nsname, "AAAA", "2001:db8::53")
        return ResolutionResult(key, dns.rcode.NOERROR, answers=(entry,))

    monkeypatch.setattr(resolver, "_resolve", resolve)
    context = resolution_context()
    addresses = await resolver._resolve_nameserver(nsname, zone, context)
    assert addresses == ["2001:db8::53"]
    assert tuple(context.trace) == (winner,)
