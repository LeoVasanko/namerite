from __future__ import annotations

import http.client
import time
from collections import Counter
from unittest.mock import AsyncMock, Mock

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
import trio

from namerite import __main__ as cli
from namerite import bootstrap, forward, random, resolver, server, transport
from namerite.model import (
    NegativeKey,
    QueryKey,
    ResolutionResult,
    UpstreamError,
    UpstreamStep,
)
from namerite.state import STATE
from namerite.wire import make_upstream_query
from tests.support import (
    LocalAuthoritative,
    free_port,
    resolution_context,
    rrset,
    runtime,
    soa,
    start_service,
)
from tests.test_resolver import prepare


def test_upstream_parsing_and_cli_positions():
    assert forward._parse("1.1.1.1") == forward.Upstream("udp", "1.1.1.1", 53)
    assert forward._parse("1.1.1.1:5353") == forward.Upstream("udp", "1.1.1.1", 5353)
    assert forward._parse("::1") == forward.Upstream("udp", "::1", 53)
    assert forward._parse("[::1]:5353") == forward.Upstream("udp", "::1", 5353)
    assert forward._parse("dot://localhost") == forward.Upstream(
        "dot", "localhost", 853
    )
    assert forward._parse("doq://localhost") == forward.Upstream(
        "doq", "localhost", 853
    )
    assert forward._parse("cloudflare-dns.com/dns-query") == forward.Upstream(
        "https", "cloudflare-dns.com", 443
    )
    assert forward._parse("http://127.0.0.1:1053/custom") == forward.Upstream(
        "http", "127.0.0.1", 1053, "/custom"
    )
    assert forward._parse("https://localhost/query?x=1").path == "/query?x=1"
    assert forward._parse("https://1.1.1.1").path == "/dns-query"
    assert forward._parse("https://cloudflare-dns.com").path == "/dns-query"
    assert forward._parse("https://cloudflare-dns.com/").path == "/"
    assert forward._parse("direct") == forward.DIRECT_UPSTREAM
    assert forward._parse("google") == forward.Upstream("https", "dns.google", 443)
    assert forward._parse("cloudflare") == forward.Upstream(
        "https", "cloudflare-dns.com", 443
    )
    assert forward._parse("quad9") == forward.Upstream("https", "dns.quad9.net", 443)
    args = cli._parser().parse_args(["-r", "1.1.1.1"])
    assert args.resolver == ["1.1.1.1"]


def test_explicit_resolvers_replace_default_direct_once():
    forward.configure(None)
    forward.configure("https://zi.fi")
    assert forward.CONFIG["upstreams"] == [forward.Upstream("https", "zi.fi", 443)]
    forward.configure("direct")
    assert forward.CONFIG["upstreams"] == [
        forward.Upstream("https", "zi.fi", 443),
        forward.DIRECT_UPSTREAM,
    ]
    forward.configure("cloudflare")
    assert forward.CONFIG["upstreams"] == [
        forward.Upstream("https", "zi.fi", 443),
        forward.DIRECT_UPSTREAM,
        forward.Upstream("https", "cloudflare-dns.com", 443),
    ]
    forward.configure(None)
    assert forward.CONFIG["upstreams"] == [forward.DIRECT_UPSTREAM]
    assert not forward.CONFIG["customized"]


@pytest.mark.parametrize(
    "value",
    [
        "ftp://localhost",
        "dot://",
        "dot://localhost:0",
        "https://user:pass@host",
        "local",
    ],
)
def test_invalid_upstream(value):
    with pytest.raises(ValueError):
        forward.configure(value)
    with pytest.raises(ValueError):
        forward.configure("host:bad")


def test_empty_and_malformed_upstream(capsys):
    with pytest.raises(ValueError):
        forward.configure(" ")
    with pytest.raises(ValueError):
        forward._plain_host(":53")
    assert forward._authority(forward.Upstream("http", "::1", 80)) == "[::1]"
    assert forward._authority(forward.Upstream("http", "::1", 1053)) == "[::1]:1053"
    with pytest.raises(SystemExit) as error:
        cli.main(["-r", "ftp://localhost"])
    assert error.value.code == 2
    assert "invalid upstream" in capsys.readouterr().err


def test_upstream_without_configuration_or_addresses(monkeypatch):
    forward.configure(None)
    with pytest.raises(RuntimeError):
        trio.run(
            forward.query, QueryKey.make("example.test", "A"), resolution_context()
        )
    forward.configure("dns://127.0.0.1")
    monkeypatch.setattr(forward, "_addresses", AsyncMock(return_value=[]))
    with pytest.raises(UpstreamError, match="no addresses"):
        trio.run(
            forward.query, QueryKey.make("example.test", "A"), resolution_context()
        )


@pytest.mark.trio
async def test_upstream_last_error(monkeypatch):
    forward.configure("dns://127.0.0.1")
    monkeypatch.setattr(forward, "_addresses", AsyncMock(return_value=["127.0.0.1"]))
    monkeypatch.setattr(
        forward, "_endpoint", AsyncMock(side_effect=UpstreamError("SERVFAIL"))
    )
    with pytest.raises(UpstreamError, match="SERVFAIL"):
        await forward.query(QueryKey.make("example.test", "A"), resolution_context())


@pytest.mark.trio
async def test_multiple_upstreams_health_backoff(monkeypatch):
    bad = forward.Upstream("udp", "192.0.2.1", 53)
    good = forward.Upstream("udp", "192.0.2.2", 53)
    forward.configure([bad.host, good.host])
    key = QueryKey.make("example.test", "A")
    result = ResolutionResult(key, dns.rcode.NOERROR, raw=dns.message.Message())
    calls = []

    async def query_upstream(_query, upstream, _context):
        calls.append(upstream.host)
        if upstream == bad:
            raise UpstreamError("down")
        return result

    monkeypatch.setattr(forward, "_query_upstream", query_upstream)
    assert await forward.query(key, resolution_context()) is result
    assert calls == ["192.0.2.1", "192.0.2.2"]
    assert forward.CONFIG["health"][bad][0] == 1
    assert forward.CONFIG["health"][bad][1] > time.monotonic()
    assert await forward.query(key, resolution_context()) is result
    assert calls == ["192.0.2.1", "192.0.2.2", "192.0.2.2"]

    forward.configure(bad.host)
    assert len(forward.CONFIG["upstreams"]) == 2
    forward.configure(None)
    assert forward.CONFIG["upstreams"] == [forward.DIRECT_UPSTREAM]
    assert not forward.CONFIG["health"]


@pytest.mark.trio
async def test_all_upstreams_backing_off():
    upstream = forward.Upstream("udp", "192.0.2.1", 53)
    forward.configure(upstream.host)
    forward.CONFIG.setdefault("health", {})[upstream] = (1, time.monotonic() + 60)
    with pytest.raises(UpstreamError, match="backing off") as error:
        await forward.query(QueryKey.make("example.test", "A"), resolution_context())
    assert error.value.trace == (UpstreamStep("192.0.2.1", "udp", None, None),)


@pytest.mark.trio
@pytest.mark.parametrize("kind", ["udp", "dot", "doq", "http", "https"])
async def test_forward_protocols(kind, monkeypatch):
    questions = []

    def authoritative(query):
        questions.append(query.question[0].name.to_text())
        return LocalAuthoritative.answer(query)

    async with runtime() as nursery:
        authority = await LocalAuthoritative(authoritative).start(nursery)
        prepare(authority)
        monkeypatch.setattr(random, "take", lambda count: b"\x01" * count)
        key = QueryKey.make("MiXeD.Example.TEST.", "A")
        response = dns.message.make_response(
            dns.message.make_query(key.name, key.rdtype)
        )
        result = ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(rrset(key.name, "A", "192.0.2.123"),),
            raw=response,
        )
        monkeypatch.setattr(resolver, "resolve_query", AsyncMock(return_value=result))
        if kind == "udp":
            spec = f"dns://127.0.0.1:{authority.port}"
        else:
            original_handle = server.handle_request

            async def handle(query, **kwargs):
                questions.append(query.question[0].name.to_text())
                return await original_handle(query, **kwargs)

            monkeypatch.setattr(server, "handle_request", handle)
            service = await start_service(nursery, https=kind == "https")
            if kind in {"dot", "doq"}:
                spec = f"{kind}://127.0.0.1:{service.encrypted_port}"
            elif kind == "http":
                spec = f"http://127.0.0.1:{service.port}/dns-query"
            else:
                spec = f"https://127.0.0.1:{service.https_port}/dns-query"
        forward.configure(spec)
        forwarded = await forward.query(key, resolution_context())
        assert forwarded.rcode == dns.rcode.NOERROR
        assert forwarded.answers[0].records[0].address == "192.0.2.123"
        assert forwarded.answers[0].name == key.name
        assert questions == [
            "MIXED.EXAMPLE.TEST." if kind == "udp" else "mixed.example.test."
        ]
        assert forwarded.trace == (
            UpstreamStep(
                "127.0.0.1",
                {"http": "doh", "https": "h3"}.get(kind, kind),
                None,
                None,
            ),
        )
        counter = {
            "udp": "upstream_udp_queries",
            "dot": "upstream_dot_queries",
            "doq": "upstream_doq_queries",
            "http": "upstream_doh_queries",
            "https": "upstream_doh_queries",
        }[kind]
        assert STATE.stats[counter] > 0


@pytest.mark.trio
@pytest.mark.parametrize("protocol", ["dot", "doq", "https"])
@pytest.mark.parametrize(
    ("host", "expected_verify", "expected_sni"),
    [
        ("resolver.test", True, "resolver.test"),
        ("192.0.2.1", False, None),
    ],
)
async def test_forward_tls_verification_and_sni(
    protocol,
    host,
    expected_verify,
    expected_sni,
    monkeypatch,
):
    port = 443 if protocol == "https" else 853
    upstream = forward.Upstream(protocol, host, port)
    retained = Mock()

    async def exchange(wire, url=None):
        return dns.message.make_response(dns.message.from_wire(wire)).to_wire()

    retained.return_value.exchange = exchange
    monkeypatch.setattr(transport, "retained_session", retained)
    monkeypatch.setattr(forward, "_addresses", AsyncMock(return_value=["192.0.2.1"]))
    await forward._endpoint(
        make_upstream_query(QueryKey.make("example.test", "A")),
        upstream,
        "192.0.2.1",
        resolution_context(),
    )
    args = retained.call_args.args
    assert args[:3] == (
        "192.0.2.1",
        port,
        "h3" if protocol == "https" else protocol,
    )
    assert args[3] == expected_sni
    assert retained.call_args.kwargs == {"verify": expected_verify}


@pytest.mark.trio
async def test_forward_falls_back_to_iterative():
    forward.configure([f"dns://127.0.0.1:{free_port()}", "direct"])
    forward.FORWARD_TIMEOUT = 0.05
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("www.example.test", "A")
        assert result.answers[0].records[0].address == "192.0.2.123"
        assert result.trace[0].address == "127.0.0.1"
        assert result.trace[0].protocol == "udp"


@pytest.mark.trio
async def test_bootstrap_skips_pending_upstreams(monkeypatch):
    first = forward.Upstream("https", "first.test", 443)
    second = forward.Upstream("https", "second.test", 443)
    selected = []

    async def candidate(upstream, key, context):
        assert upstream not in context.skip_upstreams, context.skip_upstreams
        selected.append(
            (upstream, {getattr(item, "host", item) for item in context.skip_upstreams})
        )
        if upstream != forward.DIRECT_UPSTREAM:
            await bootstrap.addresses(
                upstream.host,
                skip=context.skip_upstreams | {upstream},
            )
        return ResolutionResult(key, dns.rcode.NOERROR, raw=dns.message.Message())

    async def iterate(key, context):
        assert key.name in {
            dns.name.from_text(first.host),
            dns.name.from_text(second.host),
        }
        await resolver._resolve(QueryKey.make("ns.example.test", "A"), context)
        address = "192.0.2.10" if key.rdtype == dns.rdatatype.A else "2001:db8::10"
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(rrset(key.name, key.rdtype, address),),
        )

    monkeypatch.setattr(resolver, "_resolve_candidate", candidate)
    monkeypatch.setattr(resolver, "_iterate", iterate)
    async with runtime():
        for upstreams, expected in (
            ([first], [forward.DIRECT_UPSTREAM]),
            (
                [first, second],
                [second, forward.DIRECT_UPSTREAM, forward.DIRECT_UPSTREAM],
            ),
        ):
            forward.configure(None)
            forward.configure([f"https://{upstream.host}" for upstream in upstreams])
            if second in upstreams:
                forward.CONFIG["addresses"][second] = ["192.0.2.20"]
            selected.clear()
            with trio.fail_after(1):
                resolved = await bootstrap.addresses(first.host, skip={first})
            assert set(resolved) == {"192.0.2.10", "2001:db8::10"}
            assert Counter(upstream for upstream, _ in selected) == Counter(
                expected * 2
            )
            for upstream, skipped in selected:
                expected_skip = {first.host}
                if upstream == forward.DIRECT_UPSTREAM and second in upstreams:
                    expected_skip.add(second.host)
                assert skipped == expected_skip
            assert resolver._candidate_health(first).delay == resolver.HEALTHY_DELAY


@pytest.mark.trio
async def test_prepare_activates_upstream_without_request_resolution(monkeypatch):
    forward.configure("https://upstream.test")
    upstream = forward.CONFIG["upstreams"][0]
    with pytest.raises(UpstreamError, match="ready"):
        resolver._candidates(resolution_context())
    addresses = AsyncMock(return_value=["192.0.2.53"])
    monkeypatch.setattr(bootstrap, "addresses", addresses)
    await forward.prepare()
    assert await forward._addresses(upstream) == ["192.0.2.53"]
    assert resolver._candidates(resolution_context()) == [upstream]

    async def endpoint(query, _upstream, _address, _context):
        return dns.message.make_response(query)

    monkeypatch.setattr(forward, "_endpoint", endpoint)
    result = await forward.query(
        QueryKey.make("example.test", "A"), resolution_context()
    )
    assert result.rcode == dns.rcode.NOERROR
    assert addresses.await_count == 1
    await forward.prepare()
    assert addresses.await_count == 1
    async with runtime():
        await forward.prepare(refresh=True)
    assert addresses.await_count == 2


@pytest.mark.trio
async def test_prepare_leaves_unresolved_upstreams_inactive(monkeypatch, caplog):
    forward.configure(["https://bad.test", "https://empty.test"])

    async def resolve(host, *, skip):
        if host == "bad.test":
            raise UpstreamError("offline")
        return []

    monkeypatch.setattr(bootstrap, "addresses", resolve)
    await forward.prepare()
    assert forward.CONFIG["addresses"] == {}
    with pytest.raises(UpstreamError, match="ready"):
        resolver._candidates(resolution_context())
    assert "Resolver bad.test address resolution failed: offline" in caplog.text
    assert "Resolver empty.test has no addresses" in caplog.text


@pytest.mark.trio
async def test_upstream_address_refresh_loop(monkeypatch):
    refreshed = trio.Event()

    async def prepare(*, refresh=False):
        assert refresh
        refreshed.set()

    monkeypatch.setattr(forward, "prepare", prepare)
    forward.RESOLVER_REFRESH_INTERVAL = 0
    async with trio.open_nursery() as nursery:
        nursery.start_soon(forward.run)
        with trio.fail_after(1):
            await refreshed.wait()
        nursery.cancel_scope.cancel()


@pytest.mark.trio
async def test_total_failure_preserves_upstream_trace(monkeypatch):
    forward.configure("https://zi.fi")
    forward.CONFIG["addresses"][forward._parse("https://zi.fi")] = ["192.0.2.1"]
    monkeypatch.setattr(forward, "_addresses", AsyncMock(return_value=["192.0.2.1"]))
    monkeypatch.setattr(forward, "_endpoint", AsyncMock(side_effect=trio.TooSlowError))
    iterate = AsyncMock(side_effect=UpstreamError("fallback failed"))
    monkeypatch.setattr(resolver, "_iterate", iterate)
    query = dns.message.make_query("example.test", "A")
    async with runtime():
        response, result = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.SERVFAIL
    assert result.diagnostic == "timeout"
    assert result.trace == (UpstreamStep("zi.fi", "h3", None, None),)
    assert iterate.await_count == 0


@pytest.mark.trio
async def test_local_only_failure(monkeypatch):
    forward.configure("direct")
    monkeypatch.setattr(
        resolver,
        "_iterate",
        AsyncMock(side_effect=UpstreamError("local failed")),
    )
    with pytest.raises(UpstreamError, match="local failed"):
        await resolver._resolve(
            QueryKey.make("example.test", "A"), resolution_context()
        )


@pytest.mark.trio
async def test_local_candidate_order_and_dnssec_locality(monkeypatch):
    forward.configure(["direct", "https://zi.fi"])
    forward.CONFIG["addresses"][forward._parse("https://zi.fi")] = ["192.0.2.1"]
    key = QueryKey.make("example.test", "A")
    context = resolution_context()
    seen = []

    async def iterate(key, context):
        seen.append(context.allow_forward)
        raise UpstreamError("local failed")

    remote = ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(rrset(key.name, "A", "192.0.2.123"),),
        raw=dns.message.Message(),
        trace=(UpstreamStep("zi.fi", "h3", None, None),),
    )
    monkeypatch.setattr(resolver, "_iterate", iterate)
    query_one = AsyncMock(return_value=remote)
    monkeypatch.setattr(forward, "query_one", query_one)
    result = await resolver._resolve(key, context)
    assert seen == [False]
    assert context.allow_forward
    assert result.trace == remote.trace
    assert query_one.await_args.args[0].host == "zi.fi"
    context.allow_forward = False
    assert resolver._candidates(context) == [forward.DIRECT_UPSTREAM]


@pytest.mark.trio
async def test_resolver_uses_forwarded_answer():
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        forward.configure(f"dns://127.0.0.1:{authority.port}")
        result = await resolver.resolve_query("www.example.test", "A")
        assert result.answers[0].records[0].address == "192.0.2.123"
        assert result.trace == (UpstreamStep("127.0.0.1", "udp", None, None),)


@pytest.mark.trio
async def test_forward_alias_result(monkeypatch):
    key = QueryKey.make("alias.test", "A")
    target = "target.test."
    first = ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(rrset(key.name, "CNAME", target),),
        next_name=dns.name.from_text(target),
        raw=dns.message.Message(),
        trace=(UpstreamStep("127.0.0.1", "udp", None, None),),
    )
    second = ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(rrset(target, "A", "192.0.2.123"),),
        raw=dns.message.Message(),
        trace=(UpstreamStep("127.0.0.1", "udp", None, None),),
    )
    monkeypatch.setattr(forward, "query_one", AsyncMock(side_effect=[first, second]))
    forward.configure("dns://127.0.0.1")
    async with runtime():
        result = await resolver.resolve_query(key.name, key.rdtype)
    assert [entry.rdtype for entry in result.answers] == [
        dns.rdatatype.CNAME,
        dns.rdatatype.A,
    ]
    assert result.answers[1].records[0].address == "192.0.2.123"


def test_forward_result_negative_and_secure():
    key = QueryKey.make("missing.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    context = resolution_context()
    upstream = forward.Upstream("udp", "127.0.0.1", 53)
    nxdomain = dns.message.make_response(query)
    nxdomain.set_rcode(dns.rcode.NXDOMAIN)
    nxdomain.flags |= dns.flags.AD
    nxdomain.authority.append(soa("test.").to_rrset(time.monotonic()))
    nxdomain.authority.append(
        dns.rrset.from_text("test.", 60, "IN", "NSEC", "next.test. A RRSIG NSEC")
    )
    result = forward._result(key, nxdomain, upstream, context)
    assert result.raw is nxdomain
    assert result.secure_now()
    negative = STATE.nxdomain[NegativeKey(key.name, key.rdclass)]
    assert negative.validation == "secure"
    assert negative.proofs

    nodata = dns.message.make_response(query)
    nodata.authority.append(soa("test.").to_rrset(time.monotonic()))
    forward._result(key, nodata, upstream, context)
    assert STATE.nodata[key].validation == "insecure"

    other = QueryKey.make("other.test", "A")
    other_query = dns.message.make_query(other.name, other.rdtype)
    empty = dns.message.make_response(other_query)
    empty.set_rcode(dns.rcode.NXDOMAIN)
    forward._result(other, empty, upstream, context)
    assert NegativeKey(other.name, other.rdclass) not in STATE.nxdomain

    positive = dns.message.make_response(query)
    positive.answer.append(dns.rrset.from_text(key.name, 60, "IN", "A", "192.0.2.123"))
    positive.authority.append(soa("test.").to_rrset(time.monotonic()))
    forward._result(key, positive, upstream, context)

    zero_key = QueryKey.make("zero.test", "A")
    zero_query = dns.message.make_query(zero_key.name, zero_key.rdtype)
    zero = dns.message.make_response(zero_query)
    zero.set_rcode(dns.rcode.NXDOMAIN)
    zero.authority.append(soa("zero.test.", ttl=0).to_rrset(time.monotonic()))
    forward._result(zero_key, zero, upstream, context)


def test_http_errors(monkeypatch):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    upstream = forward.Upstream("http", "127.0.0.1", 80)

    class Response:
        status = 503

    class Connection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", Connection)
    with pytest.raises(UpstreamError, match="HTTP 503"):
        forward._http_sync(query, upstream, "127.0.0.1", 1)

    class FailingConnection(Connection):
        def request(self, *args, **kwargs):
            raise http.client.HTTPException("bad request")

    monkeypatch.setattr(http.client, "HTTPConnection", FailingConnection)
    with pytest.raises(UpstreamError, match="bad request"):
        forward._http_sync(query, upstream, "127.0.0.1", 1)


@pytest.mark.trio
async def test_forward_response_validation(monkeypatch):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    response = dns.message.make_response(query)
    response.id ^= 1
    udp = AsyncMock(return_value=response)
    monkeypatch.setattr(transport, "udp_exchange", udp)
    upstream = forward.Upstream("udp", "127.0.0.1", 53)
    with pytest.raises(UpstreamError, match="does not match"):
        await forward._endpoint(query, upstream, "127.0.0.1", resolution_context())
    response.id = query.id
    response.set_rcode(dns.rcode.SERVFAIL)
    with pytest.raises(UpstreamError, match="SERVFAIL"):
        await forward._endpoint(query, upstream, "127.0.0.1", resolution_context())
    assert udp.await_count == 2


@pytest.mark.trio
async def test_attempt_unexpected_error_is_reported(monkeypatch):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    upstream = forward.Upstream("udp", "127.0.0.1", 53)
    monkeypatch.setattr(
        forward, "_endpoint", AsyncMock(side_effect=RuntimeError("boom"))
    )
    send, receive = trio.open_memory_channel(1)
    await forward._attempt(query, upstream, "127.0.0.1", resolution_context(), send)
    succeeded, error, address = await receive.receive()
    assert not succeeded
    assert isinstance(error, RuntimeError)
    assert address == "127.0.0.1"


@pytest.mark.trio
async def test_forward_tcp_truncation(monkeypatch):
    monkeypatch.setattr(random, "take", lambda count: b"\x01" * count)
    key = QueryKey.make("MiXeD.Example.TEST.", "A")
    query = make_upstream_query(key, randomize_case=True)
    truncated = dns.message.make_response(query)
    truncated.flags |= dns.flags.TC
    udp = AsyncMock(return_value=truncated)
    tcp = AsyncMock(
        side_effect=lambda tcp_query, *_, **__: dns.message.make_response(tcp_query)
    )
    monkeypatch.setattr(transport, "udp_exchange", udp)
    monkeypatch.setattr(transport, "tcp_exchange", tcp)
    upstream = forward.Upstream("udp", "127.0.0.1", 53)
    result = await forward._endpoint(query, upstream, "127.0.0.1", resolution_context())
    assert result.rcode() == dns.rcode.NOERROR
    assert udp.await_args.args[0].question[0].name.to_text() == "MIXED.EXAMPLE.TEST."
    assert tcp.await_args.args[0].question[0].name == key.name


@pytest.mark.trio
async def test_direct_udp_case_randomization_and_tcp_fallback(monkeypatch):
    monkeypatch.setattr(random, "take", lambda count: b"\x01" * count)
    key = QueryKey.make("MiXeD.Example.TEST.", "A")
    questions = []

    async def udp(query, _address, _context):
        questions.append(query.question[0].name.to_text())
        response = dns.message.make_response(query)
        response.flags |= dns.flags.TC
        return response

    async def tcp(query, _address, _context):
        questions.append(query.question[0].name.to_text())
        return dns.message.make_response(query)

    monkeypatch.setattr(transport, "_udp_exchange", udp)
    monkeypatch.setattr(transport, "_tcp_exchange", tcp)
    result = await transport._attempt(
        key,
        transport.UpstreamEndpoint("192.0.2.1", "udp"),
        resolution_context(),
        None,
    )
    assert result.response.rcode() == dns.rcode.NOERROR
    assert result.protocol == "tcp"
    assert questions == ["MIXED.EXAMPLE.TEST.", "mixed.example.test."]


@pytest.mark.trio
async def test_forward_races_addresses_without_cancelling_slow_attempts(monkeypatch):
    upstream = forward.Upstream("udp", "upstream.test", 53)
    forward.configure(upstream.host)
    forward.CONFIG["addresses"][upstream] = ["slow", "fast"]
    key = QueryKey.make("example.test", "A")
    response = dns.message.make_response(make_upstream_query(key))
    response.answer.append(dns.rrset.from_text(key.name, 60, "IN", "A", "192.0.2.123"))
    finished = trio.Event()

    async def endpoint(_query, _upstream, address, _context):
        if address == "slow":
            try:
                await trio.sleep(0.05)
            finally:
                finished.set()
        return response

    monkeypatch.setattr(
        forward,
        "_addresses",
        AsyncMock(return_value=["slow", "fast"]),
    )
    monkeypatch.setattr(forward, "_endpoint", endpoint)
    with trio.fail_after(1):
        result = await forward.query(key, resolution_context())
    assert result.trace[0].address == "upstream.test"
    await finished.wait()
    assert STATE.answers[key].records[0].address == "192.0.2.123"


@pytest.mark.trio
async def test_dot_connection_reuse(monkeypatch):
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        service = await start_service(nursery)
        forward.configure(f"dot://127.0.0.1:{service.encrypted_port}")
        monkeypatch.setattr(
            forward, "_addresses", AsyncMock(return_value=["127.0.0.1"])
        )
        monkeypatch.setattr(
            resolver,
            "resolve_query",
            AsyncMock(
                return_value=ResolutionResult(
                    QueryKey.make("example.test", "A"),
                    dns.rcode.NOERROR,
                    answers=(rrset("example.test", "A", "192.0.2.123"),),
                    raw=dns.message.Message(),
                )
            ),
        )
        key = QueryKey.make("example.test", "A")
        for _ in range(2):
            result = await forward.query(key, resolution_context())
            assert result.answers[0].records[0].address == "192.0.2.123"
        pool = transport._service().pool
        assert len(pool.sessions) == 1
        await transport.close_encrypted_sessions()
        assert not pool.sessions and not pool.workers


@pytest.mark.trio
async def test_https_pipelining(monkeypatch):
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        service = await start_service(nursery, https=True)

        async def answer(key, _rdtype, _rdclass, **_kwargs):
            return ResolutionResult(
                QueryKey.make(key, "A"),
                dns.rcode.NOERROR,
                answers=(rrset(key, "A", "192.0.2.123"),),
                raw=dns.message.Message(),
            )

        monkeypatch.setattr(resolver, "resolve_query", AsyncMock(side_effect=answer))
        forward.configure(f"https://127.0.0.1:{service.https_port}/dns-query")
        monkeypatch.setattr(
            forward, "_addresses", AsyncMock(return_value=["127.0.0.1"])
        )
        async with trio.open_nursery() as tasks:
            for index in range(12):
                tasks.start_soon(
                    forward.query,
                    QueryKey.make(f"host-{index}.example.test", "A"),
                    resolution_context(),
                )
        pool = transport._service().pool
        assert len(pool.sessions) == 1
        assert STATE.stats["upstream_doh_queries"] == 12
        await transport.close_encrypted_sessions()
        assert not pool.sessions and not pool.workers
