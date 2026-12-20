from __future__ import annotations

import http.client
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
import trio

from namerite import __main__ as cli
from dns.quic._common import UnexpectedEOF

from namerite import forward, resolver, transport
from namerite.model import (
    NegativeKey,
    QueryKey,
    ResolutionResult,
    UpstreamError,
    UpstreamStep,
)
from namerite.state import STATE, DoqSession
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
    for argv in (
        ["-r", "1.1.1.1"],
        ["serve", "-r", "1.1.1.1"],
        ["-r", "1.1.1.1", "resolve", "example.com"],
        ["resolve", "-r", "1.1.1.1", "example.com"],
    ):
        args = cli._parser().parse_args(argv)
        assert args.resolver == ["1.1.1.1"]
        assert args.command in {"serve", "resolve"}


@pytest.mark.parametrize(
    "value",
    ["ftp://localhost", "dot://", "dot://localhost:0", "https://user:pass@host"],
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

    async def query_upstream(_key, _query, upstream, _context):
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
    assert not forward.CONFIG["upstreams"]
    assert not forward.CONFIG["health"]


@pytest.mark.trio
async def test_all_upstreams_backing_off():
    upstream = forward.Upstream("udp", "192.0.2.1", 53)
    forward.configure(upstream.host)
    forward.CONFIG.setdefault("health", {})[upstream] = (1, time.monotonic() + 60)
    with pytest.raises(UpstreamError, match="backing off"):
        await forward.query(QueryKey.make("example.test", "A"), resolution_context())


@pytest.mark.trio
@pytest.mark.parametrize("kind", ["udp", "dot", "doq", "http", "https"])
async def test_forward_protocols(kind, monkeypatch):
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        key = QueryKey.make("example.test", "A")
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
        assert forwarded.trace == (
            UpstreamStep(
                "127.0.0.1",
                "doh" if kind in {"http", "https"} else kind,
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
async def test_forward_falls_back_to_iterative():
    forward.configure(f"dns://127.0.0.1:{free_port()}")
    forward.FORWARD_TIMEOUT = 0.05
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("www.example.test", "A")
        assert result.answers[0].records[0].address == "192.0.2.123"
        assert result.trace[0].address == "127.0.0.1"
        assert result.trace[0].protocol == "udp"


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
    monkeypatch.setattr(forward, "query", AsyncMock(side_effect=[first, second]))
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
    result = forward._result(key, nxdomain, upstream, "127.0.0.1", context)
    assert result.raw is nxdomain
    assert result.secure_now()
    negative = STATE.nxdomain[NegativeKey(key.name, key.rdclass)]
    assert negative.validation == "secure"
    assert negative.proofs

    nodata = dns.message.make_response(query)
    nodata.authority.append(soa("test.").to_rrset(time.monotonic()))
    forward._result(key, nodata, upstream, "127.0.0.1", context)
    assert STATE.nodata[key].validation == "insecure"

    other = QueryKey.make("other.test", "A")
    other_query = dns.message.make_query(other.name, other.rdtype)
    empty = dns.message.make_response(other_query)
    empty.set_rcode(dns.rcode.NXDOMAIN)
    forward._result(other, empty, upstream, "127.0.0.1", context)
    assert NegativeKey(other.name, other.rdclass) not in STATE.nxdomain

    positive = dns.message.make_response(query)
    positive.answer.append(dns.rrset.from_text(key.name, 60, "IN", "A", "192.0.2.123"))
    positive.authority.append(soa("test.").to_rrset(time.monotonic()))
    forward._result(key, positive, upstream, "127.0.0.1", context)

    zero_key = QueryKey.make("zero.test", "A")
    zero_query = dns.message.make_query(zero_key.name, zero_key.rdtype)
    zero = dns.message.make_response(zero_query)
    zero.set_rcode(dns.rcode.NXDOMAIN)
    zero.authority.append(soa("zero.test.", ttl=0).to_rrset(time.monotonic()))
    forward._result(zero_key, zero, upstream, "127.0.0.1", context)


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
    monkeypatch.setattr(forward.dns.asyncquery, "udp", AsyncMock(return_value=response))
    upstream = forward.Upstream("udp", "127.0.0.1", 53)
    with pytest.raises(UpstreamError, match="does not match"):
        await forward._endpoint(query, upstream, "127.0.0.1", resolution_context())
    response.id = query.id
    response.set_rcode(dns.rcode.SERVFAIL)
    with pytest.raises(UpstreamError, match="SERVFAIL"):
        await forward._endpoint(query, upstream, "127.0.0.1", resolution_context())
    assert STATE.stats["upstream_udp_queries"] == 2


@pytest.mark.trio
async def test_forward_tcp_truncation(monkeypatch):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    truncated = dns.message.make_response(query)
    truncated.flags |= dns.flags.TC
    response = dns.message.make_response(query)
    monkeypatch.setattr(
        forward.dns.asyncquery, "udp", AsyncMock(return_value=truncated)
    )
    monkeypatch.setattr(forward.dns.asyncquery, "tcp", AsyncMock(return_value=response))
    upstream = forward.Upstream("udp", "127.0.0.1", 53)
    result = await forward._endpoint(query, upstream, "127.0.0.1", resolution_context())
    assert result is response
    assert STATE.stats["upstream_udp_queries"] == 1
    assert STATE.stats["upstream_tcp_queries"] == 1


@pytest.mark.trio
async def test_forward_races_addresses_and_cancels_slow_attempts(monkeypatch):
    upstream = forward.Upstream("udp", "upstream.test", 53)
    forward.configure(upstream.host)
    key = QueryKey.make("example.test", "A")
    response = dns.message.make_response(make_upstream_query(key))
    cancelled = trio.Event()

    async def endpoint(_query, _upstream, address, _context):
        if address == "slow":
            try:
                await trio.sleep(10)
            finally:
                cancelled.set()
        return response

    monkeypatch.setattr(
        forward,
        "_addresses",
        AsyncMock(return_value=["slow", "fast"]),
    )
    monkeypatch.setattr(forward, "_endpoint", endpoint)
    with trio.fail_after(1):
        result = await forward.query(key, resolution_context())
    assert result.trace[0].address == "fast"
    assert cancelled.is_set()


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
        original = trio.open_ssl_over_tcp_stream
        calls = 0

        async def connect(*args, **kwargs):
            nonlocal calls
            calls += 1
            return await original(*args, **kwargs)

        monkeypatch.setattr(forward.trio, "open_ssl_over_tcp_stream", connect)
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
        assert calls == 1
        await transport.close_encrypted_sessions()
        assert not forward.CONFIG["dot_connections"]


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
        assert len(STATE.doq_managers) == 1
        assert STATE.stats["upstream_doh_queries"] == 12
        await transport.close_encrypted_sessions()
        assert not STATE.doq_managers


@pytest.mark.trio
async def test_early_data_stream():
    connection = object.__new__(transport._DoqConnection)
    connection._connection = SimpleNamespace(
        tls=SimpleNamespace(_early_data_offered=True),
        get_next_available_stream_id=lambda _bidirectional: 7,
    )
    connection._streams = {}
    connection._done = False
    stream = await connection.make_stream(0)
    assert stream.id() == 7
    connection._done = True
    with pytest.raises(UnexpectedEOF):
        await connection.make_stream(0)
    connection._done = False
    connection._connection.tls._early_data_offered = False
    connection._handshake_complete = trio.Event()
    with pytest.raises(dns.exception.Timeout):
        await connection.make_stream(0)


@pytest.mark.trio
async def test_doq_manager_retained_after_connection_error(monkeypatch):
    manager = transport._DoqManager(STATE.runtime.nursery)
    ticket = object()
    manager._session_tickets[("127.0.0.1", 853)] = ticket
    connection = SimpleNamespace(close=AsyncMock())
    key = transport._doq_key("127.0.0.1", 853)
    STATE.doq_managers[key] = DoqSession(manager, connection)
    monkeypatch.setattr(
        transport.dns.asyncquery,
        "quic",
        AsyncMock(side_effect=dns.exception.Timeout),
    )
    with pytest.raises(dns.exception.Timeout):
        await transport._doq_exchange(
            QueryKey.make("example.test", "A"),
            "127.0.0.1",
            resolution_context(),
        )
    connection.close.assert_awaited_once()
    assert STATE.doq_managers[key].manager is manager
    assert manager._session_tickets[("127.0.0.1", 853)] is ticket


@pytest.mark.trio
async def test_retained_stream_helpers_and_stale_close():
    class Transport:
        socket = SimpleNamespace(
            getpeername=lambda: ("peer", 1),
            getsockname=lambda: ("local", 2),
        )

    class Stream:
        def __init__(self):
            self.transport_stream = Transport()
            self.certificate = "certificate"
            self.sent = []
            self.closed = False

        async def send_all(self, data):
            self.sent.append(data)

        async def receive_some(self, size):
            return b"x" * size

        async def aclose(self):
            self.closed = True

    raw = Stream()
    stream = forward._RetainedStream(raw)
    await stream.sendall(b"a", None)
    await stream.sendall(b"b", 0.01)
    assert await stream.recv(1, None) == b"x"
    assert await stream.recv(2, 0.01) == b"xx"
    assert await stream.getpeername() == ("peer", 1)
    assert await stream.getsockname() == ("local", 2)
    assert await stream.getpeercert(0) == "certificate"
    async with stream as current:
        assert current is stream
    assert raw.closed
    session = forward.DotSession(stream, trio.Lock())
    await forward._close_dot_session(("other", 1), session)


@pytest.mark.trio
async def test_dot_error_closes_session(monkeypatch):
    class Stream:
        def __init__(self):
            self.closed = False

        async def aclose(self):
            self.closed = True

    raw = Stream()
    session = forward.DotSession(forward._RetainedStream(raw), trio.Lock())
    forward.CONFIG["dot_connections"] = {("127.0.0.1", 853): session}
    monkeypatch.setattr(forward, "_dot_connection", AsyncMock(return_value=session))
    mock_tls = AsyncMock(side_effect=UpstreamError("failed"))
    monkeypatch.setattr(forward.dns.asyncquery, "tls", mock_tls)
    with pytest.raises(UpstreamError):
        await forward._endpoint(
            dns.message.make_query("example.test", "A"),
            forward.Upstream("dot", "127.0.0.1", 853),
            "127.0.0.1",
            resolution_context(),
        )
    assert raw.closed
    assert not forward.CONFIG["dot_connections"]
