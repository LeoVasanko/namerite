from __future__ import annotations

import time
from unittest.mock import AsyncMock

import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
import trio

from namerite import adblock, adguard, forward, resolver, server, transport, wire
from namerite.model import (
    InvalidResponseError,
    QueryKey,
    ResolutionError,
    ResolutionLimitError,
    ResolutionOptions,
    ResolutionTimeoutError,
    UnexpectedResolutionError,
    UpstreamError,
)
from namerite.state import STATE
from tests.support import (
    PORT_OVERRIDES,
    LocalAuthoritative,
    delegation,
    fast_resolution,
    resolution_context,
    rrset,
    runtime,
    soa,
    use_udp_only,
)


def prepare(authority):
    PORT_OVERRIDES[53] = authority.port
    fast_resolution()
    STATE.delegations[dns.name.root] = delegation()
    use_udp_only()


@pytest.mark.trio
async def test_cached_hit_skips_flight_scheduling():
    resolver.DNSSEC = False
    entry = rrset("cached.test", "A", "192.0.2.1")
    STATE.answers[entry.key] = entry

    class NoTasks:
        def start_soon(self, *args):
            raise AssertionError("cached hit scheduled a flight")

    STATE.runtime.nursery = NoTasks()
    result = await resolver.resolve_query("cached.test", "A")
    assert result.answers == (entry,)
    assert entry.last_used > 0
    last_used = entry.last_used
    internal = await resolver.resolve_query(
        "cached.test", "A", options=ResolutionOptions(purpose="internal", dnssec=False)
    )
    assert internal.answers == (entry,)
    assert entry.last_used == last_used
    assert resolver.cached_query("cached.test", "A").answers == (entry,)
    assert STATE.stats["resolution_queries"] == 3
    assert STATE.cache_hit_rate == 1.0
    direct = await resolver._resolve(entry.key, resolution_context())
    assert direct.answers == (entry,)


@pytest.mark.trio
async def test_force_refresh_bypasses_cached_fast_path(monkeypatch):
    key = QueryKey.make("cached.test", "A")
    STATE.answers[key] = rrset(key.name, "A", "192.0.2.1")
    refreshed = resolver.ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(rrset(key.name, "A", "192.0.2.2"),),
        raw=dns.message.Message(),
    )

    async def iterate(*args):
        return refreshed

    monkeypatch.setattr(resolver, "_iterate", iterate)
    async with runtime():
        result = await resolver.resolve_query(
            key.name,
            key.rdtype,
            options=ResolutionOptions(force_refresh=True, dnssec=False),
        )
    assert result.answers == refreshed.answers
    assert result.raw is refreshed.raw
    assert STATE.stats["resolution_queries"] == 1
    assert STATE.cache_hit_rate == pytest.approx(0.99)


def test_cache_hit_decay_and_report_interval(monkeypatch):
    reports = []
    monkeypatch.setattr(
        resolver.access, "log_cache_stats", lambda: reports.append(STATE.cache_hit_rate)
    )
    for _ in range(100):
        resolver._record_resolution(0.0)
    assert STATE.cache_hit_rate == pytest.approx(resolver.CACHE_HIT_DECAY**100)
    assert STATE.stats["resolution_queries"] == 100
    assert reports == [pytest.approx(STATE.cache_hit_rate)]


@pytest.mark.trio
async def test_resolved_answer_and_cache():
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        first = await resolver.resolve_query("WWW.Example.TEST", "A")
        assert first.answers[0].records[0].address == "192.0.2.123"
        assert first.trace[0].nsname == dns.name.from_text("ns.root.test.")
        last_used = first.answers[0].last_used
        second = await resolver.resolve_query("www.example.test", "A")
        assert second.raw is None
        assert second.answers[0].last_used >= last_used
        assert len(authority.queries) == 3
        assert resolver.cached_query("www.example.test", "A") is not None
        assert resolver._one_more_label(
            dns.name.root, dns.name.from_text("www.example.test.")
        ) == dns.name.from_text("test.")
        assert resolver._one_more_label(
            dns.name.from_text("example.test."), dns.name.from_text("example.test.")
        ) == dns.name.from_text("example.test.")


@pytest.mark.trio
async def test_negative_answers_are_cached():
    async def handler(query):
        name = query.question[0].name
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if name == dns.name.from_text("missing.test."):
            response.set_rcode(dns.rcode.NXDOMAIN)
        response.authority.append(soa(".").to_rrset(time.monotonic()))
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        missing = await resolver.resolve_query("missing.test", "A")
        assert missing.rcode == dns.rcode.NXDOMAIN
        assert missing.authority[0].rdtype == dns.rdatatype.SOA
        empty = await resolver.resolve_query("empty.test", "A")
        assert empty.rcode == dns.rcode.NOERROR
        await resolver.resolve_query("missing.test", "A")
        await resolver.resolve_query("empty.test", "A")
        assert len(authority.queries) == 4


@pytest.mark.trio
async def test_cname_and_dname_resolution():
    async def handler(query):
        name = query.question[0].name.canonicalize().to_text()
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if name == "alias.test.":
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "CNAME", "target.test.")
            )
        elif name == "www.example.test.":
            response.answer.append(
                dns.rrset.from_text("example.test.", 60, "IN", "DNAME", "example.net.")
            )
        else:
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.8")
            )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        alias = await resolver.resolve_query("alias.test", "A")
        assert [entry.rdtype for entry in alias.answers] == [
            dns.rdatatype.CNAME,
            dns.rdatatype.A,
        ]
        dname = await resolver.resolve_query("www.example.test", "A")
        assert [entry.rdtype for entry in dname.answers] == [
            dns.rdatatype.DNAME,
            dns.rdatatype.CNAME,
            dns.rdatatype.A,
        ]
        direct = await resolver.resolve_query("alias.test", "CNAME")
        assert direct.answers[0].rdtype == dns.rdatatype.CNAME


@pytest.mark.trio
async def test_referral_with_glue_and_nameserver_address_resolution():
    delegated = False

    async def handler(query):
        nonlocal delegated
        name = query.question[0].name
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if name == dns.name.from_text("ns.other.test."):
            if query.question[0].rdtype == dns.rdatatype.A:
                response.answer.append(
                    dns.rrset.from_text(name, 60, "IN", "A", "127.0.0.1")
                )
            else:
                response.authority.append(soa(".").to_rrset(time.monotonic()))
        elif name == dns.name.from_text("www.child.test.") and not delegated:
            delegated = True
            response.authority.append(
                dns.rrset.from_text("child.test.", 60, "IN", "NS", "ns.other.test.")
            )
        else:
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.44")
            )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("www.child.test", "A")
        assert result.answers[0].records[0].address == "192.0.2.44"
        assert delegated
        assert dns.name.from_text("child.test.") in STATE.delegations


@pytest.mark.trio
async def test_referral_with_glue():
    async def handler(query):
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        name = query.question[0].name
        if name == dns.name.from_text("child.test."):
            response.authority.append(
                dns.rrset.from_text("child.test.", 60, "IN", "NS", "ns.child.test.")
            )
            response.additional.append(
                dns.rrset.from_text("ns.child.test.", 60, "IN", "A", "127.0.0.1")
            )
        elif name == dns.name.from_text("www.child.test."):
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.45")
            )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("www.child.test", "A")
        assert result.answers[0].records[0].address == "192.0.2.45"
        assert result.trace[-1].zone == dns.name.from_text("child.test.")


@pytest.mark.trio
async def test_stale_answer_and_unexpected_resolution_error(monkeypatch, caplog):
    async with runtime() as nursery:
        authority = await LocalAuthoritative(lambda _: None).start(nursery)
        prepare(authority)
        key = QueryKey.make("stale.test", "A")
        entry = rrset(key.name, "A", "192.0.2.66", ttl=1)
        entry.expires_at = time.monotonic() - 1
        STATE.answers[key] = entry
        result = await resolver.resolve_query(key.name, key.rdtype)
        assert result.stale
        assert result.answers[0].remaining_ttl(time.monotonic(), stale=True) == 0
        assert resolver.cached_query(key.name, key.rdtype).stale
        query = dns.message.make_query(key.name, key.rdtype)
        response = wire.build_response(query, result, tcp=False)
        assert response.answer[0].ttl == 0
        assert STATE.stats["upstream_udp_queries"] == 0
        STATE.answers.clear()

        async def fail(*args):
            raise RuntimeError("injected test failure")

        monkeypatch.setattr(resolver, "_iterate", fail)
        with pytest.raises(UnexpectedResolutionError, match="injected test failure"):
            await resolver.resolve_query("unexpected.test", "A")
        assert "injected test failure" in caplog.text


@pytest.mark.trio
async def test_inflight_sharing_and_client_timeout(monkeypatch):
    release = trio.Event()
    calls = 0

    async def slow(key, context):
        nonlocal calls
        calls += 1
        await release.wait()
        return resolver.ResolutionResult(
            key, dns.rcode.NOERROR, raw=dns.message.Message()
        )

    async with runtime() as nursery:
        monkeypatch.setattr(resolver, "_iterate", slow)
        results = []

        async def resolve(name):
            results.append(await resolver.resolve_query(name, "A"))

        nursery.start_soon(resolve, "shared.test")
        nursery.start_soon(resolve, "shared.test")
        await trio.testing.wait_all_tasks_blocked()
        release.set()
        await trio.testing.wait_all_tasks_blocked()
        assert len(results) == 2
        assert calls == 1
        release = trio.Event()
        resolver.CLIENT_TIMEOUT = 0.01
        with pytest.raises(ResolutionTimeoutError):
            await resolver.resolve_query("timeout.test", "A")
        release.set()
        await trio.testing.wait_all_tasks_blocked()
        assert not STATE.inflight


@pytest.mark.trio
async def test_prime_root_and_delegation_refresh(monkeypatch):
    async def handler(query):
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        response.answer.append(
            dns.rrset.from_text(".", 60, "IN", "NS", "ns.root.test.")
        )
        response.additional.append(
            dns.rrset.from_text("ns.root.test.", 60, "IN", "A", "127.0.0.1")
        )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        monkeypatch.setattr(resolver, "ROOT_HINT_DELEGATION", delegation())
        result = await resolver.prime_root()
        assert result.rcode == dns.rcode.NOERROR
        assert STATE.stats["root_priming_successes"] == 1
        assert await resolver.refresh_delegation(".") is None


@pytest.mark.trio
async def test_resolution_limits_and_invalid_referrals():
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        resolver.MAX_RESOLUTION_STEPS = 0
        with pytest.raises(ResolutionLimitError):
            await resolver.resolve_query("limited.test", "A")
        resolver.MAX_RESOLUTION_STEPS = 10

        async def bad_referral(query):
            response = dns.message.make_response(query)
            response.authority.append(
                dns.rrset.from_text("outside.test.", 60, "IN", "NS", "ns.outside.test.")
            )
            return response

        authority.handler = bad_referral
        with pytest.raises(UpstreamError):
            await resolver.resolve_query("invalid.test", "A")


@pytest.mark.trio
async def test_server_expired_answer_schedules_refresh(monkeypatch):
    key = QueryKey.make("expired.test", "A")
    entry = rrset(key.name, "A", "192.0.2.1", ttl=1)
    entry.expires_at = time.monotonic() - 1
    result = resolver.ResolutionResult(
        key, dns.rcode.NOERROR, answers=(entry,), stale=True
    )
    refreshes = []

    async def resolve(*args):
        return result

    monkeypatch.setattr(server.resolver, "resolve_query", resolve)
    monkeypatch.setattr(server.maintenance, "refresh_used", refreshes.append)
    query = dns.message.make_query(key.name, key.rdtype)
    response, _ = await server.handle_request(query, tcp=False)
    assert response.answer[0].ttl == 0
    assert refreshes == [key]


@pytest.mark.trio
async def test_server_request_validation_and_cached_answers():
    fast_resolution()
    query = dns.message.make_query("example.test", "A")
    query.flags |= dns.opcode.IQUERY << 11
    response, result = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.NOTIMP and result is None
    assert (await server.handle_message(query, tcp=False)).rcode() == dns.rcode.NOTIMP
    query = dns.message.make_query("example.test", "AXFR")
    response, _ = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.REFUSED
    query = dns.message.make_query("example.test", "A", rdclass="CH")
    response, _ = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.REFUSED
    query = dns.message.make_query("example.test", "ANY")
    response, result = await server.handle_request(query, tcp=False)
    assert result.answers[0].rdtype == dns.rdatatype.HINFO
    query = dns.message.make_query("missing.test", "A")
    query.flags &= ~dns.flags.RD
    response, _ = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.REFUSED
    STATE.answers[QueryKey.make("cached.test", "A")] = rrset(
        "cached.test", "A", "192.0.2.1"
    )
    query = dns.message.make_query("cached.test", "A")
    query.flags &= ~dns.flags.RD
    response, result = await server.handle_request(query, tcp=False)
    assert response.rcode() == dns.rcode.NOERROR
    assert result is not None
    malformed = server.formerr_wire(b"\x01")
    assert dns.message.from_wire(malformed).rcode() == dns.rcode.FORMERR


def activate_adblock(data: bytes) -> None:
    filters = adguard.parse(data, include_combined=False).filters
    adblock.CONFIG["runtime"] = adblock.Runtime(filters, {})


@pytest.mark.trio
async def test_cname_target_is_blocked_before_querying_target():
    async def handler(query):
        name = query.question[0].name.canonicalize().to_text()
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if name == "benign.test.":
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "CNAME", "middle.test.")
            )
        elif name == "middle.test.":
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "CNAME", "ads.tracker.test.")
            )
        else:
            response.answer.append(
                dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.8")
            )
        return response

    activate_adblock(b"||tracker.test^\n")
    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("benign.test", "A")
    assert result.blocked
    assert result.rcode == dns.rcode.NXDOMAIN
    assert [entry.name.to_text() for entry in result.answers] == [
        "benign.test.",
        "middle.test.",
    ]
    queried = {
        query.question[0].name.canonicalize().to_text() for query in authority.queries
    }
    assert "benign.test." in queried
    assert "middle.test." in queried
    assert "ads.tracker.test." not in queried


@pytest.mark.trio
async def test_cname_cached_chain_is_blocked_after_filter_update():
    async def handler(query):
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        if query.question[0].name == dns.name.from_text("cached-alias.test."):
            response.answer.append(
                dns.rrset.from_text(
                    query.question[0].name,
                    60,
                    "IN",
                    "CNAME",
                    "ads.tracker.test.",
                )
            )
        else:
            response.answer.append(
                dns.rrset.from_text(
                    query.question[0].name,
                    60,
                    "IN",
                    "A",
                    "192.0.2.8",
                )
            )
        return response

    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("cached-alias.test", "A")
        assert not result.blocked
        activate_adblock(b"||tracker.test^\n")
        query_count = len(authority.queries)
        cached = resolver.cached_query("cached-alias.test", "A")
        assert cached.blocked
        assert cached.rcode == dns.rcode.NXDOMAIN
        assert len(cached.answers) == 1
        assert cached.answers[0].rdtype == dns.rdatatype.CNAME
        assert len(authority.queries) == query_count


@pytest.mark.trio
async def test_cname_single_response_drops_records_after_blocked_target():
    async def handler(query):
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        response.answer.extend(
            (
                dns.rrset.from_text(
                    query.question[0].name,
                    60,
                    "IN",
                    "CNAME",
                    "ads.tracker.test.",
                ),
                dns.rrset.from_text(
                    "ads.tracker.test.",
                    60,
                    "IN",
                    "A",
                    "192.0.2.8",
                ),
            )
        )
        return response

    activate_adblock(b"||tracker.test^\n")
    async with runtime() as nursery:
        authority = await LocalAuthoritative(handler).start(nursery)
        prepare(authority)
        result = await resolver.resolve_query("single-response.test", "A")
    assert result.blocked
    assert [entry.rdtype for entry in result.answers] == [dns.rdatatype.CNAME]


@pytest.mark.trio
async def test_cname_forwarded_and_cached_steps_are_blocked(monkeypatch):
    activate_adblock(b"||tracker.test^\n")
    key = QueryKey.make("forwarded.test", "A")
    alias = rrset(key.name, "CNAME", "ads.tracker.test.")
    upstream = forward.Upstream("https", "upstream.test", 443)
    forward.CONFIG["upstreams"] = [upstream]
    forward.CONFIG["addresses"] = {upstream: ["192.0.2.1"]}
    monkeypatch.setattr(
        forward,
        "query_one",
        AsyncMock(
            return_value=resolver.ResolutionResult(
                key,
                dns.rcode.NOERROR,
                answers=(alias,),
                next_name=dns.name.from_text("ads.tracker.test."),
            )
        ),
    )
    result = await resolver._resolve(key, resolution_context())
    assert result.blocked
    assert result.answers == (alias,)
    forward.CONFIG.clear()
    cached_key = QueryKey.make("cached-step.test", "A")
    cached_alias = rrset(cached_key.name, "CNAME", "ads.tracker.test.")
    STATE.answers[cached_alias.key] = cached_alias
    result = await resolver._resolve(cached_key, resolution_context())
    assert result.blocked
    assert result.answers == (cached_alias,)
    direct = await resolver._resolve(
        QueryKey.make("ads.tracker.test", "A"),
        resolution_context(),
    )
    assert direct.blocked
    assert not direct.answers
