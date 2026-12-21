from __future__ import annotations

import time
from unittest.mock import AsyncMock

import dns.message
import dns.rcode
import pytest
import trio

from namerite import access, resolver, server
from namerite.model import QueryKey, ResolutionOptions, ResolutionResult
from namerite.state import STATE
from namerite.wire import build_response
from tests.support import rrset, runtime


def test_bucket_refill_and_client_isolation(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(access.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(access, "RATE_LIMIT_CAPACITY", 2.0)
    monkeypatch.setattr(access, "RATE_LIMIT_REFILL", 10.0)
    client = "192.0.2.1"
    other = "192.0.2.2"

    assert access.allowed(client)
    assert access.allowed(client)
    assert not access.allowed(client)
    assert access.allowed(other)

    now[0] += 0.05
    assert not access.allowed(client)
    now[0] += 0.05
    assert access.allowed(client)

    now[0] += 0.5
    assert access.allowed(client)
    assert access.allowed(client)
    assert not access.allowed(client)


def test_bucket_localhost_is_exempt(monkeypatch):
    monkeypatch.setattr(access, "RATE_LIMIT_CAPACITY", 0.0)
    monkeypatch.setattr(access, "RATE_LIMIT_REFILL", 0.0)
    assert access.allowed("127.0.0.1")
    assert access.allowed("::1")
    assert access.allowed(None)
    assert not STATE.rate_limits


def result_for(key):
    return ResolutionResult(key, dns.rcode.NOERROR, raw=dns.message.Message())


@pytest.mark.trio
async def test_cached_and_blocked_queries_do_not_consume_tokens(monkeypatch):
    monkeypatch.setattr(access, "RATE_LIMIT_CAPACITY", 1.0)
    monkeypatch.setattr(access, "RATE_LIMIT_REFILL", 0.0)
    entry = rrset("cached.test", "A", "192.0.2.1")
    STATE.answers[entry.key] = entry
    client = "192.0.2.1"

    async def unexpected(key, context):
        raise AssertionError("upstream resolution was not expected")

    monkeypatch.setattr(resolver, "_race_candidates", unexpected)
    async with runtime():
        cached = await resolver.resolve_query(
            "cached.test",
            "A",
            options=ResolutionOptions(client_ip=client, dnssec=False),
        )
        assert cached.answers == (entry,)
        assert client not in STATE.rate_limits

        monkeypatch.setattr(
            resolver,
            "_adblock_result",
            lambda key: ResolutionResult(key, dns.rcode.NXDOMAIN, blocked=True),
        )
        blocked = await resolver.resolve_query(
            "blocked.test",
            "A",
            options=ResolutionOptions(client_ip=client),
        )
        assert blocked.blocked
        assert client not in STATE.rate_limits


@pytest.mark.trio
async def test_resolution_consumes_one_token_per_request(monkeypatch):
    monkeypatch.setattr(access, "RATE_LIMIT_CAPACITY", 1.0)
    monkeypatch.setattr(access, "RATE_LIMIT_REFILL", 0.0)
    client = "192.0.2.1"
    calls = []

    async def race(key, context):
        calls.append(key.name.to_text())
        return result_for(key)

    monkeypatch.setattr(resolver, "_race_candidates", race)
    async with runtime():
        result = await resolver.resolve_query(
            "upstream.test",
            "A",
            options=ResolutionOptions(client_ip=client),
        )
        assert result.rcode == dns.rcode.NOERROR
        assert calls == ["upstream.test."]
        assert STATE.rate_limits[client].tokens == 0.0

        limited = await resolver.resolve_query(
            "limited.test",
            "A",
            options=ResolutionOptions(client_ip=client),
        )
        assert limited.rcode == dns.rcode.REFUSED
        assert limited.diagnostic == "ratelimit"
        assert calls == ["upstream.test."]

        local = await resolver.resolve_query(
            "local.test",
            "A",
            options=ResolutionOptions(client_ip="127.0.0.1"),
        )
        assert local.rcode == dns.rcode.NOERROR
        assert calls == ["upstream.test.", "local.test."]


@pytest.mark.trio
async def test_ratelimit_response_and_log(monkeypatch, caplog):
    monkeypatch.setattr(access, "RATE_LIMIT_CAPACITY", 0.0)
    monkeypatch.setattr(access, "RATE_LIMIT_REFILL", 0.0)
    client = "192.0.2.1"
    query = dns.message.make_query("limited.test", "A")
    response, result = await server.handle_request(
        query,
        tcp=False,
        client_ip=client,
    )
    assert response.rcode() == dns.rcode.REFUSED
    assert result.diagnostic == "ratelimit"
    with caplog.at_level("INFO", logger=access.logger.name):
        access.log(
            "53u",
            client,
            access.AccessEvent(query, time.monotonic(), result),
        )
    assert "ratelimit" in caplog.text


@pytest.mark.trio
async def test_doh_passes_normalized_source_to_resolution(monkeypatch):
    seen = {}

    async def handle(query, **kwargs):
        seen.update(kwargs)
        result = result_for(QueryKey.make("example.test", "A"))
        return build_response(query, result, tcp=True), result

    monkeypatch.setattr(server, "handle_request", handle)
    request = server.doh.Request(
        dns.message.make_query("example.test", "A").to_wire(),
        False,
        "2001:db8:1234:5678",
        time.monotonic(),
    )
    send = AsyncMock()
    await server.doh._respond(0, request, send)
    assert seen["client_ip"] == "2001:db8:1234:5678"
