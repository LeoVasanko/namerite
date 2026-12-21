from __future__ import annotations

import logging
from unittest.mock import AsyncMock

import dns.message
import dns.rcode
import pytest
import trio

from namerite import forward, resolver
from namerite.model import (
    QueryKey,
    ResolutionResult,
    ResolutionTimeoutError,
    UpstreamError,
    UpstreamStep,
)
from namerite.state import STATE
from tests.support import resolution_context, rrset, runtime


def result_for(upstream):
    key = QueryKey.make("example.test", "A")
    return ResolutionResult(
        key,
        dns.rcode.NOERROR,
        answers=(rrset(key.name, "A", "192.0.2.123"),),
        raw=dns.message.Message(),
        trace=(UpstreamStep(upstream.host, "h3", None, None),),
    )


@pytest.mark.trio
async def test_health_delay_transitions(monkeypatch, caplog):
    upstream = forward.Upstream("https", "one.test", 443)
    forward.configure(upstream.host)
    key = QueryKey.make("example.test", "A")
    assert resolver._candidate_health(upstream).delay == 4.0
    caplog.set_level(logging.INFO, logger=resolver.logger.name)
    async with runtime():
        monkeypatch.setattr(
            forward, "query_one", AsyncMock(side_effect=trio.TooSlowError)
        )
        with pytest.raises(trio.TooSlowError):
            await resolver._resolve_candidate(upstream, key, resolution_context())
        assert resolver._candidate_health(upstream).delay == 2.0
        assert not [
            record.message for record in caplog.records if "🩺" in record.message
        ]
        with pytest.raises(trio.TooSlowError):
            await resolver._resolve_candidate(upstream, key, resolution_context())
        assert resolver._candidate_health(upstream).delay == 0.0
        messages = [
            record.message for record in caplog.records if "🩺" in record.message
        ]
        assert messages == ["🩺 Resolver one.test dead (will keep trying)"]
        with pytest.raises(trio.TooSlowError):
            await resolver._resolve_candidate(upstream, key, resolution_context())
        assert not [
            record.message for record in caplog.records if "🩺" in record.message
        ][1:]

        resolver._candidate_health(upstream).delay = 4.0

        async def fail(*args):
            raise UpstreamError("bad response")

        monkeypatch.setattr(forward, "query_one", fail)
        with pytest.raises(UpstreamError, match="bad response"):
            await resolver._resolve_candidate(upstream, key, resolution_context())
        assert resolver._candidate_health(upstream).delay == 3.5
        monkeypatch.setattr(
            forward, "query_one", AsyncMock(return_value=result_for(upstream))
        )
        result = await resolver._resolve_candidate(upstream, key, resolution_context())
        assert result.trace[0].address == "one.test"
        assert resolver._candidate_health(upstream).delay == 4.0
        messages = [
            record.message for record in caplog.records if "🩺" in record.message
        ]
        assert messages == [
            "🩺 Resolver one.test dead (will keep trying)",
            "🩺 Resolver one.test recovered",
        ]

        resolver._candidate_health(upstream).delay = 0.0
        await resolver._resolve_candidate(upstream, key, resolution_context())
        messages = [
            record.message for record in caplog.records if "🩺" in record.message
        ]
        assert messages == [
            "🩺 Resolver one.test dead (will keep trying)",
            "🩺 Resolver one.test recovered",
        ]
        await resolver._resolve_candidate(upstream, key, resolution_context())
        assert len(messages) == 2


@pytest.mark.trio
async def test_health_recovery_requires_dead_state(monkeypatch, caplog):
    upstream = forward.Upstream("https", "one.test", 443)
    forward.configure(upstream.host)
    resolver._candidate_health(upstream).delay = 3.5
    monkeypatch.setattr(
        forward,
        "query_one",
        AsyncMock(return_value=result_for(upstream)),
    )
    caplog.set_level(logging.INFO, logger=resolver.logger.name)
    async with runtime():
        await resolver._resolve_candidate(
            upstream,
            QueryKey.make("example.test", "A"),
            resolution_context(),
        )
    assert resolver._candidate_health(upstream).delay == 4.0
    assert not [record for record in caplog.records if "🩺" in record.message]


@pytest.mark.trio
async def test_health_single_update_for_nested_resolution(monkeypatch):
    upstream = forward.DIRECT_UPSTREAM
    resolver._candidate_health(upstream).delay = 0.0
    updates = []
    original_delay = resolver._candidate_health_delay

    def record_delay(candidate, delay):
        updates.append(delay)
        original_delay(candidate, delay)

    monkeypatch.setattr(resolver, "_candidate_health_delay", record_delay)
    nested = False

    async def iterate(key, context):
        nonlocal nested
        if nested:
            return result_for(upstream)
        nested = True
        try:
            await resolver._resolve_candidate(upstream, key, context)
        finally:
            nested = False
        raise UpstreamError("DNSSEC validation failed")

    monkeypatch.setattr(resolver, "_iterate", iterate)
    with pytest.raises(UpstreamError, match="DNSSEC"):
        await resolver._resolve_candidate(
            upstream,
            QueryKey.make("example.test", "A"),
            resolution_context(),
        )
    assert updates == [4.0]


@pytest.mark.trio
async def test_health_response_progress_prevents_timeout_penalty(monkeypatch):
    upstream = forward.DIRECT_UPSTREAM
    resolver._candidate_health(upstream).delay = 0.0

    async def iterate(key, context):
        resolver.transport._record_response(
            "192.0.2.1",
            "udp",
            0.01,
            dns.rcode.NOERROR,
        )
        raise ResolutionTimeoutError("overall resolution timed out")

    monkeypatch.setattr(resolver, "_iterate", iterate)
    with pytest.raises(ResolutionTimeoutError):
        await resolver._resolve_candidate(
            upstream,
            QueryKey.make("example.test", "A"),
            resolution_context(),
        )
    assert resolver._candidate_health(upstream).delay == 4.0


@pytest.mark.trio
async def test_scheduler_staggers_success_and_finishes_background_candidates(
    monkeypatch,
):
    first = forward.Upstream("https", "first.test", 443)
    second = forward.Upstream("https", "second.test", 443)
    forward.configure([f"https://{first.host}", f"https://{second.host}"])
    forward.CONFIG["addresses"].update({first: ["192.0.2.1"], second: ["192.0.2.2"]})
    resolver._candidate_health(first).delay = 0.1
    resolver._candidate_health(second).delay = 0.1
    starts = {}
    second_finished = trio.Event()

    async def query_one(upstream, key, context):
        starts[upstream.host] = trio.current_time()
        if upstream == first:
            await trio.sleep(0.05)
        else:
            await trio.sleep(0.15)
            second_finished.set()
        return result_for(upstream)

    monkeypatch.setattr(forward, "query_one", query_one)
    async with runtime():
        result = await resolver._race_candidates(
            QueryKey.make("example.test", "A"), resolution_context()
        )
        assert result.trace[0].address == "first.test"
        await second_finished.wait()
        assert starts["second.test"] - starts["first.test"] >= 0.09
        assert resolver._candidate_health(first).delay == 4.0
        assert resolver._candidate_health(second).delay == 4.0


@pytest.mark.trio
async def test_scheduler_uses_delay_snapshot_when_health_changes(monkeypatch):
    first = forward.Upstream("https", "first.test", 443)
    second = forward.Upstream("https", "second.test", 443)
    third = forward.Upstream("https", "third.test", 443)
    forward.configure(
        [f"https://{first.host}", f"https://{second.host}", f"https://{third.host}"]
    )
    for upstream in (first, second, third):
        forward.CONFIG["addresses"][upstream] = ["192.0.2.1"]
        resolver._candidate_health(upstream).delay = 0.1
    starts = {}
    third_finished = trio.Event()

    async def query_one(upstream, key, context):
        starts[upstream.host] = trio.current_time()
        await trio.sleep(0.05)
        if upstream == first:
            resolver._candidate_health(second).delay = 0.5
        if upstream == third:
            third_finished.set()
        return result_for(upstream)

    monkeypatch.setattr(forward, "query_one", query_one)
    async with runtime():
        await resolver._race_candidates(
            QueryKey.make("example.test", "A"),
            resolution_context(),
        )
        await third_finished.wait()
        assert starts["third.test"] - starts["first.test"] < 0.4


@pytest.mark.trio
async def test_failed_candidate_starts_next_immediately(monkeypatch):
    first = forward.Upstream("https", "first.test", 443)
    second = forward.Upstream("https", "second.test", 443)
    forward.configure([f"https://{first.host}", f"https://{second.host}"])
    forward.CONFIG["addresses"].update({first: ["192.0.2.1"], second: ["192.0.2.2"]})
    started = trio.Event()

    async def query_one(upstream, key, context):
        if upstream == first:
            await trio.sleep(0.05)
            raise trio.TooSlowError
        started.set()
        return result_for(upstream)

    monkeypatch.setattr(forward, "query_one", query_one)
    async with runtime():
        result = await resolver._race_candidates(
            QueryKey.make("example.test", "A"), resolution_context()
        )
        assert result.trace[0].address == "second.test"
        assert started.is_set()
        assert resolver._candidate_health(first).delay == 2.0
        assert resolver._candidate_health(second).delay == 4.0
