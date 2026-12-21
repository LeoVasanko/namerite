from __future__ import annotations

import time

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import pytest

from namerite import cache
from namerite.cache import CachePolicy
from namerite.anchors import ROOT_TRUST_ANCHORS
from namerite.errors import expected_error_group
from namerite.model import (
    MIN_REFRESH_INTERVAL,
    NegativeEntry,
    QueryKey,
    RefreshTag,
    ResolutionContext,
    ResolutionError,
    ResolutionLimitError,
    ResolutionResult,
    ResolutionTimeoutError,
    RRsetData,
    UnexpectedResolutionError,
    UpstreamStep,
    ZoneSecurity,
    canonical_name,
    error_with_trace,
)
from namerite.roots import PREFERRED_ROOT_IPV4, make_root_hint_delegation
from namerite.state import STATE
from tests.support import delegation, rrset, soa


def test_query_key_and_rrset_lifecycle():
    key = QueryKey.make("WWW.Example.TEST", "a", "in")
    assert key.name == dns.name.from_text("www.example.test.")
    assert key.type_name == "A"
    assert canonical_name(key.name) == key.name
    source = rrset(key.name, "A", "192.0.2.1", "192.0.2.2")
    entry = RRsetData.from_records(
        key.name,
        key.rdclass,
        key.rdtype,
        [(record, ttl) for record, ttl in zip(source.records, (5, 100))],
        source="test",
    )
    assert entry.ttl == 5
    assert entry.expires_at - entry.received_at == 5
    assert entry.refresh_at - entry.received_at == pytest.approx(MIN_REFRESH_INTERVAL)
    assert entry.refresh_at > entry.expires_at
    assert entry.fresh(entry.received_at)
    assert entry.to_rrset(entry.received_at).ttl == 5
    entry.expires_at = entry.received_at - 1
    assert not entry.fresh(entry.received_at)
    assert entry.to_rrset(entry.received_at, stale=True).ttl == 0
    capped = RRsetData.from_records(
        key.name,
        key.rdclass,
        key.rdtype,
        [(source.records[0], 10_000_000)],
        source="test",
    )
    assert capped.ttl == 7 * 24 * 3600
    assert capped.refresh_at == pytest.approx(capped.expires_at - 60)


def test_cache_credibility_stale_and_hotness():
    key = QueryKey.make("example.test", "A")
    preferred = rrset(key.name, "A", "192.0.2.1", credibility=3)
    cache.store_rrset(preferred, "client")
    assert preferred.last_used > 0
    weaker = rrset(key.name, "A", "192.0.2.2", credibility=1)
    assert cache.store_rrset(weaker, "internal") is preferred
    replacement = rrset(key.name, "A", "192.0.2.3", credibility=3)
    cache.store_rrset(replacement, "internal")
    assert replacement.last_used == preferred.last_used
    assert (
        cache.get_rrset(key, CachePolicy(allow_stale=False, purpose="client"))
        is replacement
    )
    assert (
        cache.get_rrset(
            key,
            CachePolicy(allow_stale=False, purpose="internal", require_validation=True),
        )
        is None
    )
    replacement.validation = "secure"
    assert (
        cache.get_rrset(
            key,
            CachePolicy(allow_stale=False, purpose="internal", require_validation=True),
        )
        is replacement
    )
    replacement.expires_at = time.monotonic() - 1
    assert (
        cache.get_rrset(key, CachePolicy(allow_stale=False, purpose="client")) is None
    )
    assert (
        cache.get_rrset(key, CachePolicy(allow_stale=True, purpose="client"))
        is replacement
    )
    replacement.expires_at = time.monotonic() - cache.MAX_STALE_AGE - 1
    assert cache.get_rrset(key, CachePolicy(allow_stale=True, purpose="client")) is None
    zero = rrset("zero.test", "A", "192.0.2.1", ttl=0)
    assert cache.store_rrset(zero, "client") is zero
    assert QueryKey.make("zero.test", "A") not in STATE.answers
    assert STATE.stats["cache_hits"] > 0
    assert STATE.stats["stale_hits"] > 0


def test_negative_cache_and_invalidation():
    key = QueryKey.make("missing.example.test", "A")
    answer = rrset(key.name, "A", "192.0.2.1")
    cache.store_rrset(answer, "client")
    authority = soa("example.test.")
    nodata = cache.store_nodata(key, authority, "client")
    assert nodata is not None
    assert nodata.refresh_at - nodata.received_at == pytest.approx(MIN_REFRESH_INTERVAL)
    assert not answer.usable
    result = cache.cached_result(key, CachePolicy(allow_stale=False, purpose="client"))
    assert result.rcode == dns.rcode.NOERROR
    assert result.cached
    assert result.authority[0].rdtype == dns.rdatatype.SOA
    nxdomain = cache.store_nxdomain(key.name, key.rdtype, authority, "internal")
    assert nxdomain is not None
    assert not nodata.usable
    assert (
        cache.cached_result(key, CachePolicy(allow_stale=False, purpose="client")).rcode
        == dns.rcode.NXDOMAIN
    )
    assert (
        cache.cached_result(
            key,
            CachePolicy(allow_stale=False, purpose="client", require_validation=True),
        )
        is None
    )
    nxdomain.validation = "secure"
    nxdomain.expires_at = time.monotonic() - 1
    assert cache.cached_result(
        key, CachePolicy(allow_stale=True, purpose="client")
    ).stale
    assert cache.store_nodata(key, soa("example.test.", minimum=0), "client") is None


def test_cname_dname_chains_and_loops():
    target = rrset("target.test", "A", "192.0.2.9")
    alias = rrset("alias.test", "CNAME", "target.test.")
    cache.store_rrset(target, "internal")
    cache.store_rrset(alias, "internal")
    key = QueryKey.make("alias.test", "A")
    result = cache.cached_chain(key, CachePolicy(allow_stale=False, purpose="client"))
    assert result.cached
    assert [entry.rdtype for entry in result.answers] == [
        dns.rdatatype.CNAME,
        dns.rdatatype.A,
    ]
    other = rrset("alias.test", "TXT", '"other"')
    cache.store_rrset(other, "internal")
    assert not alias.usable
    other_answer = rrset("other.test", "A", "192.0.2.20")
    cache.store_rrset(other_answer, "internal")
    cache.store_rrset(rrset("other.test", "CNAME", "target.test."), "internal")
    assert not other_answer.usable
    direct = rrset("alias.test", "A", "192.0.2.10")
    cache.store_rrset(direct, "internal")
    assert not alias.usable
    dname = rrset("example.test", "DNAME", "example.net.")
    cache.store_rrset(dname, "internal")
    synthesized = cache.cached_result(
        QueryKey.make("www.example.test", "A"),
        CachePolicy(allow_stale=False, purpose="client"),
    )
    assert synthesized.next_name == dns.name.from_text("www.example.net.")
    assert synthesized.answers[1].name == dns.name.from_text("www.example.test.")
    cname_result = cache.cached_result(
        QueryKey.make("www.example.test", "CNAME"),
        CachePolicy(allow_stale=False, purpose="client"),
    )
    assert cname_result.next_name is None
    cache.MAX_ALIASES = 1
    cache.store_rrset(rrset("one.test", "CNAME", "two.test."), "internal")
    cache.store_rrset(rrset("two.test", "CNAME", "three.test."), "internal")
    cache.store_rrset(rrset("three.test", "A", "192.0.2.1"), "internal")
    assert (
        cache.cached_chain(
            QueryKey.make("one.test", "A"),
            CachePolicy(allow_stale=False, purpose="client"),
        )
        is None
    )
    cache.store_rrset(rrset("loop-a.test", "CNAME", "loop-b.test."), "internal")
    cache.store_rrset(rrset("loop-b.test", "CNAME", "loop-a.test."), "internal")
    assert (
        cache.cached_chain(
            QueryKey.make("loop-a.test", "A"),
            CachePolicy(allow_stale=False, purpose="client"),
        )
        is None
    )


def test_root_cached_lookup_does_not_request_parent():
    key = QueryKey(dns.name.root, dns.rdatatype.NS)
    policy = CachePolicy(allow_stale=False, purpose="client")
    assert cache.cached_result(key, policy) is None
    entry = rrset(dns.name.root, "NS", "ns.root.test.")
    STATE.answers[entry.key] = entry
    assert cache.cached_result(key, policy).answers == (entry,)


def test_cname_query_direct_hit_and_miss():
    policy = CachePolicy(allow_stale=False, purpose="client")
    STATE.answers[QueryKey.make("direct.test", "CNAME")] = rrset(
        "direct.test", "CNAME", "target.test."
    )
    result = cache.cached_result(QueryKey.make("direct.test", "CNAME"), policy)
    assert result.answers[0].rdtype == dns.rdatatype.CNAME
    assert result.next_name is None
    assert (
        cache.cached_result(QueryKey.make("missing-cname.test", "CNAME"), policy)
        is None
    )


def test_delegation_and_model_edges():
    root = delegation()
    child = delegation(dns.name.from_text("example.test."))
    cache.store_delegation(root, "internal")
    cache.store_delegation(child, "client")
    assert child.last_used > 0
    assert (
        cache.closest_delegation(dns.name.from_text("www.example.test."), "client")
        is child
    )
    cache.mark_delegation_unusable(child.zone)
    assert not child.usable
    assert (
        cache.closest_delegation(dns.name.from_text("www.example.test."), "internal")
        is root
    )
    STATE.delegations.clear()
    assert (
        cache.closest_delegation(dns.name.from_text("elsewhere.test."), "internal")
        is cache.ROOT_HINT_DELEGATION
    )
    with pytest.raises(ResolutionTimeoutError):
        ResolutionContext(time.monotonic() - 1, "client").remaining()
    context = ResolutionContext(time.monotonic() + 1, "client")
    with pytest.raises(ResolutionLimitError):
        context.charge_query(0)
    step = UpstreamStep(
        "192.0.2.1", "dot", dns.name.root, dns.name.from_text("ns.test.")
    )
    expected = ResolutionError("expected")
    assert error_with_trace(expected, (step,)) is expected
    assert expected.trace == (step,)
    cause = OSError("offline")
    wrapped = error_with_trace(cause, (step,))
    assert wrapped.trace == (step,)
    assert wrapped.__cause__ is cause
    unexpected = UnexpectedResolutionError(RuntimeError("boom"), (step,), reported=True)
    assert unexpected.reported
    assert isinstance(unexpected.__cause__, RuntimeError)
    assert not ResolutionResult(QueryKey.make("example.test", "A"), 0).secure_now()
    unknown = rrset("example.test", "A", "192.0.2.1")
    assert not ResolutionResult(
        QueryKey.make("example.test", "A"), 0, answers=(unknown,)
    ).secure_now()
    unknown.validation = "secure"
    assert ResolutionResult(
        QueryKey.make("example.test", "A"), 0, answers=(unknown,)
    ).secure_now()
    security = ZoneSecurity(
        dns.name.root, "secure", frozenset(), time.monotonic() + 1, time.time() + 1
    )
    assert security.fresh(time.monotonic())
    negative = NegativeEntry(
        dns.name.from_text("missing.test."),
        1,
        soa("test."),
        time.monotonic(),
        time.monotonic() + 1,
        time.monotonic(),
        0.0,
        "test",
    )
    assert not negative.secure_now()
    assert expected_error_group(ExceptionGroup("expected", [ResolutionError("x")]))
    assert not expected_error_group(ExceptionGroup("unexpected", [RuntimeError("x")]))


def test_root_hints():
    hints = make_root_hint_delegation()
    assert len(hints.ns_names) == 13
    assert len(hints.addresses) == 26
    assert hints.fresh(time.monotonic())
    assert PREFERRED_ROOT_IPV4 <= {address.address for address in hints.addresses}
    assert ROOT_TRUST_ANCHORS


def test_cache_remaining_edge_paths():
    cname = rrset("example.test", "CNAME", "target.test.")
    STATE.answers[cname.key] = cname
    cache.store_rrset(
        rrset("example.test", "NSEC", "next.example.test. A RRSIG NSEC"), "client"
    )
    assert cname.usable

    key = QueryKey.make("missing.test", "A")
    negative = cache.store_nxdomain(key.name, key.rdtype, soa("test."), "internal")
    negative.expires_at = time.monotonic() - 1
    policy = CachePolicy(allow_stale=False, purpose="internal")
    assert cache._negative_result(key, negative, dns.rcode.NXDOMAIN, policy) is None
    negative.expires_at = time.monotonic() + 60
    negative.last_used = 0
    assert cache._negative_result(key, negative, dns.rcode.NXDOMAIN, policy) is not None
    assert negative.last_used == 0

    target = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 60)) + "."
    dname = rrset("example.test", "DNAME", target)
    with pytest.raises(dns.name.NameTooLong):
        cache.synthesize_cname(dns.name.from_text("www.example.test."), dname)

    STATE.answers.clear()
    loop = rrset("loop.test", "CNAME", "loop.test.")
    STATE.answers[loop.key] = loop
    assert cache.cached_chain(QueryKey.make("loop.test", "A"), policy) is None


def test_cache_limit_evicts_oldest_available_entries():
    cache.MAX_CACHE_ENTRIES = 3
    root = delegation()
    STATE.delegations[root.zone] = root
    pinned = rrset("pinned.test", "A", "192.0.2.1")
    pinned.received_at = 50
    old = rrset("old.test", "A", "192.0.2.2")
    old.received_at = 100
    recent = rrset("recent.test", "A", "192.0.2.3")
    recent.received_at = 200
    for entry in (pinned, old, recent):
        STATE.answers[entry.key] = entry
    STATE.refreshing.add(RefreshTag("answer", pinned.key))
    old_tag = RefreshTag("answer", old.key)
    STATE.refresh_backoff[old_tag] = 123
    STATE.refresh_failures[old_tag] = 2

    cache.enforce_limit()

    assert old.key not in STATE.answers
    assert pinned.key in STATE.answers
    assert recent.key in STATE.answers
    assert root.zone in STATE.delegations
    assert old_tag not in STATE.refresh_backoff
    assert old_tag not in STATE.refresh_failures
    assert STATE.stats["cache_evictions"] == 1
    cache.enforce_limit()


def test_cache_coverage():
    key = QueryKey.make("www.example.test", "A")
    assert cache.coverage(key) == 0.0
    STATE.delegations[dns.name.root] = delegation()
    assert cache.coverage(key) == pytest.approx(0.2)
    STATE.delegations[dns.name.from_text("example.test.")] = delegation(
        dns.name.from_text("example.test.")
    )
    assert cache.coverage(key) == pytest.approx(0.6)
