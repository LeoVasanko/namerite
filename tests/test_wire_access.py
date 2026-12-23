from __future__ import annotations

import logging
import time

import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from namerite import access, random, wire
from namerite.model import QueryKey, ResolutionResult, RRsetData, UpstreamStep
from tests.support import rrset, soa


def test_query_creation_and_response_matching(monkeypatch):
    monkeypatch.setattr(random, "take", lambda count: b"\x01" * count)
    wire.DNSSEC = False
    original = dns.name.from_text("MiXeD.Example.TEST.")
    randomized = wire.randomized_name(original)
    assert randomized.canonicalize() == original
    assert randomized.to_text() == "mIxEd.eXAMPLE.test."
    assert wire.randomized_name(dns.name.from_text("123.test.")) == dns.name.from_text(
        "123.test."
    )
    key = QueryKey.make(original, "A")
    assert key.name.to_text() == "mixed.example.test."
    query = wire.make_upstream_query(key)
    assert query.question[0].name.to_text() == "mixed.example.test."
    assert query.edns >= 0
    assert not query.flags & (dns.flags.RD | dns.flags.AD | dns.flags.CD)
    plain = wire.make_upstream_query(key, use_edns=False)
    assert plain.question[0].name == key.name
    assert not plain.ednsflags & dns.flags.DO
    udp_query = wire.make_upstream_query(key, randomize_case=True)
    assert udp_query.question[0].name.to_text() == "MIXED.EXAMPLE.TEST."
    response = dns.message.make_response(udp_query)
    assert wire.valid_response(udp_query, response, match_case=True)
    response.question = [dns.rrset.RRset(key.name, key.rdclass, key.rdtype)]
    assert wire.valid_response(udp_query, response)
    assert not wire.valid_response(udp_query, response, match_case=True)
    response.id ^= 1
    assert not wire.valid_response(udp_query, response)


def test_random_pool_refresh_and_rejection(monkeypatch):
    monkeypatch.setattr(random._pool, "data", b"\x01\x02")
    monkeypatch.setattr(random._pool, "position", 0)
    monkeypatch.setattr(
        random.secrets, "token_bytes", lambda _: b"\x03" * random.POOL_SIZE
    )
    assert random.take(1) == b"\x01"
    assert random.take(2) == b"\x03\x03"
    assert random._pool.position == 2
    draws = iter((b"\xff\xff", b"\x00\x02"))
    monkeypatch.setattr(random, "take", lambda _: next(draws))
    assert random.randbelow(3) == 2


def test_collect_rrsets_and_secure_response_rendering():
    name = dns.name.from_text("example.test.")
    answer = dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.1")
    signature = dns.rrset.from_text(
        name,
        60,
        "IN",
        "RRSIG",
        "A 8 2 60 20350101000000 20250101000000 12345 example.test. AA==",
    )
    collected = wire.collect_rrsets([answer, signature], source="test", credibility=3)
    entry = collected[QueryKey.make(name, "A")]
    assert entry.records == tuple(answer)
    assert entry.rrsigs == tuple(signature)
    entry.validation = "secure"
    result = ResolutionResult(
        QueryKey.make(name, "A"),
        dns.rcode.NOERROR,
        answers=(entry,),
        authority=(),
        raw=dns.message.Message(),
    )
    query = dns.message.make_query(name, "A", use_edns=True, want_dnssec=True)
    query.flags |= dns.flags.AD
    response = wire.build_response(query, result, tcp=True)
    assert response.flags & dns.flags.AD
    assert response.answer[0].rdtype == dns.rdatatype.A
    assert response.answer[1].rdtype == dns.rdatatype.RRSIG
    plain_query = dns.message.make_query(name, "A")
    plain_query.flags |= dns.flags.AD
    plain = wire.build_response(plain_query, result, tcp=False)
    assert plain.flags & dns.flags.AD
    assert len(plain.answer) == 1
    insecure = ResolutionResult(
        QueryKey.make(name, "A"),
        dns.rcode.NOERROR,
        answers=(rrset(name, "A", "192.0.2.1"),),
    )
    assert (
        not wire.build_response(plain_query, insecure, tcp=False).flags & dns.flags.AD
    )


def test_canonical_answers_preserve_downstream_question_case():
    original = dns.name.from_text("MiXeD.Example.TEST.")
    answer = dns.rrset.from_text(original, 60, "IN", "CNAME", "TaRget.Example.")
    signature = dns.rrset.from_text(
        original,
        60,
        "IN",
        "RRSIG",
        "CNAME 8 3 60 20350101000000 20250101000000 12345 SiGnEr.Example. AA==",
    )
    collected = wire.collect_rrsets([answer, signature], source="test", credibility=3)
    key = QueryKey.make(original, "CNAME")
    assert set(collected) == {key, QueryKey.make(original, "RRSIG")}
    entry = collected[key]
    assert entry.name.to_text() == "mixed.example.test."
    assert entry.records[0].target.to_text() == "target.example."
    assert entry.rrsigs[0].signer.to_text() == "signer.example."
    assert entry.rrsigs[0].signature == signature[0].signature

    query = dns.message.make_query(original, "CNAME", use_edns=True, want_dnssec=True)
    response = wire.build_response(
        query,
        ResolutionResult(key, dns.rcode.NOERROR, answers=(entry,)),
        tcp=True,
    )
    response = dns.message.from_wire(response.wire)
    assert response.question[0].name.to_text() == original.to_text()
    assert response.answer[0].name.to_text() == "mixed.example.test."
    assert response.answer[0][0].target.to_text() == "target.example."
    assert response.answer[1][0].signer.to_text() == "signer.example."


def test_response_sizes_and_local_answers():
    name = dns.name.from_text("large.test.")
    entries = tuple(
        rrset(name, "TXT", f'"{index:03d}' + "x" * 200 + '"') for index in range(12)
    )
    result = ResolutionResult(
        QueryKey.make(name, "TXT"), dns.rcode.NOERROR, answers=entries
    )
    query = dns.message.make_query(name, "TXT")
    udp = wire.build_response(query, result, tcp=False)
    assert dns.message.from_wire(udp.wire).flags & dns.flags.TC
    tcp = wire.build_response(query, result, tcp=True)
    assert not tcp.flags & dns.flags.TC
    error = wire.error_response(query, dns.rcode.SERVFAIL)
    assert error.rcode() == dns.rcode.SERVFAIL
    assert error.flags & dns.flags.RA
    any_result = wire.minimal_any_result(QueryKey.make(name, "ANY"))
    assert any_result.answers[0].records[0].cpu == b"RFC8482"
    assert wire.supported_query(query)
    assert not wire.supported_query(dns.message.make_response(query))
    assert not wire.supported_query(dns.message.Message())
    opcode_query = dns.message.make_query(name, "A")
    opcode_query.flags |= dns.opcode.IQUERY << 11
    assert not wire.supported_query(opcode_query)


def test_access_source_addresses():
    assert access.source_ip(("127.0.0.1", 53)) == "127.0.0.1"
    assert access.source_ip(("2001:db8::1%eth0", 53, 0, 0)) == "2001:db8"
    assert (
        access.source_ip(("127.0.0.1", 53), "203.0.113.8, 192.0.2.1") == "203.0.113.8"
    )
    assert access.source_ip(("192.0.2.2", 53), "203.0.113.8") == "192.0.2.2"
    assert access.source_ip(("127.0.0.2", 53), "203.0.113.8") == "127.0.0.2"
    assert access.source_ip(("127.0.0.1", 53), "not-an-ip") == "127.0.0.1"
    assert access.source_ip(("not-an-ip", 53), "203.0.113.8") == "unknown"
    assert access.source_ip(None, "also-not-an-ip") == "unknown"


def test_ipv6_network_formatting():
    assert access._format_ipv6_network("not-an-ip") == "not-an-ip"
    assert access._format_ipv6_network("2001:db8::1") == "2001:db8"
    assert (
        access._format_ipv6_network("2001:db8:1234:5678:9abc:def0:1234:5678")
        == "2001:db8:1234:5678"
    )
    assert access._format_ipv6_network("::1") == "::1"
    assert access._format_ipv6_network("::") == "::"
    assert access._format_ipv6_network("::ffff:192.0.2.1") == "192.0.2.1"
    assert access._format_ipv6_network("fe80::1") == "fe80::1"
    assert access._format_client_ip("not-an-ip") == "not-an-ip"
    assert access._format_client_ip("-") == "-"
    assert (
        access.source_ip(("[2001:db8:1234:5678:9abc:def0:1234:5678]", 53))
        == "2001:db8:1234:5678"
    )
    assert access.source_ip(("fe80::1%eth0", 53, 0, 0)) == "fe80::1"
    assert (
        access.source_ip(("2001:db8:1234:5678:9abc:def0:1234:5678", 53))
        == "2001:db8:1234:5678"
    )


def test_access_sources_chains_and_statuses(caplog):
    first = UpstreamStep(
        "192.0.2.1", "udp", dns.name.root, dns.name.from_text("ns.root.test.")
    )
    second = UpstreamStep("192.0.2.2", "doq", dns.name.root, None)
    key = QueryKey.make("example.test", "A")
    traced = ResolutionResult(
        key, dns.rcode.NOERROR, raw=dns.message.Message(), trace=(first, second)
    )
    assert access._chain(traced) == "⟫ ns.root.test. ⟫ DoQ 192.0.2.2"
    assert (
        access._chain(
            None,
            (
                UpstreamStep("192.0.2.3", "doh", dns.name.root, None),
                UpstreamStep("192.0.2.4", "h3", dns.name.root, None),
            ),
        )
        == "⟫ DoH 192.0.2.3 ⟫ DoH3 192.0.2.4"
    )
    assert access._chain(None, (first,)) == "⟫ ns.root.test."
    assert access._chain(None) == "no upstream"
    query = dns.message.make_query(key.name, key.rdtype)
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log(
            "53u", "127.0.0.1", access.AccessEvent(query, time.monotonic(), traced)
        )
        access.log(
            "53u",
            "127.0.0.1",
            access.AccessEvent(
                query,
                time.monotonic(),
                ResolutionResult(key, dns.rcode.NOERROR, cached=True),
            ),
        )
        access.log(
            "53u",
            "127.0.0.1",
            access.AccessEvent(
                query,
                time.monotonic(),
                ResolutionResult(key, dns.rcode.NXDOMAIN, cached=True),
            ),
        )
        access.log(
            "53u", "127.0.0.1", access.AccessEvent(query, time.monotonic(), None)
        )
        access.log(
            "53u",
            "127.0.0.1",
            access.AccessEvent(
                query,
                time.monotonic(),
                ResolutionResult(key, dns.rcode.SERVFAIL, unexpected_error=True),
            ),
        )
        access.log("53u", "127.0.0.1", access.AccessEvent(None, time.monotonic(), None))
        access.log(
            "DoH",
            "127.0.0.1",
            access.AccessEvent(None, time.monotonic(), None, http_status=400),
        )
    assert caplog.records[0].message.startswith("🔍 53u")
    assert "⟫ ns.root.test. ⟫ DoQ 192.0.2.2 ✅" in caplog.text
    assert "cached ✅" in caplog.text
    assert "cached ⚠️" in caplog.text
    assert "malformed ❌" in caplog.text
    assert "SERVFAIL 💣" in caplog.text
    assert "HTTP 400 ❌" in caplog.text
    assert "? ?" not in caplog.text
    assert "⟫ -" not in caplog.text


def test_nodata_access_log_uses_warning_status(caplog):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        for cached in (False, True):
            access.log(
                "53u",
                "127.0.0.1",
                access.AccessEvent(
                    query,
                    time.monotonic(),
                    ResolutionResult(
                        key,
                        dns.rcode.NOERROR,
                        authority=(soa(),),
                        cached=cached,
                    ),
                ),
            )
    assert all(" ⚠️ " in record.message for record in caplog.records)
    assert "cached ⚠️" in caplog.records[1].message


def test_access_logs_lowercase_mixed_case_queries(caplog):
    original = dns.name.from_text("MiXeD.Example.TEST.")
    key = QueryKey.make(original, "A")
    query = dns.message.make_query(original, "A")
    result = ResolutionResult(key, dns.rcode.NOERROR, cached=True)
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log(
            "53u", "127.0.0.1", access.AccessEvent(query, time.monotonic(), result)
        )
        access.discard(query, 1)
    assert caplog.records[0].message.count("mixed.example.test.") == 1
    assert "mixed.example.test. unused 1s" in caplog.records[1].message
    assert "MiXeD" not in caplog.text


def test_failed_resolution_is_not_labelled_cached(caplog):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    result = ResolutionResult(key, dns.rcode.SERVFAIL, diagnostic="timeout")
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log(
            "53u", "127.0.0.1", access.AccessEvent(query, time.monotonic(), result)
        )
    message = caplog.records[-1].message
    assert "SERVFAIL ❌ timeout" in message
    assert "cached" not in message


def test_fixed_hosts_access_log_uses_hosts_status(caplog):
    key = QueryKey.make("zi.fi", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    result = ResolutionResult(key, dns.rcode.NOERROR, hosts=True)
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log(
            "53u", "127.0.0.1", access.AccessEvent(query, time.monotonic(), result)
        )
    message = caplog.records[-1].message
    assert "zi.fi. hosts ✅" in message
    assert "blocked" not in message and "cached" not in message


def test_refresh_access_log_omits_source_and_prints_ttl(caplog):
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    result = ResolutionResult(
        key, dns.rcode.NOERROR, raw=dns.message.make_response(query)
    )
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log(
            "♻️ ",
            None,
            access.AccessEvent(query, time.monotonic(), result, ttl=300),
        )
        traced = ResolutionResult(
            key,
            dns.rcode.NOERROR,
            trace=(UpstreamStep("192.0.2.1", "udp", dns.name.root, None),),
        )
        access.log(
            "♻️ ",
            None,
            access.AccessEvent(query, time.monotonic(), traced, ttl=300),
        )
    message = caplog.records[-2].message
    assert message.startswith("♻️  A example.test. no upstream TTL 300 ✅ ")
    assert "0.0.0.0" not in message
    assert "⟫ 192.0.2.1 TTL 300 ✅" in caplog.records[-1].message
    assert "cached" not in caplog.records[-1].message


def test_mixed_covered_rrsig_rendering():
    name = dns.name.from_text("search.brave.com.")
    records = [
        dns.rdata.from_text(
            "IN",
            "RRSIG",
            "SOA 13 3 900 20350101000000 20250101000000 65126 search.brave.com. AA==",
        ),
        dns.rdata.from_text(
            "IN",
            "RRSIG",
            "NSEC 13 3 86400 20350101000000 20250101000000 65126 search.brave.com. AA==",
        ),
    ]
    entry = RRsetData.from_records(
        name,
        dns.rdataclass.IN,
        dns.rdatatype.RRSIG,
        [(record, 60) for record in records],
        "test",
    )
    result = ResolutionResult(
        QueryKey.make(name, "HTTPS"),
        dns.rcode.NOERROR,
        answers=(entry,),
        authority=(entry,),
    )
    response = wire.build_response(
        dns.message.make_query(name, "HTTPS", use_edns=True, want_dnssec=True),
        result,
        tcp=False,
    )
    assert not response.answer
    assert not response.authority
    response = wire.build_response(
        dns.message.make_query(name, "RRSIG", use_edns=True, want_dnssec=True),
        result,
        tcp=False,
    )
    assert [rrset.covers for rrset in response.answer] == [
        dns.rdatatype.SOA,
        dns.rdatatype.NSEC,
    ]
    assert [rrset.covers for rrset in response.authority] == [
        dns.rdatatype.SOA,
        dns.rdatatype.NSEC,
    ]
