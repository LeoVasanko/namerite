from __future__ import annotations

import base64
import time

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import pytest
import trio
from cryptography.hazmat.primitives.asymmetric import ed25519

from namerite import dnssec, proofs
from namerite.model import QueryKey, ResolutionContext, ResolutionResult, ZoneSecurity
from namerite.state import STATE
from tests.support import resolution_context, rrset, soa


def make_key(zone):
    private = ed25519.Ed25519PrivateKey.generate()
    public = dns.dnssec.make_dnskey(private.public_key(), "ED25519")
    return private, public, dns.name.from_text(zone)


def signed(entry, zone, private, dnskey):
    signature = dns.dnssec.sign(
        entry.to_rrset(time.monotonic()),
        private,
        zone,
        dnskey,
        lifetime=3600,
    )
    entry.rrsigs = (signature,)
    return entry


def security_for(zone, dnskey, expiration=time.time() + 3600):
    return ZoneSecurity(
        zone,
        "secure",
        frozenset({dnskey}),
        time.monotonic() + 3600,
        expiration,
    )


def negative_message(rcode, *entries):
    message = dns.message.make_response(
        dns.message.make_query("www.sub.example.test", "A")
    )
    message.set_rcode(rcode)
    for entry in entries:
        message.authority.append(entry.to_rrset(time.monotonic()))
        for signature in entry.rrsigs:
            signatures = dns.rrset.RRset(
                entry.name,
                dns.rdataclass.IN,
                dns.rdatatype.RRSIG,
                signature.type_covered,
            )
            signatures.add(signature, entry.ttl)
            signatures.ttl = entry.ttl
            message.authority.append(signatures)
    return message


def nsec3(
    owner,
    next_digest,
    zone="example.test.",
    *,
    flags=0,
    iterations=0,
    types="A RRSIG NSEC3",
):
    owner_digest = owner if isinstance(owner, bytes) else base64.b32hexdecode(owner)
    next_text = base64.b32hexencode(next_digest).decode()
    owner_text = base64.b32hexencode(owner_digest).decode()
    salt = b""
    text = f"1 {flags} {iterations} - {next_text} {types}"
    return rrset(f"{owner_text}.{zone}", "NSEC3", text)


def hashed(name, zone="example.test."):
    name = name if isinstance(name, dns.name.Name) else dns.name.from_text(name)
    return dns.dnssec.nsec3_hash(name, b"", 0, 1)


def test_signature_validation_and_key_matching():
    private, public, zone = make_key("example.test.")
    entry = signed(rrset("www.example.test", "A", "192.0.2.1"), zone, private, public)
    security = security_for(zone, public)
    expiration = dnssec._validate_signature(entry, security)
    assert entry.validated_rrsig is entry.rrsigs[0]
    assert expiration == entry.rrsigs[0].expiration
    wrong_type = entry.rrsigs[0].replace(type_covered=dns.rdatatype.TXT)
    expired = entry.rrsigs[0].replace(expiration=0)
    other_signer = entry.rrsigs[0].replace(signer=dns.name.from_text("other.test."))
    entry.rrsigs = (wrong_type, expired, other_signer)
    with pytest.raises(dnssec.DnssecBogusError):
        dnssec._validate_signature(entry, security)
    entry.rrsigs = (
        signed(
            rrset("www.example.test", "A", "192.0.2.1"), zone, private, public
        ).rrsigs[0],
    )
    entry.rrsigs = (entry.rrsigs[0].replace(signature=b"bad"),)
    with pytest.raises(dnssec.DnssecBogusError, match="no valid RRSIG"):
        dnssec._validate_signature(entry, security)
    keys = rrset(zone, "DNSKEY", public.to_text())
    ds = dns.dnssec.make_ds(zone, public, "SHA256")
    assert dnssec._match_ds_keys(zone, [ds], keys) == frozenset({public})
    with pytest.raises(dnssec.DnssecBogusError):
        dnssec._match_ds_keys(zone, [ds.replace(key_tag=ds.key_tag ^ 1)], keys)
    with pytest.raises(dnssec.DnssecBogusError):
        dnssec._match_ds_keys(zone, [ds.replace(digest=b"\x00" * 32)], keys)
    other = rrset("www.example.test", "A", "192.0.2.1")
    result = ResolutionResult(QueryKey.make(zone, "DNSKEY"), 0, answers=(other, keys))
    assert dnssec._dnskey_from_result(result, zone) is keys
    with pytest.raises(dnssec.DnssecBogusError):
        dnssec._dnskey_from_result(
            ResolutionResult(QueryKey.make(zone, "DNSKEY"), 0), zone
        )
    ds_entry = rrset(zone, "DS", ds.to_text())
    assert (
        dnssec._ds_from_result(
            ResolutionResult(QueryKey.make(zone, "DS"), 0, answers=(other, ds_entry)),
            zone,
        )
        is ds_entry
    )
    assert (
        dnssec._ds_from_result(ResolutionResult(QueryKey.make(zone, "DS"), 0), zone)
        is None
    )
    assert dnssec._expiry(time.time() + 30, entry) <= entry.expires_at


def test_nsec_and_nsec3_bitmap_proofs():
    zone = dns.name.from_text("example.test.")
    qname = dns.name.from_text("www.sub.example.test.")
    nsec = rrset(".", "NSEC", "z.example.test. A RRSIG NSEC")
    assert proofs.nxdomain_proved(qname, zone, [nsec])
    assert not proofs.nxdomain_proved(qname, zone, [])
    exact = rrset("www.example.test", "NSEC", "z.example.test. TXT RRSIG NSEC")
    assert proofs.nodata_proved(
        dns.name.from_text("www.example.test."), dns.rdatatype.A, zone, [exact]
    )
    covered = rrset("a.example.test", "NSEC", "z.www.example.test. TXT RRSIG NSEC")
    assert proofs.nodata_proved(
        dns.name.from_text("www.example.test."), dns.rdatatype.A, zone, [covered]
    )
    assert not proofs.nodata_proved(
        dns.name.from_text("www.example.test."), dns.rdatatype.TXT, zone, [exact]
    )
    assert not proofs.type_in_bitmap(exact.records[0], dns.rdatatype.A)
    assert proofs.type_in_bitmap(exact.records[0], dns.rdatatype.TXT)
    wrap = rrset("z.example.test", "NSEC", "a.example.test. A RRSIG NSEC")
    assert proofs.nsec_covers(wrap, dns.name.from_text("zz.example.test."))
    with pytest.raises(ValueError, match="outside"):
        proofs.nsec_closest(dns.name.from_text("outside.test."), zone, [nsec])


def cover_name(name, *, flags=0):
    digest = base64.b32hexdecode(hashed(name))
    value = int.from_bytes(digest, "big")
    previous = ((value - 1) % (1 << 160)).to_bytes(20, "big")
    following = ((value + 1) % (1 << 160)).to_bytes(20, "big")
    return nsec3(previous, following, flags=flags)


def test_exact_wildcard_nsec_nodata():
    zone = dns.name.from_text("example.test.")
    qname = dns.name.from_text("tracker.example.test.")
    wildcard = rrset(
        "*.example.test",
        "NSEC",
        "_acme-challenge.example.test. TXT RRSIG NSEC",
    )
    assert proofs.nodata_proved(qname, dns.rdatatype.A, zone, [wildcard])
    assert not proofs.nodata_proved(qname, dns.rdatatype.TXT, zone, [wildcard])
    assert not proofs.nxdomain_proved(qname, zone, [wildcard])


def test_nsec3_closest_nxdomain_nodata_and_iteration_limit():
    zone = dns.name.from_text("example.test.")
    qname = dns.name.from_text("www.sub.example.test.")
    exact_zone = nsec3(hashed(zone), b"\x11" * 20)
    next_cover = cover_name("sub.example.test.")
    wildcard_cover = cover_name("*.example.test.")
    assert proofs.nxdomain_proved(qname, zone, [exact_zone, next_cover, wildcard_cover])
    opt_out = cover_name("sub.example.test.", flags=1)
    assert proofs.nxdomain_proved(
        qname, zone, [exact_zone, opt_out], allow_opt_out=True
    )
    assert not proofs.nxdomain_proved(qname, zone, [exact_zone], allow_opt_out=True)
    exact_qname = nsec3(
        hashed("www.example.test."), b"\x22" * 20, types="TXT RRSIG NSEC3"
    )
    assert proofs.nodata_proved(
        dns.name.from_text("www.example.test."), dns.rdatatype.A, zone, [exact_qname]
    )
    wildcard = nsec3(hashed("*.example.test."), b"\x33" * 20, types="TXT RRSIG NSEC3")
    assert proofs.nodata_proved(qname, dns.rdatatype.A, zone, [exact_zone, wildcard])
    limited = nsec3(b"\x00" * 20, b"\xff" * 20, iterations=1)
    proofs.NSEC3_HASH_LIMIT = 0
    with pytest.raises(ValueError, match="iteration limit"):
        proofs.hashed_name(qname, zone, limited)


def test_wildcard_helpers():
    private, public, zone = make_key("example.test.")
    entry = signed(
        rrset("www.sub.example.test", "A", "192.0.2.1"), zone, private, public
    )
    assert dnssec._wildcard(entry) is None
    entry.validated_rrsig = entry.rrsigs[0].replace(labels=2)
    assert dnssec._wildcard(entry) == dns.name.from_text("*.example.test.")
    proof = rrset("a.example.test", "NSEC", "z.example.test. A RRSIG NSEC")
    assert proofs.wildcard_no_closer_proved(
        dns.name.from_text("www.sub.example.test."),
        dns.name.from_text("*.example.test."),
        dns.name.from_text("example.test."),
        [proof],
    )
    nsec3_proof = nsec3(b"\x00" * 20, b"\xff" * 20)
    assert proofs.wildcard_no_closer_proved(
        dns.name.from_text("www.sub.example.test."),
        dns.name.from_text("*.example.test."),
        dns.name.from_text("example.test."),
        [nsec3_proof],
    )


@pytest.mark.trio
async def test_validate_entry_secure_insecure_and_wildcard_errors(monkeypatch):
    private, public, zone = make_key("example.test.")
    entry = signed(rrset("www.example.test", "A", "192.0.2.1"), zone, private, public)
    context = resolution_context(dnssec=True)

    async def secure(_zone, _context):
        return security_for(zone, public)

    monkeypatch.setattr(dnssec, "zone_security", secure)
    assert await dnssec.validate_entry(entry, zone, context) > time.time()
    assert entry.validation == "secure"
    insecure = rrset("other.example.test", "A", "192.0.2.2")

    async def insecure_zone(_zone, _context):
        return ZoneSecurity(
            zone, "insecure", frozenset(), time.monotonic() + 1, float("inf")
        )

    monkeypatch.setattr(dnssec, "zone_security", insecure_zone)
    assert await dnssec.validate_entry(insecure, zone, context) == float("inf")
    assert insecure.validation == "insecure"
    wildcard = signed(
        rrset("www.sub.example.test", "A", "192.0.2.3"), zone, private, public
    )
    monkeypatch.setattr(dnssec, "zone_security", secure)
    monkeypatch.setattr(
        dnssec, "_wildcard", lambda _: dns.name.from_text("*.example.test.")
    )
    with pytest.raises(dnssec.DnssecBogusError, match="proof message"):
        await dnssec.validate_entry(wildcard, zone, context)


def test_negative_validation_secure_insecure_and_bogus():
    private, public, zone = make_key("example.test.")
    security = security_for(zone, public)
    authority = signed(soa(zone), zone, private, public)
    proof = signed(
        rrset(".", "NSEC", "z.example.test. A RRSIG NSEC"), zone, private, public
    )
    message = negative_message(dns.rcode.NXDOMAIN, authority, proof)
    soa_entry, proofs_found, expiration = dnssec.validate_negative(
        message,
        security,
        dns.name.from_text("www.sub.example.test."),
        dns.rdatatype.A,
    )
    assert soa_entry.validation == "secure"
    assert proofs_found[0].validation == "secure"
    assert expiration > time.time()
    insecure_security = ZoneSecurity(
        zone, "insecure", frozenset(), time.monotonic() + 1, float("inf")
    )
    _, insecure_proofs, _ = dnssec.validate_negative(
        message,
        insecure_security,
        dns.name.from_text("www.sub.example.test."),
        dns.rdatatype.A,
    )
    assert insecure_proofs[0].validation == "insecure"
    with pytest.raises(dnssec.DnssecBogusError, match="no SOA"):
        dnssec.validate_negative(
            negative_message(dns.rcode.NXDOMAIN, proof),
            security,
            dns.name.from_text("www.sub.example.test."),
            dns.rdatatype.A,
        )
    with pytest.raises(dnssec.DnssecBogusError, match="no NSEC"):
        dnssec.validate_negative(
            negative_message(dns.rcode.NXDOMAIN, authority),
            security,
            dns.name.from_text("www.sub.example.test."),
            dns.rdatatype.A,
        )
    with pytest.raises(dnssec.DnssecBogusError, match="negative proof failed"):
        dnssec.validate_negative(
            negative_message(dns.rcode.NOERROR, authority, proof),
            security,
            dns.name.from_text("www.sub.example.test."),
            dns.rdatatype.A,
        )


@pytest.mark.trio
async def test_zone_security_root_child_and_insecure_chains(monkeypatch):
    root_private, root_public, root = make_key(".")
    child_private, child_public, child = make_key("test.")
    root_keys = signed(
        rrset(root, "DNSKEY", root_public.to_text()), root, root_private, root_public
    )
    child_keys = signed(
        rrset(child, "DNSKEY", child_public.to_text()),
        child,
        child_private,
        child_public,
    )
    root_ds = dns.dnssec.make_ds(root, root_public, "SHA256")
    child_ds = dns.dnssec.make_ds(child, child_public, "SHA256")
    ds_entry = signed(
        rrset(child, "DS", child_ds.to_text()), root, root_private, root_public
    )
    STATE.trust_anchors[root] = (root_ds,)
    calls = []

    async def answer(name, rdtype, **kwargs):
        calls.append((name, rdtype))
        if name == root:
            return ResolutionResult(
                QueryKey.make(name, rdtype),
                0,
                answers=(root_keys,),
                raw=dns.message.Message(),
            )
        if rdtype == dns.rdatatype.DS:
            return ResolutionResult(
                QueryKey.make(name, rdtype),
                0,
                answers=(ds_entry,),
                raw=dns.message.Message(),
            )
        return ResolutionResult(
            QueryKey.make(name, rdtype),
            0,
            answers=(child_keys,),
            raw=dns.message.Message(),
        )

    monkeypatch.setattr(dnssec.resolver, "resolve_query", answer)
    context = resolution_context(dnssec=True)
    child_security = await dnssec.zone_security(child, context)
    assert child_security.status == "secure"
    assert child_security.keys == frozenset(child_keys.records)
    assert len(calls) == 3
    assert await dnssec.zone_security(child, context) is child_security
    deep = ResolutionContext(
        time.monotonic() + 1,
        "client",
        validation_depth=dnssec.MAX_VALIDATION_DEPTH + 1,
    )
    with pytest.raises(dnssec.DnssecBogusError, match="depth exceeded"):
        await dnssec.zone_security(dns.name.from_text("deep.test."), deep)
    STATE.zone_security[root] = ZoneSecurity(
        root, "insecure", frozenset(), time.monotonic() + 30, time.time() + 30
    )
    insecure = await dnssec.zone_security(dns.name.from_text("insecure."), context)
    assert insecure.status == "insecure"


@pytest.mark.trio
async def test_zone_security_lookup_uses_parent_deadline(monkeypatch):
    async def slow_answer(name, rdtype, **kwargs):
        await trio.sleep(0.2)
        return ResolutionResult(QueryKey.make(name, rdtype), 0)

    monkeypatch.setattr(dnssec.resolver, "resolve_query", slow_answer)
    context = resolution_context(timeout=0.01, dnssec=True)
    with pytest.raises(trio.TooSlowError):
        await dnssec.zone_security(dns.name.root, context)


def test_negative_parts_without_soa(monkeypatch):
    _, public, zone = make_key("example.test.")
    security = security_for(zone, public)
    proof = rrset(zone, "NSEC", "z.example.test. A RRSIG NSEC")
    message = negative_message(dns.rcode.NOERROR, proof)
    monkeypatch.setattr(dnssec, "_validate_signature", lambda *_: 123.0)
    insecure = ZoneSecurity(
        zone, "insecure", frozenset(), time.monotonic() + 60, time.time() + 60
    )
    soa_entry, proof_entries, _ = dnssec._negative_parts(
        message, insecure, dns.name.from_text("www.example.test."), dns.rdatatype.A
    )
    assert soa_entry is None
    assert proof_entries[0].validation == "insecure"
    soa_entry, _, expiration = dnssec._negative_parts(
        message, security, dns.name.from_text("www.example.test."), dns.rdatatype.DS
    )
    assert soa_entry is None
    assert expiration == 123.0

    monkeypatch.setattr(
        dnssec, "_negative_parts", lambda *_: (None, (proof,), float("inf"))
    )
    monkeypatch.setattr(
        dnssec.validation_proofs, "nxdomain_proved", lambda *_, **__: True
    )
    message.set_rcode(dns.rcode.NXDOMAIN)
    assert (
        dnssec.validate_negative(
            message, security, dns.name.from_text("www.example.test."), dns.rdatatype.A
        )[0]
        is None
    )


@pytest.mark.trio
async def test_wildcard_proof_value_error(monkeypatch):
    private, public, zone = make_key("example.test.")
    security = security_for(zone, public)
    entry = signed(
        rrset("www.sub.example.test", "A", "192.0.2.1"), zone, private, public
    )
    entry.validated_rrsig = entry.rrsigs[0].replace(labels=1)
    proof = rrset(zone, "NSEC", "z.example.test. A RRSIG NSEC")

    async def secure(*_):
        return security

    monkeypatch.setattr(dnssec, "zone_security", secure)
    monkeypatch.setattr(dnssec, "_validate_signature", lambda *_: time.time() + 60)

    def invalid(*_):
        raise ValueError("bad wildcard")

    monkeypatch.setattr(dnssec.validation_proofs, "wildcard_no_closer_proved", invalid)
    with pytest.raises(dnssec.DnssecBogusError, match="invalid wildcard proof"):
        await dnssec.validate_entry(
            entry,
            zone,
            resolution_context(dnssec=True),
            negative_message(dns.rcode.NOERROR, proof),
        )
