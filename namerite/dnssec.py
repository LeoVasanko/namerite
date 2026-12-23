"""DNSSEC chain and negative-proof validation."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

import dns.dnssec
import dns.exception
import dns.name
import dns.rcode
import dns.rdata
import dns.rdatatype
import msgspec
import trio

from . import proofs as validation_proofs
from . import resolver
from .model import (
    InvalidResponseError,
    QueryKey,
    ResolutionContext,
    ResolutionOptions,
    ResolutionResult,
    RRsetData,
    ZoneSecurity,
    canonical_name,
)
from .state import STATE
from .wire import collect_rrsets

if TYPE_CHECKING:
    from collections.abc import Iterable


MAX_VALIDATION_DEPTH = 32


class DnssecBogusError(InvalidResponseError):
    """Invalid DNSSEC proof or signature."""


def _expiry(not_after: float, *entries: RRsetData) -> float:
    now = time.monotonic()
    signature_expiry = now + max(0.0, not_after - time.time())
    return min(signature_expiry, *(entry.expires_at for entry in entries))


def _validate_signature(entry: RRsetData, security: ZoneSecurity) -> float:
    now = time.time()
    rrset = entry.to_rrset(time.monotonic())
    errors = []
    for signature in entry.rrsigs:
        if signature.type_covered != entry.rdtype:
            continue
        if canonical_name(signature.signer) != security.zone:
            continue
        if signature.inception > now or signature.expiration < now:
            continue
        try:
            dns.dnssec.validate_rrsig(
                rrset,
                signature,
                {security.zone: security.keys},
                now=now,
            )
        except (
            dns.dnssec.ValidationFailure,
            dns.dnssec.UnsupportedAlgorithm,
            ValueError,
        ) as exc:
            errors.append(str(exc))
            continue
        entry.validated_rrsig = signature
        return signature.expiration
    detail = f": {'; '.join(errors)}" if errors else ""
    msg = (
        f"no valid RRSIG for {entry.name} {dns.rdatatype.to_text(entry.rdtype)}{detail}"
    )
    raise DnssecBogusError(
        msg,
    )


def _match_ds_keys(
    zone: dns.name.Name,
    ds_records: Iterable[dns.rdata.Rdata],
    dnskey_entry: RRsetData,
) -> frozenset:
    matched = set()
    for ds in ds_records:
        for key in dnskey_entry.records:
            if ds.key_tag != dns.dnssec.key_id(key) or ds.algorithm != key.algorithm:
                continue
            try:
                computed = dns.dnssec.make_ds(
                    zone,
                    key,
                    ds.digest_type,
                    validating=True,
                )
            except (
                dns.dnssec.UnsupportedAlgorithm,
                dns.dnssec.DeniedByPolicy,
                ValueError,
            ):
                continue
            if computed.digest == ds.digest:
                matched.add(key)
    if not matched:
        msg = f"no DNSKEY matches the DS RRset for {zone}"
        raise DnssecBogusError(msg)
    return frozenset(matched)


def _dnskey_from_result(result: ResolutionResult, zone: dns.name.Name) -> RRsetData:
    for entry in result.answers:
        if entry.rdtype == dns.rdatatype.DNSKEY and entry.name == zone:
            return entry
    msg = f"DNSKEY RRset missing for {zone}"
    raise DnssecBogusError(msg)


def _ds_from_result(result: ResolutionResult, zone: dns.name.Name) -> RRsetData | None:
    for entry in result.answers:
        if entry.rdtype == dns.rdatatype.DS and entry.name == zone:
            return entry
    return None


def _wildcard(entry: RRsetData) -> dns.name.Name | None:
    signature = entry.validated_rrsig
    if signature is None or signature.labels >= len(entry.name.labels) - 1:
        return None
    return dns.name.Name((b"*", *entry.name.labels[-(signature.labels + 1) :]))


def _negative_parts(
    message: dns.message.Message,
    security: ZoneSecurity,
    qname: dns.name.Name,
    qtype: int,
) -> tuple[RRsetData | None, tuple[RRsetData, ...], float]:
    authority = collect_rrsets(
        message.authority,
        source="DNSSEC validation",
        credibility=3,
    )
    soa = authority.get(QueryKey(security.zone, dns.rdatatype.SOA))
    proof_entries = tuple(
        entry
        for entry in authority.values()
        if entry.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}
    )
    if security.status == "insecure":
        if soa is not None:
            soa.validation = "insecure"
        for entry in proof_entries:
            entry.validation = "insecure"
        return soa, proof_entries, float("inf")
    if soa is None and qtype != dns.rdatatype.DS:
        msg = f"signed negative response for {qname} has no SOA"
        raise DnssecBogusError(msg)
    if not proof_entries:
        msg = f"signed negative response for {qname} has no NSEC/NSEC3 proof"
        raise DnssecBogusError(msg)
    expirations = []
    if soa is not None:
        expirations.append(_validate_signature(soa, security))
    expirations.extend(
        [_validate_signature(entry, security) for entry in proof_entries],
    )
    return soa, proof_entries, min(expirations)


def validate_negative(
    message: dns.message.Message,
    security: ZoneSecurity,
    qname: dns.name.Name,
    qtype: int,
) -> tuple[RRsetData | None, tuple[RRsetData, ...], float]:
    """Validate a signed negative DNS response."""
    soa, proof_entries, not_after = _negative_parts(
        message,
        security,
        qname,
        qtype,
    )
    if security.status == "insecure":
        return soa, proof_entries, not_after
    try:
        if message.rcode() == dns.rcode.NXDOMAIN:
            proved = validation_proofs.nxdomain_proved(
                qname,
                security.zone,
                list(proof_entries),
                allow_opt_out=qtype == dns.rdatatype.DS,
            )
        else:
            proved = validation_proofs.nodata_proved(
                qname,
                qtype,
                security.zone,
                list(proof_entries),
            )
    except ValueError as exc:
        msg = f"invalid negative proof for {qname}: {exc}"
        raise DnssecBogusError(msg) from exc
    if not proved:
        msg = f"negative proof failed for {qname} {dns.rdatatype.to_text(qtype)}"
        raise DnssecBogusError(msg)
    if soa is not None:
        soa.validation = "secure"
    for entry in proof_entries:
        entry.validation = "secure"
    return soa, proof_entries, not_after


async def validate_entry(
    entry: RRsetData,
    zone: dns.name.Name,
    context: ResolutionContext,
    message: dns.message.Message | None = None,
) -> float:
    """Validate one RRset and return its expiry."""
    security = await zone_security(zone, context)
    if security.status == "insecure":
        entry.validation = "insecure"
        entry.dnssec_not_after = float("inf")
        return float("inf")
    not_after = _validate_signature(entry, security)
    wildcard = _wildcard(entry)
    if wildcard is not None and wildcard != entry.name:
        if message is None:
            msg = f"wildcard response for {entry.name} has no proof message"
            raise DnssecBogusError(msg)
        authority = collect_rrsets(
            message.authority,
            source="DNSSEC wildcard validation",
            credibility=3,
        )
        proof_entries = [
            candidate
            for candidate in authority.values()
            if candidate.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}
        ]
        for proof in proof_entries:
            not_after = min(not_after, _validate_signature(proof, security))
        try:
            no_closer = validation_proofs.wildcard_no_closer_proved(
                entry.name,
                wildcard,
                zone,
                proof_entries,
            )
        except ValueError as exc:
            msg = f"invalid wildcard proof for {entry.name}: {exc}"
            raise DnssecBogusError(msg) from exc
        if not no_closer:
            msg = f"wildcard no-closer proof failed for {entry.name}"
            raise DnssecBogusError(msg)
    entry.validation = "secure"
    entry.dnssec_not_after = not_after
    STATE.stats["dnssec_validated_rrsets"] += 1
    return not_after


async def zone_security(
    zone: dns.name.Name,
    context: ResolutionContext,
) -> ZoneSecurity:
    """Return a zone's DNSSEC trust state."""
    zone = canonical_name(zone)
    now = time.monotonic()
    cached = STATE.zone_security.get(zone)
    if cached is not None and cached.fresh(now):
        return cached
    if context.validation_depth > MAX_VALIDATION_DEPTH:
        msg = f"DNSSEC validation depth exceeded at {zone}"
        raise DnssecBogusError(msg)

    if zone == dns.name.root:
        with trio.fail_after(context.remaining()):
            result = await resolver.resolve_query(
                zone,
                dns.rdatatype.DNSKEY,
                options=ResolutionOptions(
                    purpose="internal",
                    force_refresh=True,
                    dnssec=False,
                    validation_depth=context.validation_depth + 1,
                    allow_forward=context.allow_forward,
                ),
            )
        dnskey = _dnskey_from_result(result, zone)
        matched = _match_ds_keys(zone, STATE.trust_anchors[zone], dnskey)
        anchor_security = ZoneSecurity(zone, "secure", matched, now, float("inf"))
        not_after = _validate_signature(dnskey, anchor_security)
        security = ZoneSecurity(
            zone,
            "secure",
            frozenset(dnskey.records),
            _expiry(not_after, dnskey),
            not_after,
        )
    else:
        parent = await zone_security(
            zone.parent(),
            msgspec.structs.replace(
                context,
                validation_depth=context.validation_depth + 1,
                allow_forward=context.allow_forward,
            ),
        )
        if parent.status == "insecure":
            security = ZoneSecurity(
                zone,
                "insecure",
                frozenset(),
                parent.expires_at,
                parent.not_after,
            )
        else:
            with trio.fail_after(context.remaining()):
                ds_result = await resolver.resolve_query(
                    zone,
                    dns.rdatatype.DS,
                    options=ResolutionOptions(
                        purpose="internal",
                        force_refresh=True,
                        dnssec=False,
                        validation_depth=context.validation_depth + 1,
                        allow_forward=context.allow_forward,
                    ),
                )
            ds_entry = _ds_from_result(ds_result, zone)
            if ds_entry is None:
                if ds_result.raw is None:
                    msg = f"no DS proof message available for {zone}"
                    raise DnssecBogusError(msg)
                _, _, not_after = validate_negative(
                    ds_result.raw,
                    parent,
                    zone,
                    dns.rdatatype.DS,
                )
                proof_entries = tuple(
                    entry for entry in (*ds_result.answers, *ds_result.authority)
                )
                security = ZoneSecurity(
                    zone,
                    "insecure",
                    frozenset(),
                    _expiry(not_after, *proof_entries) if proof_entries else now,
                    not_after,
                )
            else:
                ds_not_after = _validate_signature(ds_entry, parent)
                with trio.fail_after(context.remaining()):
                    dnskey_result = await resolver.resolve_query(
                        zone,
                        dns.rdatatype.DNSKEY,
                        options=ResolutionOptions(
                            purpose="internal",
                            force_refresh=True,
                            dnssec=False,
                            validation_depth=context.validation_depth + 1,
                            allow_forward=context.allow_forward,
                        ),
                    )
                dnskey = _dnskey_from_result(dnskey_result, zone)
                matched = _match_ds_keys(zone, ds_entry.records, dnskey)
                anchor_security = ZoneSecurity(
                    zone,
                    "secure",
                    matched,
                    now,
                    float("inf"),
                )
                key_not_after = _validate_signature(dnskey, anchor_security)
                not_after = min(ds_not_after, key_not_after)
                security = ZoneSecurity(
                    zone,
                    "secure",
                    frozenset(dnskey.records),
                    _expiry(not_after, ds_entry, dnskey),
                    not_after,
                )
    STATE.zone_security[zone] = security
    STATE.stats[
        "dnssec_secure_zones"
        if security.status == "secure"
        else "dnssec_insecure_zones"
    ] += 1
    return security
