"""Fixed IP-to-hostname mappings."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .model import QueryKey, ResolutionResult, RRsetData, canonical_name

MIN_HOST_FIELDS = 2
IPV4_VERSION = 4
IPV6_VERSION = 6
CONFIG: dict[
    dns.name.Name,
    tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...],
] = {}


def _add(
    mappings: dict[dns.name.Name, list[ipaddress.IPv4Address | ipaddress.IPv6Address]],
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    name: str,
) -> None:
    canonical = canonical_name(name)
    entries = mappings.setdefault(canonical, [])
    if address not in entries:
        entries.append(address)


def configure(
    value: str | Path | list[str | Path] | tuple[str | Path, ...] | None,
) -> None:
    """Load fixed mappings from hosts-format files."""
    if value is None:
        CONFIG.clear()
        return
    paths = [value] if isinstance(value, (str, Path)) else value
    mappings: dict[
        dns.name.Name,
        list[ipaddress.IPv4Address | ipaddress.IPv6Address],
    ] = {}
    for item in paths:
        path = Path(item)
        text = path.read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), 1):
            content = line.split("#", 1)[0]
            if not content.strip():
                continue
            fields = content.split()
            if len(fields) < MIN_HOST_FIELDS:
                msg = f"{path}:{number}: expected an IP address and hostname"
                raise ValueError(msg)
            try:
                address = ipaddress.ip_address(fields[0])
            except ValueError as exc:
                msg = f"{path}:{number}: invalid IP address {fields[0]!r}"
                raise ValueError(msg) from exc
            for name in fields[1:]:
                _add(mappings, address, name)
    CONFIG.clear()
    CONFIG.update((name, tuple(entries)) for name, entries in mappings.items())


def addresses(
    name: str | dns.name.Name,
    rdtype: int | None = None,
) -> list[str]:
    """Return fixed addresses for a hostname, optionally filtered by query type."""
    entries = CONFIG.get(canonical_name(name), ())
    if rdtype == dns.rdatatype.A:
        entries = tuple(entry for entry in entries if entry.version == IPV4_VERSION)
    elif rdtype == dns.rdatatype.AAAA:
        entries = tuple(entry for entry in entries if entry.version == IPV6_VERSION)
    return [str(entry) for entry in entries]


def result(key: QueryKey) -> ResolutionResult | None:
    """Return a local fixed-map answer before filtering, caching, or resolution."""
    if key.rdclass != dns.rdataclass.IN or key.rdtype not in {
        dns.rdatatype.A,
        dns.rdatatype.AAAA,
    }:
        return None
    entries = addresses(key.name, key.rdtype)
    if canonical_name(key.name) not in CONFIG:
        return None
    answers = ()
    if entries:
        rrset = dns.rrset.from_text(
            key.name,
            0,
            dns.rdataclass.to_text(key.rdclass),
            key.type_name,
            *entries,
        )
        answers = (RRsetData.from_rrset(rrset, "hosts"),)
    return ResolutionResult(key, dns.rcode.NOERROR, answers=answers, hosts=True)
