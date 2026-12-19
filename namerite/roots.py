"""Root nameserver hints."""

from __future__ import annotations

import dns.name
import dns.rdatatype

from .model import Delegation, NameserverAddress, canonical_name

ROOT_HINTS = (
    ("a.root-servers.net.", "198.41.0.4", "2001:503:ba3e::2:30"),
    ("b.root-servers.net.", "170.247.170.2", "2801:1b8:10::b"),
    ("c.root-servers.net.", "192.33.4.12", "2001:500:2::c"),
    ("d.root-servers.net.", "199.7.91.13", "2001:500:2d::d"),
    ("e.root-servers.net.", "192.203.230.10", "2001:500:a8::e"),
    ("f.root-servers.net.", "192.5.5.241", "2001:500:2f::f"),
    ("g.root-servers.net.", "192.112.36.4", "2001:500:12::d0d"),
    ("h.root-servers.net.", "198.97.190.53", "2001:500:1::53"),
    ("i.root-servers.net.", "192.36.148.17", "2001:7fe::53"),
    ("j.root-servers.net.", "192.58.128.30", "2001:503:c27::2:30"),
    ("k.root-servers.net.", "193.0.14.129", "2001:7fd::1"),
    ("l.root-servers.net.", "199.7.83.42", "2001:500:9f::42"),
    ("m.root-servers.net.", "202.12.27.33", "2001:dc3::35"),
)

PREFERRED_ROOT_IPV4 = {
    "170.247.170.2",
    "192.33.4.12",
    "192.203.230.10",
}


def make_root_hint_delegation() -> Delegation:
    """Build the root-hints delegation."""
    addresses = []
    ns_names = []
    for nsname, ipv4, ipv6 in ROOT_HINTS:
        name = canonical_name(nsname)
        ns_names.append(name)
        addresses.extend(
            (
                NameserverAddress(name, dns.rdatatype.A, ipv4, float("inf")),
                NameserverAddress(name, dns.rdatatype.AAAA, ipv6, float("inf")),
            ),
        )
    return Delegation(
        dns.name.root,
        None,
        tuple(ns_names),
        addresses,
        3600000,
        0.0,
        float("inf"),
        float("inf"),
        0.0,
        "root-hints",
    )


ROOT_HINT_DELEGATION = make_root_hint_delegation()
