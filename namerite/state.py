"""Mutable process-wide resolver state."""

from __future__ import annotations

import time
from collections import Counter
from typing import TYPE_CHECKING

import dns.name
import dns.quic
import dns.rdata
import msgspec

from .anchors import ROOT_TRUST_ANCHORS

if TYPE_CHECKING:
    import ssl
    import tempfile

    import trio

    from .doq import Peer, PeerKey
    from .model import (
        Delegation,
        EndpointHealth,
        EndpointKey,
        FlightKey,
        Inflight,
        NegativeEntry,
        NegativeKey,
        ProbeState,
        QueryKey,
        RefreshTag,
        RRsetData,
        ZoneSecurity,
    )


class Runtime(msgspec.Struct):
    """Resources whose lifetime is tied to the running resolver."""

    nursery: trio.Nursery | None = None
    tls_material: tuple[str, str] | None = None
    tls_tempdir: tempfile.TemporaryDirectory[str] | None = None
    dot_ssl_context: ssl.SSLContext | None = None


class DoqSession(msgspec.Struct):
    """Retained DNS-over-QUIC manager and connection."""

    manager: dns.quic.TrioQuicManager
    connection: dns.quic.TrioQuicConnection


class ResolverState(msgspec.Struct):
    """All mutable process-wide resolver state."""

    runtime: Runtime
    started: float
    answers: dict[QueryKey, RRsetData] = {}
    delegations: dict[dns.name.Name, Delegation] = {}
    nxdomain: dict[NegativeKey, NegativeEntry] = {}
    nodata: dict[QueryKey, NegativeEntry] = {}
    inflight: dict[FlightKey, Inflight] = {}
    zone_security: dict[dns.name.Name, ZoneSecurity] = {}
    trust_anchors: dict[dns.name.Name, tuple[dns.rdata.Rdata, ...]] = {}
    endpoints: dict[EndpointKey, EndpointHealth] = {}
    probe_states: dict[EndpointKey, ProbeState] = {}
    refreshing: set[RefreshTag] = set()
    refresh_backoff: dict[RefreshTag, float] = {}
    refresh_failures: dict[RefreshTag, int] = {}
    refresh_cursor: int = 0
    cache_hit_rate: float = 1.0
    cache_stats_at: float = 0.0
    cache_stats_resolutions: int = 0
    cache_stats_upstream: int = 0
    doq_connections: dict[PeerKey, Peer] = {}
    doq_managers: dict[str, DoqSession] = {}
    stats: Counter[str] = Counter()


STATE = ResolverState(
    runtime=Runtime(),
    started=time.monotonic(),
    trust_anchors={dns.name.root: ROOT_TRUST_ANCHORS},
)
