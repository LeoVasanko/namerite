from __future__ import annotations

import copy
import logging
import time

import dns.asyncquery
import dns.quic
import pytest
import trio

from namerite import (
    adblock,
    bootstrap,
    cache,
    dnssec,
    forward,
    hosts,
    maintenance,
    probes,
    proofs,
    resolver,
    server,
    transport,
    wire,
)
from namerite import tls
from namerite.state import STATE, Runtime
from tests.support import PORT_OVERRIDES

MUTABLE_MAPS = (
    STATE.answers,
    STATE.delegations,
    adblock.CONFIG,
    forward.CONFIG,
    hosts.CONFIG,
    STATE.doq_connections,
    STATE.endpoints,
    STATE.resolver_health,
    STATE.rate_limits,
    STATE.inflight,
    STATE.nodata,
    STATE.nxdomain,
    STATE.probe_states,
    STATE.refresh_backoff,
    STATE.refresh_failures,
    STATE.trust_anchors,
    STATE.zone_security,
)
LOGGERS = (
    logging.getLogger("namerite"),
    logging.getLogger("namerite.access"),
    logging.getLogger("namerite.resolver"),
    logging.getLogger("namerite.server"),
    logging.getLogger("namerite.maintenance"),
    logging.getLogger("quic"),
)
MODULES = (
    adblock,
    bootstrap,
    cache,
    dnssec,
    forward,
    hosts,
    maintenance,
    probes,
    proofs,
    resolver,
    server,
    transport,
    wire,
)


@pytest.fixture(autouse=True)
def isolate_runtime(monkeypatch, tmp_path):
    saved_maps = [(mapping, copy.deepcopy(mapping)) for mapping in MUTABLE_MAPS]
    saved_refreshing = STATE.refreshing.copy()
    saved_cursor = STATE.refresh_cursor
    saved_hit_rate = STATE.cache_hit_rate
    saved_started = STATE.started
    saved_stats_at = STATE.cache_stats_at
    saved_stats_resolutions = STATE.cache_stats_resolutions
    saved_stats_upstream = STATE.cache_stats_upstream
    saved_runtime = copy.copy(STATE.runtime)
    saved_stats = STATE.stats.copy()
    saved_constants = {
        (module, name): value
        for module in MODULES
        for name, value in vars(module).items()
        if name.isupper()
    }
    saved_loggers = [
        (logger, logger.propagate, logger.level, logger.handlers[:])
        for logger in LOGGERS
    ]
    for mapping in MUTABLE_MAPS:
        mapping.clear()
    STATE.refreshing.clear()
    STATE.refresh_cursor = 0
    STATE.cache_hit_rate = 1.0
    STATE.started = time.monotonic()
    STATE.cache_stats_at = 0.0
    STATE.cache_stats_resolutions = 0
    STATE.cache_stats_upstream = 0
    STATE.runtime = Runtime()
    STATE.stats.clear()
    original_open_tcp_stream = trio.open_tcp_stream
    original_socket_connect = trio._socket._SocketType.connect
    original_tls = dns.asyncquery.tls
    original_quic = dns.asyncquery.quic
    original_manager_connect = dns.quic.TrioQuicManager.connect

    async def open_tcp_stream(host, port, *args, **kwargs):
        return await original_open_tcp_stream(
            host, PORT_OVERRIDES.get(port, port), *args, **kwargs
        )

    async def socket_connect(sock, address):
        host, port = address
        await original_socket_connect(sock, (host, PORT_OVERRIDES.get(port, port)))

    async def tls(*args, **kwargs):
        if "port" in kwargs:
            kwargs["port"] = PORT_OVERRIDES.get(kwargs["port"], kwargs["port"])
        return await original_tls(*args, **kwargs)

    async def quic(*args, **kwargs):
        if "port" in kwargs:
            kwargs["port"] = PORT_OVERRIDES.get(kwargs["port"], kwargs["port"])
        return await original_quic(*args, **kwargs)

    def manager_connect(manager, address, port=853, *args, **kwargs):
        return original_manager_connect(
            manager, address, PORT_OVERRIDES.get(port, port), *args, **kwargs
        )

    monkeypatch.setattr(trio, "open_tcp_stream", open_tcp_stream)
    monkeypatch.setattr(trio._socket._SocketType, "connect", socket_connect)
    monkeypatch.setattr(dns.asyncquery, "tls", tls)
    monkeypatch.setattr(dns.asyncquery, "quic", quic)
    monkeypatch.setattr(dns.quic.TrioQuicManager, "connect", manager_connect)
    PORT_OVERRIDES.clear()
    yield
    PORT_OVERRIDES.clear()
    for mapping, saved in saved_maps:
        mapping.clear()
        mapping.update(saved)
    STATE.refreshing.clear()
    STATE.refreshing.update(saved_refreshing)
    STATE.refresh_cursor = saved_cursor
    STATE.cache_hit_rate = saved_hit_rate
    STATE.started = saved_started
    STATE.cache_stats_at = saved_stats_at
    STATE.cache_stats_resolutions = saved_stats_resolutions
    STATE.cache_stats_upstream = saved_stats_upstream
    STATE.runtime = saved_runtime
    STATE.stats.clear()
    STATE.stats.update(saved_stats)
    for (module, name), value in saved_constants.items():
        setattr(module, name, value)
    for logger, propagate, level, handlers in saved_loggers:
        for handler in logger.handlers[:]:
            if handler not in handlers:
                logger.removeHandler(handler)
                handler.close()
        for handler in handlers:
            if handler not in logger.handlers:
                logger.addHandler(handler)
        logger.propagate = propagate
        logger.setLevel(level)


@pytest.fixture
def cert(tmp_path):
    certificate, key = tls._generate()
    path = tmp_path / "local.pem"
    path.write_bytes(certificate + key)
    return str(path)
