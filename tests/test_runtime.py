from __future__ import annotations

import logging
import runpy
import shutil
import socket
import ssl
import subprocess
import sys
import time
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import dns.message
import dns.name
import dns.rcode
from aioquic import tls as aioquic_tls
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
import pytest
import trio
from namerite import __version__

from namerite import __main__ as cli
from namerite import (
    access,
    cache,
    doq,
    maintenance,
    probes,
    resolver,
    server,
    startupbox,
    tls,
)
from namerite.model import (
    EndpointKey,
    NegativeKey,
    ProbeState,
    QueryKey,
    RefreshTag,
    ResolutionError,
    ResolutionResult,
    UnexpectedResolutionError,
)
from namerite.state import STATE
from tests.support import delegation, rrset, runtime, soa


def test_probe_lifecycle():
    address = "192.0.2.1"
    assert probes.selection(address) == (["udp"], ["dot", "doq"])
    probes.initiated(address, "dot")
    probes.initiated(address, "doq")
    assert probes.selection(address) == (["udp"], [])
    probes.succeeded(address, "dot")
    probes.succeeded(address, "doq", established=True)
    established, pending = probes.selection(address)
    assert established == ["dot", "doq"]
    assert not pending
    for protocol in ("dot", "doq"):
        state = STATE.probe_states[EndpointKey(address, protocol)]
        state.session = None
        state.last_response = time.time() - probes.PROBE_PERSISTENCE - 1
    assert probes.selection(address)[0] == ["udp"]
    probes.failed(address, "dot", timed_out=True)
    assert probes.selection(address)[0] == ["udp"]
    STATE.probe_states[EndpointKey(address, "dot")].completed = 0
    assert "dot" in probes.selection(address)[1]
    STATE.probe_states[EndpointKey(address, "doq")].session = "pending"
    STATE.probe_states[EndpointKey(address, "doq")].initiated = 0
    assert STATE.probe_states[EndpointKey(address, "doq")].status == "success"
    assert probes.selection(address)[1] == ["dot"]
    assert STATE.probe_states[EndpointKey(address, "doq")].status == "timeout"


def test_stale_pending_probe():
    state = probes._state("192.0.2.2", "dot")
    state.session = "pending"
    state.initiated = time.time() - probes.ENCRYPTED_TIMEOUT - 1
    assert probes.selection("192.0.2.2")[0] == ["udp"]
    assert state.status == "timeout"


def test_tls_generation_cache_and_certbot_layout(tmp_path):
    certificate_path, key_path = tls.material()
    assert Path(certificate_path).is_file()
    assert Path(key_path).is_file()
    assert tls.material() == (certificate_path, key_path)
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(certificate_path, key_path)
    STATE.runtime.tls_material = None
    assert tls.material() == (certificate_path, key_path)
    STATE.runtime.tls_material = None
    with pytest.raises(FileNotFoundError):
        tls.material(str(tmp_path / "missing"))
    certbot = tmp_path / "certbot"
    certbot.mkdir()
    shutil.copyfile(certificate_path, certbot / "fullchain.pem")
    shutil.copyfile(key_path, certbot / "privkey.pem")
    certificate, key = tls._generate()
    assert certificate.startswith(b"-----BEGIN CERTIFICATE-----")
    assert b"PRIVATE KEY-----" in key.splitlines()[0]
    loaded_certificate = x509.load_pem_x509_certificate(certificate)
    assert isinstance(loaded_certificate.public_key(), ed25519.Ed25519PublicKey)
    assert isinstance(
        serialization.load_pem_private_key(key, password=None),
        ed25519.Ed25519PrivateKey,
    )
    assert tls.material(str(certbot)) == (
        str(certbot / "fullchain.pem"),
        str(certbot / "privkey.pem"),
    )


def test_maintenance_readiness_and_entries(monkeypatch):
    now = time.monotonic()
    entry = rrset("example.test", "A", "192.0.2.1")
    entry.last_used = now
    entry.refresh_at = now - 1
    tag = RefreshTag("answer", entry.key)
    assert maintenance._recent(entry, now)
    assert maintenance._ready(tag, entry, now)
    STATE.refreshing.add(tag)
    assert not maintenance._ready(tag, entry, now)
    STATE.refreshing.clear()
    entry.usable = False
    assert not maintenance._ready(tag, entry, now)
    entry.usable = True
    entry.refresh_at = now + 1
    assert not maintenance._ready(tag, entry, now)
    entry.refresh_at = now - 1
    STATE.refresh_backoff[tag] = now + 1
    assert not maintenance._ready(tag, entry, now)
    STATE.refresh_backoff.clear()
    entry.last_used = now - maintenance.RECENTLY_USED_WINDOW - 1
    assert not maintenance._ready(tag, entry, now)
    entry.last_used = 0
    entry.received_at = now
    assert maintenance._recent(entry, now)
    key = entry.key
    STATE.answers[key] = entry
    STATE.nxdomain[NegativeKey(key.name, key.rdclass)] = cache.store_nxdomain(
        key.name, key.rdtype, soa("example.test."), "client"
    )
    STATE.nodata[key] = cache.store_nodata(key, soa("example.test."), "client")
    STATE.delegations[dns.name.root] = delegation()
    STATE.delegations[key.name] = delegation(key.name)
    tags = [item[0].kind for item in maintenance._entries()]
    assert tags == ["answer", "nxdomain", "nodata", "delegation"]
    assert maintenance._refresh_ttl(RefreshTag("answer", key)) == 60
    negative_key = NegativeKey(key.name, key.rdclass)
    assert maintenance._refresh_ttl(RefreshTag("nxdomain", negative_key)) == 30
    assert maintenance._refresh_ttl(RefreshTag("nodata", key)) == 30
    assert maintenance._refresh_ttl(RefreshTag("delegation", key.name)) == 3600
    missing = QueryKey.make("missing.test", "A")
    assert maintenance._refresh_ttl(RefreshTag("answer", missing)) is None
    assert maintenance._refresh_ttl(RefreshTag("other", key)) is None


@pytest.mark.parametrize("ever_used", [True, False], ids=["used", "never-used"])
def test_maintenance_discards_refresh_due_unused_entry(monkeypatch, caplog, ever_used):
    now = time.monotonic()
    monkeypatch.setattr(maintenance.time, "monotonic", lambda: now)
    key = QueryKey.make("example.test", "A")
    tag = RefreshTag("answer", key)
    entry = rrset(key.name, "A", "192.0.2.1")
    entry.received_at = now - maintenance.RECENTLY_USED_WINDOW - 42
    entry.last_used = entry.received_at if ever_used else 0
    entry.refresh_at = now - 1
    entry.expires_at = now + 30
    STATE.answers[key] = entry
    STATE.refresh_backoff[tag] = now + 60
    STATE.refresh_failures[tag] = 2
    query = dns.message.make_query(key.name, key.rdtype)
    caplog.set_level(logging.INFO, logger="namerite.access")

    assert not maintenance._schedule(tag, entry, lambda: None, query)
    assert key not in STATE.answers
    assert tag not in STATE.refresh_backoff
    assert tag not in STATE.refresh_failures
    assert not maintenance._discard(tag, entry, query, now)
    assert not maintenance._discard(RefreshTag("other", key), entry, query, now)
    trash_messages = [
        record.message for record in caplog.records if record.message.startswith("🗑️")
    ]
    assert trash_messages == [
        f"🗑️  A example.test. unused {int(maintenance.RECENTLY_USED_WINDOW) + 42}s"
    ]


@pytest.mark.trio
async def test_refresh_success_expected_and_unexpected(caplog):
    caplog.set_level(logging.INFO)
    key = QueryKey.make("example.test", "A")
    query = dns.message.make_query(key.name, key.rdtype)
    result = ResolutionResult(
        key, dns.rcode.NOERROR, raw=dns.message.make_response(query)
    )
    async with runtime() as nursery:
        entry = rrset(key.name, "A", "192.0.2.1")
        entry.last_used = time.monotonic()
        entry.refresh_at = 0
        STATE.answers[key] = entry

        async def refresh():
            STATE.answers[key] = rrset(key.name, "A", "192.0.2.2", ttl=300)
            return result

        assert maintenance._schedule(RefreshTag("answer", key), entry, refresh, query)
        await trio.testing.wait_all_tasks_blocked()
        assert not STATE.refreshing
        assert not STATE.refresh_failures

        async def expected():
            raise ResolutionError("offline")

        await maintenance._run_refresh(RefreshTag("expected", key), expected, query)
        assert STATE.refresh_failures[RefreshTag("expected", key)] == 1

        async def unexpected():
            raise RuntimeError("unexpected refresh")

        await maintenance._run_refresh(RefreshTag("unexpected", key), unexpected, query)

        async def expected_group():
            raise ExceptionGroup("expected", [ResolutionError("offline")])

        await maintenance._run_refresh(RefreshTag("group", key), expected_group, query)

        async def unexpected_group():
            raise ExceptionGroup("unexpected", [RuntimeError("bad refresh")])

        await maintenance._run_refresh(
            RefreshTag("bad-group", key), unexpected_group, query
        )

        async def reported():
            raise UnexpectedResolutionError(RuntimeError("reported"), reported=True)

        await maintenance._run_refresh(RefreshTag("reported", key), reported, query)
    assert "unexpected refresh" in caplog.text
    assert "bad refresh" in caplog.text
    assert "💣" in caplog.text
    refresh_messages = [
        record.message for record in caplog.records if record.message.startswith("♻️")
    ]
    assert refresh_messages[0].startswith("♻️  A example.test. no upstream TTL 300 ✅ ")
    assert all("0.0.0.0" not in message for message in refresh_messages)


@pytest.mark.trio
async def test_failed_refresh_backs_off_instead_of_returning_stale_cache(
    monkeypatch, caplog
):
    resolver.DNSSEC = False
    key = QueryKey.make("stale.test", "A")
    entry = rrset(key.name, "A", "192.0.2.1")
    entry.expires_at = time.monotonic() - 1
    entry.refresh_at = 0
    STATE.answers[key] = entry
    tag = RefreshTag("answer", key)
    query = dns.message.make_query(key.name, key.rdtype)
    monkeypatch.setattr(
        resolver, "_resolve", AsyncMock(side_effect=ResolutionError("offline"))
    )
    caplog.set_level(logging.INFO, logger="namerite.access")

    async with runtime():
        await maintenance._run_refresh(tag, maintenance._refresh_answer, query, key)

    assert STATE.refresh_failures[tag] == 1
    assert STATE.refresh_backoff[tag] > time.monotonic()
    assert not maintenance._ready(tag, entry, time.monotonic())
    assert "cached ✅" not in caplog.text


def test_refresh_used_without_runtime():
    assert not maintenance.refresh_used(QueryKey.make("example.test", "A"))


@pytest.mark.trio
async def test_refresh_used_variants(monkeypatch):
    key = QueryKey.make("example.test", "A")
    result = ResolutionResult(key, dns.rcode.NOERROR, raw=dns.message.Message())
    monkeypatch.setattr(maintenance, "_refresh_answer", AsyncMock(return_value=result))
    monkeypatch.setattr(
        maintenance, "_refresh_nxdomain", AsyncMock(return_value=result)
    )
    async with runtime():
        STATE.answers[key] = rrset(key.name, "A", "192.0.2.1")
        assert maintenance.refresh_used(key)
        assert not maintenance.refresh_used(key)
        await trio.testing.wait_all_tasks_blocked()
        assert not STATE.refreshing

        nodata_key = QueryKey.make("nodata.test", "A")
        cache.store_nodata(nodata_key, soa("test."), "client")
        assert maintenance.refresh_used(nodata_key)
        await trio.testing.wait_all_tasks_blocked()

        nx_key = QueryKey.make("nx.test", "A")
        cache.store_nxdomain(nx_key.name, nx_key.rdtype, soa("test."), "client")
        assert maintenance.refresh_used(nx_key)
        await trio.testing.wait_all_tasks_blocked()

        for index in range(maintenance.REFRESH_CONCURRENCY):
            STATE.refreshing.add(RefreshTag("busy", index))
        assert not maintenance.refresh_used(QueryKey.make("busy.test", "A"))


@pytest.mark.trio
async def test_slow_refreshes_are_bounded_and_nonblocking(monkeypatch):
    maintenance.REFRESH_CONCURRENCY = 2
    key = QueryKey.make("example.test", "A")
    result = ResolutionResult(key, dns.rcode.NOERROR, raw=dns.message.Message())
    gate = trio.Event()
    calls = 0

    async def refresh(*_):
        nonlocal calls
        calls += 1
        await gate.wait()
        return result

    entries = []
    for index in range(3):
        entry = rrset(f"host{index}.test", "A", "192.0.2.1")
        entry.last_used = time.monotonic()
        entry.refresh_at = 0
        STATE.answers[entry.key] = entry
        entries.append(entry)

    monkeypatch.setattr(maintenance, "_refresh_answer", refresh)
    async with runtime():
        maintenance._scan()
        await trio.testing.wait_all_tasks_blocked()
        assert calls == 2
        assert len(STATE.refreshing) == 2
        maintenance._scan()
        assert calls == 2
        gate.set()
        await trio.testing.wait_all_tasks_blocked()
        assert not STATE.refreshing
        for entry in entries[:2]:
            entry.refresh_at = time.monotonic() + 3600
        maintenance._scan()
        await trio.testing.wait_all_tasks_blocked()
        assert calls == 3


@pytest.mark.trio
async def test_maintenance_run_batches_snapshot(monkeypatch):
    for index in range(3):
        entry = rrset(f"host{index}.test", "A", "192.0.2.1")
        STATE.answers[entry.key] = entry
    STATE.delegations[dns.name.root] = delegation()
    scheduled = []
    maintenance.SCAN_BATCH_SIZE = 2
    monkeypatch.setattr(
        maintenance, "_schedule", lambda tag, *args: scheduled.append(tag) or True
    )
    original_entries = maintenance._entries
    builds = 0

    def entries():
        nonlocal builds
        builds += 1
        return original_entries()

    sleeps = []

    async def pause(delay):
        sleeps.append(delay)
        if len(sleeps) == 2:
            raise RuntimeError("stop maintenance")

    monkeypatch.setattr(maintenance, "_entries", entries)
    monkeypatch.setattr(maintenance.trio, "sleep", pause)
    async with runtime():
        with pytest.raises(RuntimeError, match="stop maintenance"):
            await maintenance.run()
    assert builds == 1
    assert len(scheduled) == 3
    assert sleeps == [maintenance._scan_delay(3)] * 2


def test_maintenance_scan_delay_adapts_to_cache_size():
    assert maintenance._scan_delay(0) == maintenance.MAX_SCAN_INTERVAL
    assert maintenance._scan_delay(100) == maintenance.MAX_SCAN_INTERVAL
    assert maintenance._scan_delay(2_000) == maintenance.MAX_SCAN_INTERVAL
    assert maintenance._scan_delay(100_000) == pytest.approx(0.025)
    assert maintenance._scan_delay(10_000_000) == maintenance.MIN_SCAN_INTERVAL


@pytest.mark.trio
async def test_maintenance_scan_and_prime_retries(monkeypatch):
    now = time.monotonic()
    for index in range(10):
        entry = rrset(f"host{index}.test", "A", "192.0.2.1")
        entry.last_used = now
        entry.refresh_at = 0
        STATE.answers[entry.key] = entry
    scheduled = []
    maintenance.SCAN_BATCH_SIZE = 4
    monkeypatch.setattr(
        maintenance, "_schedule", lambda tag, *args: scheduled.append(tag) or True
    )
    maintenance._scan()
    maintenance._scan()
    assert len(scheduled) == 8
    assert STATE.refresh_cursor == 8
    maintenance._scan()
    maintenance._scan()
    assert len(scheduled) == 14
    assert STATE.refresh_cursor == 4
    calls = 0

    async def prime():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ResolutionError("try again")
        STATE.delegations[dns.name.root] = delegation()
        return ResolutionResult(QueryKey.make(".", "NS"), dns.rcode.NOERROR)

    async def no_sleep(_):
        return None

    monkeypatch.setattr(maintenance.resolver, "prime_root", prime)
    monkeypatch.setattr(maintenance.trio, "sleep", no_sleep)
    STATE.delegations[dns.name.root] = delegation(ttl=-1)
    await maintenance._prime_root_with_retries()
    assert calls == 2


def test_cache_statistics_log(monkeypatch, caplog):
    for name in ("one.test", "two.test"):
        entry = rrset(name, "A", "192.0.2.1")
        STATE.answers[entry.key] = entry
    key = QueryKey.make("negative.test", "A")
    cache.store_nxdomain(key.name, key.rdtype, soa("test."), "client")
    cache.store_nodata(key, soa("test."), "client")
    STATE.delegations[dns.name.root] = delegation()
    STATE.delegations[dns.name.from_text("child.test.")] = delegation(
        dns.name.from_text("child.test.")
    )
    STATE.started = 100
    STATE.cache_hit_rate = 0.75
    STATE.stats.update(
        resolution_queries=100,
        upstream_udp_queries=5,
        upstream_tcp_queries=1,
        upstream_dot_queries=2,
        upstream_doq_queries=1,
        upstream_doh_queries=1,
    )
    STATE.refreshing.add(RefreshTag("answer", key))
    caplog.set_level(logging.INFO, logger="namerite.access")
    monkeypatch.setattr(access.time, "monotonic", lambda: 105)

    access.log_cache_stats()

    assert caplog.records[-1].message == (
        "📊 6 items cached, 75% requests hit, in 20/s out 2/s, 1 refreshing"
    )
    STATE.stats["resolution_queries"] = 200
    STATE.stats["upstream_udp_queries"] = 10
    STATE.stats["upstream_tcp_queries"] = 2
    STATE.stats["upstream_dot_queries"] = 4
    STATE.stats["upstream_doq_queries"] = 2
    STATE.stats["upstream_doh_queries"] = 2
    STATE.refreshing.clear()
    monkeypatch.setattr(access.time, "monotonic", lambda: 110)
    access.log_cache_stats()
    assert caplog.records[-1].message == (
        "📊 6 items cached, 75% requests hit, in 20/s out 2/s"
    )


def test_cli_suppresses_quic_info_logs():
    args = cli._parser().parse_args([])
    cli._apply_common(args)
    quic_logger = logging.getLogger("quic")
    assert quic_logger.level == logging.WARNING
    assert not quic_logger.isEnabledFor(logging.INFO)
    assert quic_logger.isEnabledFor(logging.WARNING)


@pytest.mark.trio
async def test_udp_loop_starts_timer_after_receive(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(server.time, "monotonic", lambda: clock[0])

    class Sock:
        calls = 0

        async def recvfrom(self, _size):
            self.calls += 1
            if self.calls > 1:
                raise RuntimeError("stop loop")
            clock[0] = 100.25
            return b"query", ("127.0.0.1", 12345)

    tasks = []

    class Nursery:
        def start_soon(self, *args):
            tasks.append(args)

    with pytest.raises(RuntimeError, match="stop loop"):
        await server._udp_loop(Sock(), Nursery())
    assert tasks[0][0] is server._udp_reply
    assert tasks[0][-2] == 100.25
    assert tasks[0][-1] is None


@pytest.mark.trio
async def test_udp_loop_answers_cached_inline(monkeypatch):
    resolver.DNSSEC = False
    entry = rrset("cached.test", "A", "192.0.2.1")
    entry.expires_at = time.monotonic() - 1
    STATE.answers[entry.key] = entry
    query = dns.message.make_query("cached.test", "A")
    refreshes = []
    monkeypatch.setattr(maintenance, "refresh_used", refreshes.append)

    class Sock:
        calls = 0
        sent = []

        async def recvfrom(self, _size):
            self.calls += 1
            if self.calls > 1:
                raise RuntimeError("stop loop")
            return query.to_wire(), ("127.0.0.1", 12345)

        async def sendto(self, data, address):
            self.sent.append((data, address))

    class NoTasks:
        def start_soon(self, *args):
            raise AssertionError("cached response scheduled work")

    events = []
    monkeypatch.setattr(
        server.access,
        "log",
        lambda protocol, source, event: events.append(event),
    )
    sock = Sock()
    with pytest.raises(RuntimeError, match="stop loop"):
        await server._udp_loop(sock, NoTasks())
    assert len(sock.sent) == 1
    assert events[0].result.answers == (entry,)
    assert refreshes == [entry.key]
    assert STATE.stats["udp_responses"] == 1
    assert server._cached_response(dns.message.make_query("missing.test", "A")) is None
    assert server._cached_response(dns.message.make_query("cached.test", "ANY"))
    assert server._cached_response(dns.message.make_response(query))


@pytest.mark.trio
async def test_tcp_client_starts_timer_after_receive(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(server.time, "monotonic", lambda: clock[0])
    calls = 0

    async def receive(*_):
        nonlocal calls
        calls += 1
        if calls == 1:
            clock[0] = 100.25
            return b"\x00\x01"
        if calls == 2:
            return b"\x01"
        raise EOFError

    monkeypatch.setattr(server, "_receive_exactly", receive)
    events = []
    monkeypatch.setattr(
        server.access,
        "log",
        lambda protocol, source, event: events.append((protocol, event)),
    )

    class Stream:
        socket = SimpleNamespace(getpeername=lambda: ("127.0.0.1", 12345))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def send_all(self, data):
            pass

    await server._tcp_client(Stream())
    assert events[0][0] == "53t"
    assert events[0][1].started == 100.25


def test_cli_serve_and_errors(monkeypatch, capsys):
    monkeypatch.setattr(cli.server, "serve", AsyncMock())
    assert cli.main([]) == 0
    assert cli.server.serve.await_args.kwargs == {
        "tls_dir": None,
        "https": False,
        "high_ports": False,
    }
    monkeypatch.setattr(
        cli.server,
        "serve",
        AsyncMock(side_effect=ResolutionError("expected failure")),
    )
    assert cli.main([]) == 2
    assert "expected failure" in capsys.readouterr().err
    monkeypatch.setattr(
        cli.server,
        "serve",
        AsyncMock(
            side_effect=ExceptionGroup("expected", [ResolutionError("group failure")])
        ),
    )
    assert cli.main([]) == 2
    monkeypatch.setattr(cli.server, "serve", AsyncMock(side_effect=KeyboardInterrupt))
    assert cli.main([]) == 130


def test_find_resolution_error_recursive_and_interrupt(monkeypatch):
    nested = ExceptionGroup(
        "outer", [ExceptionGroup("inner", [ResolutionError("nested")])]
    )
    assert isinstance(cli._find_resolution_error(nested), ResolutionError)

    def interrupt():
        raise BaseExceptionGroup("interrupted", [KeyboardInterrupt()])

    monkeypatch.setattr(cli.trio, "run", lambda *_: interrupt())
    assert cli.main([]) == 130


def test_version_and_early_tracerite(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["namerite", "--version"])
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_module("namerite", run_name="__main__")
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out
    assert sys.excepthook.__module__ == "tracerite.hooks"


@pytest.mark.trio
async def test_certificate_reload(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.WARNING)
    certificate, key = tls._generate()
    (tmp_path / "fullchain.pem").write_bytes(certificate)
    (tmp_path / "privkey.pem").write_bytes(key)
    configuration = doq.make_configuration(str(tmp_path), https=True)
    STATE.runtime.dot_ssl_context = server._ssl_context(str(tmp_path), https=True)
    previous_certificate = configuration.certificate
    previous_context = STATE.runtime.dot_ssl_context
    certificate, key = tls._generate()
    (tmp_path / "fullchain.pem").write_bytes(certificate)
    (tmp_path / "privkey.pem").write_bytes(key)
    server.CERT_RELOAD_INTERVAL = 0.01
    async with trio.open_nursery() as nursery:
        nursery.start_soon(
            partial(
                server._reload_certificates, str(tmp_path), configuration, https=True
            )
        )
        await trio.sleep(0.04)
        assert configuration.certificate != previous_certificate
        assert STATE.runtime.dot_ssl_context is not previous_context

        def fail(*_):
            raise OSError("renewal")

        monkeypatch.setattr(server.tls, "material", fail)
        with trio.fail_after(1):
            while "could not reload certificates" not in caplog.text:
                await trio.sleep(0.01)
        nursery.cancel_scope.cancel()


@pytest.mark.parametrize("command", ["serve", "resolve"])
def test_removed_subcommands_are_rejected(command, capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main([command])
    assert exit_info.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


def test_https_requires_cert(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--https"])
    assert exit_info.value.code == 2
    assert "--https requires --cert" in capsys.readouterr().err


@pytest.mark.trio
async def test_bind_errors_are_aggregated(monkeypatch):
    class FailingSocket:
        def __init__(self):
            self.closed = False

        async def bind(self, address):
            raise OSError("QUIC busy")

        def close(self):
            self.closed = True

    async def udp_failure(*_):
        raise OSError("UDP busy")

    async def tcp_failure(*_, **__):
        raise OSError("TCP busy")

    notify_ready = Mock()
    prepare = AsyncMock()
    monkeypatch.setattr(server.forward, "prepare", prepare)
    monkeypatch.setattr(server, "LISTEN_ADDRESSES", ("0.0.0.0",))
    monkeypatch.setattr(server, "_udp_socket", udp_failure)
    monkeypatch.setattr(server.trio, "open_tcp_listeners", tcp_failure)
    monkeypatch.setattr(server.doq, "listener_socket", lambda _: FailingSocket())
    monkeypatch.setattr(server.systemd, "notify_ready", notify_ready)
    with pytest.raises(server.ListenError) as error:
        await server.serve(https=True, high_ports=True)
    prepare.assert_awaited_once_with()
    notify_ready.assert_not_called()
    message = str(error.value)
    for port in (1053, 1853, 1443):
        for protocol in ("tcp", "udp"):
            assert f"0.0.0.0:{port}/{protocol}" in message
    assert "UDP busy" in message
    assert "TCP busy" in message
    assert "QUIC busy" in message


def test_cli_bind_error_is_clean(monkeypatch, capsys):
    monkeypatch.setattr(
        cli.server,
        "serve",
        AsyncMock(side_effect=server.ListenError("could not bind listeners: busy")),
    )
    assert cli.main([]) == 2
    error = capsys.readouterr().err
    assert f"Namerite DNS {__version__}" in error
    assert error.endswith("could not bind listeners: busy\n")
    assert "Traceback" not in error


@pytest.mark.trio
async def test_bound_listeners_close():
    class Resource:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

        async def aclose(self):
            self.closed = True

    udp = Resource()
    tcp = Resource()
    quic = Resource()
    bound = server.BoundListeners(
        sockets=[udp],
        tcp=[(None, [tcp])],
        quic=[("0.0.0.0", 1053, quic)],
    )
    await bound.close()
    assert udp.closed and tcp.closed and quic.closed


def test_startup_box_and_banner(monkeypatch, capsys):
    startupbox.print_box("Namerite v1\nDNS")
    assert capsys.readouterr().err == (
        "╭─────────────╮\n│ Namerite v1 │\n│ DNS         │\n╰─────────────╯\n"
    )
    monkeypatch.setattr(cli.server, "serve", AsyncMock())
    assert cli.main([]) == 0
    output = capsys.readouterr()
    assert f"Namerite DNS {__version__}" in output.err
    assert "UDP/TCP 53 · DoT/DoQ 853" in output.err
    assert "Recursive DNS resolver" not in output.err
    assert not output.out


def test_modern_tls_defaults():
    context = aioquic_tls.Context(is_client=True)
    assert context._supported_groups[0] == aioquic_tls.Group.X25519MLKEM768
    assert aioquic_tls.Group.X25519 in context._supported_groups
    assert aioquic_tls.SignatureAlgorithm.ED25519 in context._signature_algorithms


def test_dsa_import_warnings_are_suppressed():
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import warnings; warnings.simplefilter('always'); "
            "import namerite; import dns.dnssecalgs.dsa",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "DSA is deprecated" not in result.stderr


def test_startup_banner_config_summary(monkeypatch, capsys):
    monkeypatch.setattr(cli.server, "serve", AsyncMock())
    assert (
        cli.main(
            [
                "--high-ports",
                "--https",
                "--cert",
                "certs",
                "--adblock",
                "adguard",
                "--adblock",
                "hagezi-light",
                "-r",
                "1.1.1.1",
            ]
        )
        == 0
    )
    output = capsys.readouterr().err
    assert "UDP/TCP 1053 · DoT/DoQ 1853 · HTTPS 1443" in output
    assert "blocklist" not in output
    assert "upstream" not in output
    assert "0.0.0.0" not in output
    assert "::" not in output


def test_application_logging_is_unprefixed_and_third_party_is_warning(capsys):
    args = cli._parser().parse_args([])
    cli._apply_common(args)
    assert logging.getLogger().level == logging.WARNING
    application = logging.getLogger("namerite")
    assert application.level == logging.INFO
    assert not application.propagate
    logging.getLogger("namerite.adblock").info("🛡️ Updated test")
    logging.getLogger("httpx").info("HTTP Request: GET https://example.test")
    assert capsys.readouterr().err == "🛡️ Updated test\n"


def test_tls_caddy_layout_and_scheme_validation(tmp_path):
    certificate, key = tls._generate()
    directory = tmp_path / "caddy"
    directory.mkdir()
    (directory / "domain.test.crt").write_bytes(certificate)
    (directory / "domain.test.key").write_bytes(key)
    assert tls.material(str(directory)) == (
        str(directory / "domain.test.crt"),
        str(directory / "domain.test.key"),
    )
    (directory / "fullchain.pem").write_bytes(certificate)
    STATE.runtime.tls_material = None
    with pytest.raises(FileNotFoundError, match="mixes certificate naming schemes"):
        tls.material(str(directory))
    (directory / "fullchain.pem").unlink()
    (directory / "other.test.crt").write_bytes(certificate)
    STATE.runtime.tls_material = None
    with pytest.raises(FileNotFoundError, match="one .crt/.key pair"):
        tls.material(str(directory))
    (directory / "other.test.crt").unlink()
    (directory / "domain.test.key").unlink()
    STATE.runtime.tls_material = None
    with pytest.raises(FileNotFoundError, match="one .crt/.key pair"):
        tls.material(str(directory))


@pytest.mark.trio
@pytest.mark.parametrize(
    ("family", "packet_info", "peer"),
    [
        (
            socket.AF_INET6,
            socket.inet_pton(socket.AF_INET6, "2a01:4f9:c010:52a9::1") + b"\0" * 4,
            ("::1", 12345),
        ),
        (
            socket.AF_INET,
            b"\x02\0\0\0" + socket.inet_pton(socket.AF_INET, "192.0.2.1") * 2,
            ("192.0.2.1", 12345),
        ),
    ],
)
async def test_udp_packet_info_is_preserved(monkeypatch, family, packet_info, peer):
    level = socket.IPPROTO_IPV6 if family == socket.AF_INET6 else socket.IPPROTO_IP
    kind = server._IPV6_PKTINFO if family == socket.AF_INET6 else server._IP_PKTINFO
    expected = (level, kind, packet_info)

    class Raw:
        def __init__(self):
            self.sent = None

        def detach(self):
            pass

        def recvmsg(self, _size, _ancillary_size):
            return b"query", [expected], 0, peer

        def sendmsg(self, buffers, ancillary, flags, address):
            self.sent = (buffers, ancillary, flags, address)

    class Sock:
        def fileno(self):
            return 1

    raw = Raw()
    sock = Sock()
    monkeypatch.setattr(server, "_SUPPORTS_PKTINFO", True)
    monkeypatch.setattr(server.socket, "socket", lambda fileno: raw)
    monkeypatch.setattr(server.trio.lowlevel, "wait_readable", AsyncMock())
    monkeypatch.setattr(server.trio.lowlevel, "wait_writable", AsyncMock())
    data, address, received_info = await server._recv_udp(sock)
    assert data == b"query"
    assert received_info == expected
    await server._send_udp_response(
        sock,
        address,
        access.AccessEvent(None, 0.0, None),
        b"response",
        received_info,
    )
    assert raw.sent == ([b"response"], [expected], 0, address)


@pytest.mark.trio
@pytest.mark.parametrize(
    ("host", "family", "level", "option"),
    [
        ("::1", socket.AF_INET6, socket.IPPROTO_IPV6, server._IPV6_RECVPKTINFO),
        ("0.0.0.0", socket.AF_INET, socket.IPPROTO_IP, server._IP_RECVPKTINFO),
    ],
)
async def test_udp_socket_enables_packet_info(monkeypatch, host, family, level, option):
    options = []

    class Sock:
        def __init__(self):
            self.family = family

        def setsockopt(self, *args):
            options.append(args)

        async def bind(self, _address):
            pass

    monkeypatch.setattr(server, "_SUPPORTS_PKTINFO", True)
    monkeypatch.setattr(server.trio.socket, "socket", lambda *_args, **_kwargs: Sock())
    await server._udp_socket(host, 53)
    assert (level, option, 1) in options


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux socket option")
def test_linux_ipv4_socket_uses_pktinfo_for_reception():
    assert server._IP_RECVPKTINFO == server._IP_PKTINFO


@pytest.mark.trio
async def test_udp_writes_are_serialized(monkeypatch):
    active = 0

    async def wait_writable(_sock):
        nonlocal active
        active += 1
        if active > 1:
            raise RuntimeError("concurrent UDP writers")
        await trio.sleep(0.01)
        active -= 1

    class Raw:
        def __init__(self):
            self.sent = 0

        def detach(self):
            pass

        def sendmsg(self, *_args):
            self.sent += 1

    class Sock:
        def fileno(self):
            return 1

    raw = Raw()
    sock = Sock()
    packet_info = (socket.IPPROTO_IPV6, server._IPV6_PKTINFO, b"info")
    monkeypatch.setattr(server, "_SUPPORTS_PKTINFO", True)
    monkeypatch.setattr(server.socket, "socket", lambda fileno: raw)
    monkeypatch.setattr(server.trio.lowlevel, "wait_writable", wait_writable)
    async with trio.open_nursery() as nursery:
        for _ in range(2):
            nursery.start_soon(
                server._send_udp_response,
                sock,
                ("::1", 12345),
                access.AccessEvent(None, 0.0, None),
                b"response",
                packet_info,
            )
    assert raw.sent == 2
    assert active == 0
