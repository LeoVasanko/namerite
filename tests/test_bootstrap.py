from __future__ import annotations

import ipaddress
import ssl
from types import SimpleNamespace
from unittest.mock import AsyncMock

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import httpcore
import pytest
import trio

from namerite import __main__ as cli
from namerite import bootstrap, forward, hosts, resolver
from namerite.errors import EXPECTED_ERRORS
from namerite.model import QueryKey, ResolutionResult, UpstreamError, canonical_name
from tests.support import (
    LocalAuthoritative,
    resolution_context,
    rrset,
    runtime,
    start_service,
)
from tests.test_resolver import prepare


def test_hosts_files_and_results(tmp_path):
    first = tmp_path / "first.hosts"
    first.write_text(
        "# comment\n"
        "192.0.2.1 Example.Test alias.test\n"
        "2001:db8::1 example.test\n"
        "192.0.2.1 example.test\n",
        encoding="utf-8",
    )
    second = tmp_path / "second.hosts"
    second.write_text("192.0.2.2 example.test\n", encoding="utf-8")
    hosts.configure([first, second])
    assert hosts.addresses("EXAMPLE.TEST", dns.rdatatype.A) == [
        "192.0.2.1",
        "192.0.2.2",
    ]
    assert hosts.addresses("example.test", dns.rdatatype.AAAA) == ["2001:db8::1"]
    assert hosts.addresses("alias.test", dns.rdatatype.A) == ["192.0.2.1"]
    key = QueryKey.make("example.test", "A")
    answer = hosts.result(key)
    assert answer.answers[0].ttl == 0
    assert [record.address for record in answer.answers[0].records] == [
        "192.0.2.1",
        "192.0.2.2",
    ]
    assert hosts.result(QueryKey.make("alias.test", "AAAA")).answers == ()
    assert hosts.result(QueryKey.make("example.test", "TXT")) is None
    assert hosts.result(QueryKey.make("other.test", "A")) is None
    assert trio.run(bootstrap.addresses, "example.test") == [
        "192.0.2.1",
        "2001:db8::1",
        "192.0.2.2",
    ]
    assert trio.run(bootstrap.addresses, "192.0.2.9") == ["192.0.2.9"]
    hosts.configure([])
    assert not hosts.CONFIG

    invalid = tmp_path / "invalid.hosts"
    invalid.write_text("192.0.2.3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="expected an IP"):
        hosts.configure(invalid)
    invalid.write_text("not-an-ip example.test\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid IP"):
        hosts.configure(invalid)
    hosts.configure(None)
    assert not hosts.CONFIG


def test_builtin_public_dns_and_loaded_override(tmp_path):
    expected = {
        "dns.google": (
            {"8.8.8.8", "8.8.4.4"},
            {"2001:4860:4860::8888", "2001:4860:4860::8844"},
        ),
        "cloudflare-dns.com": (
            {"1.1.1.1", "1.0.0.1"},
            {"2606:4700:4700::1111", "2606:4700:4700::1001"},
        ),
        "dns.quad9.net": (
            {"9.9.9.9", "149.112.112.112"},
            {"2620:fe::fe", "2620:fe::9"},
        ),
    }
    for name, (ipv4, ipv6) in expected.items():
        assert set(hosts.addresses(name, dns.rdatatype.A)) == ipv4
        assert set(hosts.addresses(name, dns.rdatatype.AAAA)) == ipv6
        assert trio.run(bootstrap.addresses, name) == hosts.addresses(name)
        assert hosts.result(QueryKey.make(name, "A")).hosts

    path = tmp_path / "override.hosts"
    path.write_text("203.0.113.53 dns.google\n", encoding="utf-8")
    hosts.configure(path)
    assert hosts.addresses("dns.google", dns.rdatatype.A) == ["203.0.113.53"]
    assert hosts.addresses("dns.google", dns.rdatatype.AAAA) == []
    assert trio.run(bootstrap.addresses, "dns.google") == ["203.0.113.53"]
    assert hosts.result(QueryKey.make("dns.google", "AAAA")).answers == ()


def test_cli_hosts_positions_and_errors(tmp_path, capsys):
    path = tmp_path / "local.hosts"
    path.write_text("192.0.2.4 fixed.test\n", encoding="utf-8")
    for argv in (
        ["--hosts", str(path), "resolve", "fixed.test"],
        ["serve", "--hosts", str(path)],
        ["resolve", "--hosts", str(path), "fixed.test"],
    ):
        args = cli._parser().parse_args(argv)
        cli._configure(args, cli._parser())
        assert hosts.addresses("fixed.test") == ["192.0.2.4"]
    with pytest.raises(SystemExit) as error:
        cli.main(["--hosts", str(tmp_path / "missing"), "resolve", "fixed.test"])
    assert error.value.code == 2
    assert "No such file" in capsys.readouterr().err


@pytest.mark.trio
async def test_hosts_precede_adblock_cache_and_forwarding(tmp_path, monkeypatch):
    path = tmp_path / "local.hosts"
    path.write_text("192.0.2.5 fixed.test\n", encoding="utf-8")
    hosts.configure(path)
    monkeypatch.setattr(
        resolver,
        "_adblock_result",
        lambda key: pytest.fail("adblock ran before hosts"),
    )
    monkeypatch.setattr(
        resolver,
        "cached_chain",
        lambda *args: pytest.fail("cache ran before hosts"),
    )
    result = await resolver.resolve_query("fixed.test", "A")
    assert result.hosts
    assert result.answers[0].records[0].address == "192.0.2.5"
    assert resolver.cached_query("fixed.test", "A").answers[0].records[0].address == (
        "192.0.2.5"
    )
    direct = await resolver._resolve(
        QueryKey.make("fixed.test", "A"), resolution_context()
    )
    assert direct.answers[0].records[0].address == "192.0.2.5"


def test_upstream_verification_and_log_identity():
    for protocol in ("dot", "doq", "https"):
        assert forward.Upstream(protocol, "resolver.test", 443).verify
        assert not forward.Upstream(protocol, "192.0.2.1", 443).verify
    assert not forward.Upstream("http", "resolver.test", 80).verify
    assert not forward.Upstream("udp", "resolver.test", 53).verify
    key = QueryKey.make("example.test", "A")
    response = dns.message.make_response(dns.message.make_query(key.name, key.rdtype))
    result = forward._result(
        key,
        response,
        forward.Upstream("https", "resolver.test", 443),
        resolution_context(),
    )
    assert result.trace[0].address == "resolver.test"
    result = forward._result(
        key,
        response,
        forward.Upstream("https", "192.0.2.1", 443),
        resolution_context(),
    )
    assert result.trace[0].address == "192.0.2.1"


@pytest.mark.trio
async def test_iterative_bootstrap_success_and_partial_failure(monkeypatch):
    async def iterate(key, context):
        if key.rdtype == dns.rdatatype.A:
            return ResolutionResult(
                key,
                dns.rcode.NOERROR,
                answers=(rrset(key.name, "A", "192.0.2.10"),),
            )
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(rrset(key.name, "AAAA", "2001:db8::10"),),
        )

    monkeypatch.setattr(resolver, "_iterate", iterate)
    assert set(await bootstrap.addresses("resolver.test")) == {
        "192.0.2.10",
        "2001:db8::10",
    }

    async def partial(key, context):
        if key.rdtype == dns.rdatatype.AAAA:
            raise UpstreamError("no IPv6")
        return await iterate(key, context)

    monkeypatch.setattr(resolver, "_iterate", partial)
    async with runtime():
        assert await bootstrap.addresses("resolver.test") == ["192.0.2.10"]
    monkeypatch.setattr(
        resolver,
        "_iterate",
        AsyncMock(side_effect=UpstreamError("offline")),
    )
    with pytest.raises(UpstreamError, match="offline"):
        await bootstrap.addresses("resolver.test")


@pytest.mark.trio
async def test_bootstrap_cname_chains_and_loops(monkeypatch):
    async def iterate(key, context):
        if key.name == dns.name.from_text("alias.test"):
            return ResolutionResult(
                key,
                dns.rcode.NOERROR,
                answers=(rrset(key.name, "CNAME", "target.test."),),
                next_name=dns.name.from_text("target.test."),
            )
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(rrset(key.name, "A", "192.0.2.20"),),
        )

    monkeypatch.setattr(resolver, "_iterate", iterate)
    assert await bootstrap.addresses("alias.test") == ["192.0.2.20"]
    monkeypatch.setattr(resolver, "MAX_ALIASES", 0)
    with pytest.raises(UpstreamError, match="depth"):
        await bootstrap.addresses("alias.test")
    monkeypatch.setattr(resolver, "MAX_ALIASES", 1)

    async def loop(key, context):
        return ResolutionResult(
            key,
            dns.rcode.NOERROR,
            answers=(rrset(key.name, "CNAME", "alias.test."),),
            next_name=dns.name.from_text("alias.test."),
        )

    monkeypatch.setattr(resolver, "_iterate", loop)
    with pytest.raises(UpstreamError, match="loop"):
        await bootstrap.addresses("alias.test")


@pytest.mark.trio
async def test_http_backend_address_failover_and_errors(monkeypatch):
    calls = []

    class Delegate:
        async def connect_tcp(self, host, port, **kwargs):
            calls.append((host, port))
            if host == "192.0.2.1":
                raise OSError("first failed")
            return "stream"

        async def connect_unix_socket(self, path, **kwargs):
            return path

        async def sleep(self, seconds):
            return seconds

    monkeypatch.setattr(
        bootstrap,
        "addresses",
        AsyncMock(return_value=["192.0.2.1", "192.0.2.2"]),
    )
    backend = bootstrap.Backend(Delegate())
    assert await backend.connect_tcp("example.test", 443) == "stream"
    assert calls == [("192.0.2.1", 443), ("192.0.2.2", 443)]
    assert await backend.connect_unix_socket("/tmp/test") == "/tmp/test"
    assert await backend.sleep(0) == 0

    monkeypatch.setattr(bootstrap, "addresses", AsyncMock(return_value=[]))
    with pytest.raises(httpcore.ConnectError, match="no addresses"):
        await backend.connect_tcp("example.test", 443)
    monkeypatch.setattr(
        bootstrap,
        "addresses",
        AsyncMock(side_effect=UpstreamError("bootstrap failed")),
    )
    with pytest.raises(httpcore.ConnectError, match="bootstrap failed"):
        await backend.connect_tcp("example.test", 443)

    class Failing(Delegate):
        async def connect_tcp(self, host, port, **kwargs):
            raise OSError(host)

    monkeypatch.setattr(
        bootstrap,
        "addresses",
        AsyncMock(return_value=["192.0.2.1", "192.0.2.2"]),
    )
    backend = bootstrap.Backend(Failing())
    with pytest.raises(OSError, match="192.0.2.2"):
        await backend.connect_tcp("example.test", 443)


@pytest.mark.trio
async def test_http_transport_uses_verifying_bootstrap_pool():
    transport = bootstrap.HTTPTransport()
    assert isinstance(transport._pool._network_backend, bootstrap.Backend)
    assert transport._pool._ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert transport._pool._ssl_context.check_hostname
    async with transport:
        pass


@pytest.mark.trio
async def test_https_hostname_verification_and_ip_opt_out(tmp_path, monkeypatch):
    path = tmp_path / "local.hosts"
    path.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    hosts.configure(path)
    async with runtime() as nursery:
        authority = await LocalAuthoritative().start(nursery)
        prepare(authority)
        service = await start_service(nursery, https=True)
        monkeypatch.setattr(
            resolver,
            "resolve_query",
            AsyncMock(
                return_value=ResolutionResult(
                    QueryKey.make("example.test", "A"),
                    dns.rcode.NOERROR,
                    answers=(rrset("example.test", "A", "192.0.2.123"),),
                    raw=dns.message.Message(),
                )
            ),
        )
        forward.configure(f"https://localhost:{service.https_port}/dns-query")
        with pytest.raises(EXPECTED_ERRORS):
            await forward.query(
                QueryKey.make("example.test", "A"), resolution_context()
            )
        forward.configure(None)
        forward.configure(f"https://127.0.0.1:{service.https_port}/dns-query")
        result = await forward.query(
            QueryKey.make("example.test", "A"), resolution_context()
        )
        assert result.answers[0].records[0].address == "192.0.2.123"
