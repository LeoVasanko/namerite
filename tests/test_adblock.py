from __future__ import annotations

import logging
import threading
from unittest.mock import AsyncMock, Mock

import dns.message
import dns.name
import dns.rcode
import pytest
import trio

from namerite import __main__ as cli
from namerite import access, adblock, adguard, resolver
from namerite.blocklist_io import CacheEntry, Download
from namerite.state import STATE

SAMPLE = b"""! comment
||Telemetry.Example.com^
||example.org^
*.wild.test
not..valid
"""


def activate(data: bytes) -> None:
    filters = adguard.parse(data, include_combined=False).filters
    adblock.CONFIG["runtime"] = adblock.Runtime(filters, {})


@pytest.fixture(autouse=True)
def avoid_real_cache_writes(monkeypatch):
    monkeypatch.setattr(adblock, "write_cache", lambda *_: None)


def test_adblock_parse_and_match():
    result = adguard.parse(SAMPLE, include_combined=False)
    activate(SAMPLE)
    assert result.filters.block.suffixes == frozenset(
        {"telemetry.example.com", "example.org"}
    )
    assert adblock.blocked(dns.name.from_text("telemetry.example.com"))
    assert adblock.blocked(dns.name.from_text("sub.telemetry.example.com"))
    assert adblock.blocked(dns.name.from_text("example.org"))
    assert adblock.blocked(dns.name.from_text("ads.example.org"))
    assert adblock.blocked(dns.name.from_text("sub.wild.test"))
    assert not adblock.blocked(dns.name.from_text("wild.test"))
    assert not adblock.blocked(dns.name.from_text("example.net"))
    assert adblock.blocked(dns.name.root) is False


def test_adblock_file_fixture(tmp_path):
    path = tmp_path / "multi.txt"
    path.write_bytes(SAMPLE + b"||telemetry.001-studio.com^\n")
    result = adguard.parse(path.read_bytes(), include_combined=False)
    assert len(result.filters.block.suffixes) == 3
    activate(path.read_bytes())
    assert adblock.blocked(dns.name.from_text("sub.telemetry.001-studio.com"))


def test_adblock_configure_aliases_urls_and_paths(tmp_path):
    local = tmp_path / "local list.txt"
    adblock.configure(
        [
            "hagezi",
            "hagezi-normal",
            "hagezi-light",
            "hagezi-pro++",
            "hagezi-ultimate",
            "adguard",
            "pi-hole",
            "https://example.test/list",
            "https://example.test/list",
            str(local),
        ]
    )
    sources = adblock.CONFIG["sources"]
    assert [source.name for source in sources] == [
        "hagezi-normal",
        "hagezi-light",
        "hagezi-pro++",
        "hagezi-ultimate",
        "adguard",
        "pi-hole",
        "https://example.test/list",
        str(local),
    ]
    assert sources[0].url == adblock.HAGEZI_URL
    assert sources[5].url == adblock.SOURCE_URLS["pi-hole"]
    assert sources[-1].path == local
    with pytest.raises(ValueError):
        adblock.configure(" ")
    with pytest.raises(ValueError):
        adblock.configure("ftp://example.test/list")
    with pytest.raises(ValueError):
        adblock.configure("https://")
    adblock.configure(None)
    assert not adblock.blocked(dns.name.from_text("example.org"))


def test_adblock_unprefixed_aliases():
    adblock.configure(["light", "normal", "pro++", "ultimate"])
    sources = adblock.CONFIG["sources"]
    assert [source.name for source in sources] == [
        "hagezi-light",
        "hagezi-normal",
        "hagezi-pro++",
        "hagezi-ultimate",
    ]
    assert [source.url for source in sources] == [
        adblock.SOURCE_URLS[source.name] for source in sources
    ]


@pytest.mark.trio
async def test_adblock_local_startup_and_reuse(tmp_path):
    path = tmp_path / "list.txt"
    path.write_bytes(SAMPLE + b"0.0.0.0 exact.test alias.test\nplain.test # comment\n")
    adblock.configure(str(path))
    await adblock.load_cached()
    runtime = adblock.CONFIG["runtime"]
    assert adblock.blocked(dns.name.from_text("sub.example.org"))
    assert adblock.blocked(dns.name.from_text("alias.test"))
    assert not adblock.blocked(dns.name.from_text("sub.alias.test"))
    assert adblock.blocked(dns.name.from_text("plain.test"))
    assert not adblock.blocked(dns.name.from_text("sub.plain.test"))
    await adblock.load_cached()
    assert adblock.CONFIG["runtime"].filters is runtime.filters


@pytest.mark.trio
async def test_adblock_build_remote_reuse_and_errors():
    source = adblock.Source("remote", url="https://example.test/list")
    empty = adblock._empty_runtime()
    update = adblock.SourceUpdate(source, SAMPLE, "identity", "one")
    runtime, changed, errors, updated = adblock._build_runtime(
        [update], empty, threading.Event()
    )
    assert changed
    assert not errors
    assert updated == ["remote"]
    first_filters = runtime.filters
    same = adblock.SourceUpdate(source, SAMPLE, "identity", "two")
    runtime, changed, errors, updated = adblock._build_runtime(
        [same], runtime, threading.Event()
    )
    assert not changed
    assert not updated
    assert runtime.filters is first_filters
    assert runtime.states[source.key].etag == "two"
    unchanged = adblock.SourceUpdate(source, unchanged=True)
    runtime, changed, _, _ = adblock._build_runtime(
        [unchanged], runtime, threading.Event()
    )
    assert not changed
    assert runtime.filters is first_filters
    failed = adblock.SourceUpdate(source, error="offline")
    runtime, changed, errors, updated = adblock._build_runtime(
        [failed], runtime, threading.Event()
    )
    assert not changed
    assert errors == ["offline"]
    assert not updated
    assert runtime.filters is first_filters


def test_adblock_build_cache_and_cancellation(monkeypatch):
    source = adblock.Source("remote", url="https://example.test/list")
    entry = CacheEntry(SAMPLE, "identity", "cached")
    monkeypatch.setattr(adblock, "read_cache", Mock(return_value=entry))
    update = adblock.SourceUpdate(source, use_cache=True)
    runtime, changed, _, _ = adblock._build_runtime(
        [update], adblock._empty_runtime(), threading.Event()
    )
    assert changed
    assert runtime.states[source.key].etag == "cached"
    monkeypatch.setattr(adblock, "read_cache", Mock(return_value=None))
    runtime, changed, _, _ = adblock._build_runtime(
        [adblock.SourceUpdate(source, unchanged=True)],
        adblock._empty_runtime(),
        threading.Event(),
    )
    assert not changed
    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(adguard.FilterBuildCancelledError):
        adblock._build_runtime([update], runtime, cancelled)


@pytest.mark.trio
async def test_adblock_apply_timeout_and_cancel(monkeypatch):
    activate(SAMPLE)
    previous = adblock.CONFIG["runtime"]
    source = adblock.Source("remote", url="https://example.test/list")
    monkeypatch.setattr(adblock, "BUILD_TIMEOUT", 0)
    assert not await adblock._apply_updates([adblock.SourceUpdate(source, SAMPLE)])
    assert adblock.CONFIG["runtime"] is previous
    monkeypatch.setattr(adblock, "BUILD_TIMEOUT", 120)
    monkeypatch.setattr(
        adblock.trio.to_thread,
        "run_sync",
        AsyncMock(side_effect=adguard.FilterBuildCancelledError),
    )
    assert not await adblock._apply_updates([adblock.SourceUpdate(source, SAMPLE)])


@pytest.mark.trio
async def test_adblock_refresh_without_sources():
    adblock.configure(None)
    await adblock.refresh()


@pytest.mark.trio
async def test_adblock_refresh_combines_remote_sources(monkeypatch, caplog):
    adblock.configure(["https://one.test/list", "https://two.test/list"])

    class Client:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

    monkeypatch.setattr(adblock, "_create_client", Client)
    monkeypatch.setattr(
        adblock,
        "_download",
        AsyncMock(
            side_effect=(
                Download(b"||one.test^\n", "identity", "1"),
                Download(b"0.0.0.0 two.test\n", "identity", "2"),
            )
        ),
    )
    with caplog.at_level(logging.INFO, logger=adblock.logger.name):
        await adblock.refresh()
    updates = [record.message for record in caplog.records if "🛡️" in record.message]
    assert updates == [
        "🛡️ Updated https://one.test/list (1 rule) and https://two.test/list (1 rule)"
    ]
    assert adblock.blocked(dns.name.from_text("sub.one.test"))
    assert adblock.blocked(dns.name.from_text("two.test"))
    assert not adblock.blocked(dns.name.from_text("sub.two.test"))
    monkeypatch.setattr(
        adblock, "_download", AsyncMock(side_effect=adblock.BlocklistError("offline"))
    )
    await adblock.refresh()
    assert adblock.blocked(dns.name.from_text("one.test"))
    assert [
        record.message for record in caplog.records if "🛡️" in record.message
    ] == updates


@pytest.mark.trio
async def test_adblock_load_and_run(monkeypatch):
    adblock.configure(None)
    await adblock.run()
    cached = AsyncMock()
    refreshed = AsyncMock()
    monkeypatch.setattr(adblock, "load_cached", cached)
    monkeypatch.setattr(adblock, "refresh", refreshed)
    await adblock.load()
    cached.assert_awaited_once()
    refreshed.assert_awaited_once()
    adblock.configure("https://example.test/list")

    async def stop(_interval):
        raise RuntimeError("stop")

    monkeypatch.setattr(adblock.trio, "sleep", stop)
    with pytest.raises(RuntimeError, match="stop"):
        await adblock.run()
    assert refreshed.await_count == 2


@pytest.mark.trio
async def test_adblock_resolution_and_logging(caplog):
    activate(b"||example.org^\n")
    result = await resolver.resolve_query("ads.example.org", "A")
    assert result.blocked
    assert result.rcode == dns.rcode.NXDOMAIN
    assert not STATE.inflight
    assert STATE.stats["blocked_queries"] == 1
    assert resolver.cached_query("example.org", "A").blocked
    assert STATE.stats["blocked_queries"] == 2
    assert STATE.cache_hit_rate == 1.0
    query = dns.message.make_query("ads.example.org", "A")
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log("53u", "127.0.0.1", access.AccessEvent(query, 0.0, result))
    assert "blocked 🚫" in caplog.text
    assert "cached" not in caplog.text


def test_adblock_cli_sources():
    args = cli._parser().parse_args(
        ["--adblock", "adguard", "--adblock", "hagezi-light"]
    )
    assert args.adblock == ["adguard", "hagezi-light"]


def test_adblock_local_and_processing_errors(tmp_path):
    missing = adblock.Source("missing", path=tmp_path / "missing.txt")
    _, changed, errors, _ = adblock._build_runtime(
        [adblock.SourceUpdate(missing)],
        adblock._empty_runtime(),
        threading.Event(),
    )
    assert not changed
    assert "could not read blocklist" in errors[0]
    remote = adblock.Source("remote", url="https://example.test/list")
    _, changed, errors, _ = adblock._build_runtime(
        [adblock.SourceUpdate(remote, b"\xff", "identity")],
        adblock._empty_runtime(),
        threading.Event(),
    )
    assert not changed
    assert errors


@pytest.mark.trio
async def test_adblock_remote_not_modified_and_local_only_updates(
    tmp_path, monkeypatch
):
    source = adblock.Source("remote", url="https://example.test/list")
    monkeypatch.setattr(adblock, "_download", AsyncMock(return_value=None))
    results = {}
    await adblock._fetch_remote(None, source, None, results)
    assert results[source.key].unchanged
    path = tmp_path / "list.txt"
    path.write_bytes(SAMPLE)
    adblock.configure(str(path))
    updates = await adblock._updates_from_network()
    assert len(updates) == 1
    assert updates[0].source.path == path


@pytest.mark.trio
async def test_adblock_update_log_is_human_readable_and_silent_when_unchanged(caplog):
    source = adblock.Source("adguard", url="https://example.test/list")
    update = adblock.SourceUpdate(source, SAMPLE, "identity", "one")
    with caplog.at_level(logging.INFO, logger=adblock.logger.name):
        assert await adblock._apply_updates([update])
        assert not await adblock._apply_updates(
            [adblock.SourceUpdate(source, SAMPLE, "identity", "two")]
        )
    messages = [record.message for record in caplog.records if "🛡️" in record.message]
    assert messages == ["🛡️ Updated adguard (4 rules)"]
    assert adblock._update_names(["one", "two"]) == "one and two"
    assert adblock._update_names(["one", "two", "three"]) == "one, two, and three"
    assert adblock._rule_count(1) == "1 rule"
    assert adblock._rule_count(1000) == "1 000 rules"
    assert adblock._rule_count(1234567) == "1 234 567 rules"


@pytest.mark.trio
async def test_cached_startup_logs_loaded_only_for_cached_sources(
    tmp_path, monkeypatch, caplog
):
    local = tmp_path / "local.txt"
    local.write_bytes(SAMPLE)
    adblock.configure(["adguard", str(local)])
    monkeypatch.setattr(
        adblock,
        "read_cache",
        Mock(return_value=CacheEntry(SAMPLE, "identity", "cached")),
    )
    with caplog.at_level(logging.INFO, logger=adblock.logger.name):
        await adblock.load_cached()
    messages = [record.message for record in caplog.records if "🛡️" in record.message]
    assert messages == ["🛡️ Loaded adguard (4 rules)"]
    assert "Updated" not in caplog.text
    assert str(local) not in caplog.text
