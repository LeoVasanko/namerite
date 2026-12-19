from __future__ import annotations

import http.client
import logging
from pathlib import Path
from unittest.mock import Mock

import dns.message
import dns.name
import dns.rcode
import pytest
import trio

from namerite import __main__ as cli
from namerite import access, adblock, resolver
from namerite.state import STATE

SAMPLE = b"""! comment
||Telemetry.Example.com^
||example.org^
*.wild.test
not..valid
"""


def test_adblock_parse_and_match():
    exact, wildcard = adblock._parse(SAMPLE)
    assert exact == {"telemetry.example.com": True, "example.org": True}
    assert wildcard == {"wild.test": True}
    adblock.CONFIG["exact"] = exact
    adblock.CONFIG["wildcard"] = wildcard
    assert adblock.blocked(dns.name.from_text("telemetry.example.com"))
    assert adblock.blocked(dns.name.from_text("sub.telemetry.example.com"))
    assert adblock.blocked(dns.name.from_text("example.org"))
    assert adblock.blocked(dns.name.from_text("ads.example.org"))
    assert adblock.blocked(dns.name.from_text("sub.wild.test"))
    assert not adblock.blocked(dns.name.from_text("wild.test"))
    assert not adblock.blocked(dns.name.from_text("example.net"))
    assert adblock.blocked(dns.name.root) is False


def test_adblock_full_fixture():
    path = Path("multi.txt")
    if not path.exists():
        pytest.skip("multi.txt fixture is not available")
    exact, wildcard = adblock._parse(path.read_bytes())
    assert len(exact) == 178002
    assert not wildcard
    assert exact["telemetry.001-studio.com"]
    adblock.CONFIG["exact"] = exact
    assert adblock.blocked(dns.name.from_text("sub.telemetry.001-studio.com"))


@pytest.mark.trio
async def test_adblock_repeated_downloads(monkeypatch):
    download = Mock(return_value=SAMPLE)
    monkeypatch.setattr(adblock, "_download", download)
    adblock.configure(
        ["hagezi", "https://example.test/list", "https://example.test/list"]
    )
    await adblock.load()
    await adblock.load()
    assert download.call_count == 2
    assert download.call_args_list[0].args[0] == adblock.HAGEZI_URL
    assert download.call_args_list[1].args[0] == "https://example.test/list"
    assert adblock.blocked(dns.name.from_text("example.org"))
    adblock.configure(None)
    assert not adblock.blocked(dns.name.from_text("example.org"))


def test_adblock_empty_and_malformed_input():
    with pytest.raises(ValueError):
        adblock.configure(" ")
    with pytest.raises(ValueError):
        adblock._domain("*.^")
    with pytest.raises(adblock.BlocklistError):
        adblock._download("https://")


def test_adblock_http_status_and_size(monkeypatch):
    class Response:
        def __init__(self, status, data):
            self.status = status
            self.data = data

        def read(self, _count):
            return self.data

    class Connection:
        response = Response(503, b"")

        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return self.response

        def close(self):
            pass

    monkeypatch.setattr(adblock.http.client, "HTTPConnection", Connection)
    with pytest.raises(adblock.BlocklistError, match="HTTP 503"):
        adblock._download("http://example.test/list")
    Connection.response = Response(200, b"abc")
    monkeypatch.setattr(adblock, "MAX_LIST_BYTES", 2)
    with pytest.raises(adblock.BlocklistError, match="too large"):
        adblock._download("http://example.test/list")


def test_adblock_https_download(monkeypatch):
    class Response:
        status = 200

        def read(self, _count):
            return SAMPLE

    class Connection:
        path = None

        def __init__(self, *args, **kwargs):
            pass

        def request(self, _method, path, headers):
            Connection.path = path

        def getresponse(self):
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(adblock.http.client, "HTTPSConnection", Connection)
    assert adblock._download("https://example.test/list?x=1") == SAMPLE
    assert Connection.path == "/list?x=1"


@pytest.mark.trio
async def test_adblock_resolution_and_logging(caplog):
    adblock.CONFIG["exact"] = {"example.org": True}
    result = await resolver.resolve_query("ads.example.org", "A")
    assert result.blocked
    assert result.rcode == dns.rcode.NXDOMAIN
    assert not STATE.inflight
    assert STATE.stats["blocked_queries"] == 1
    assert resolver.cached_query("example.org", "A").blocked
    assert STATE.stats["blocked_queries"] == 2
    query = dns.message.make_query("ads.example.org", "A")
    with caplog.at_level(logging.INFO, logger="namerite.access"):
        access.log("U53", "127.0.0.1", access.AccessEvent(query, 0.0, result))
    assert "blocked ⚠️" in caplog.text
    assert "cached" not in caplog.text


def test_adblock_cli_and_invalid_source():
    args = cli._parser().parse_args(
        ["--adblock", "hagezi", "--adblock", "https://example.test/list"]
    )
    assert args.adblock == ["hagezi", "https://example.test/list"]
    with pytest.raises(ValueError):
        adblock.configure("ftp://example.test/list")


def test_adblock_download_error(monkeypatch):
    monkeypatch.setattr(
        adblock.http.client,
        "HTTPConnection",
        Mock(side_effect=OSError("offline")),
    )
    with pytest.raises(adblock.BlocklistError):
        adblock._download("http://example.test/list")

    class FailingConnection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            raise http.client.HTTPException("bad response")

        def close(self):
            pass

    monkeypatch.setattr(adblock.http.client, "HTTPConnection", FailingConnection)
    with pytest.raises(adblock.BlocklistError):
        adblock._download("http://example.test/list")
