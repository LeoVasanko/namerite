from __future__ import annotations

import json
import logging
from compression import zstd
from pathlib import Path

import httpx
import pytest

from namerite import blocklist_io as io


class RawStream(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def test_decode_identity_and_zstd(monkeypatch):
    data = b"||example.test^\n"
    compressed = zstd.compress(data)
    assert io.decode_payload(data) == data
    assert io.decode_payload(compressed) == data
    assert io.decode_payload(compressed, "zstd") == data
    with pytest.raises(io.BlocklistError, match="unsupported"):
        io.decode_payload(data, "gzip")
    with pytest.raises(io.BlocklistError, match="invalid zstd"):
        io.decode_payload(io._ZSTD_MAGIC + b"bad")
    corrupted = compressed[:5] + b"\xff" + compressed[6:]
    with pytest.raises(io.BlocklistError, match="invalid zstd"):
        io.decode_payload(corrupted, "zstd")
    monkeypatch.setattr(io, "MAX_LIST_BYTES", 4)
    with pytest.raises(io.BlocklistError, match="too large"):
        io.decode_payload(b"12345")
    with pytest.raises(io.BlocklistError, match="too large"):
        io.decode_payload(zstd.compress(b"12345"), "zstd")
    with pytest.raises(io.BlocklistError):
        io.decode_payload(compressed[:-2], "zstd")


def test_local_read_and_limits(tmp_path, monkeypatch):
    path = tmp_path / "list.txt"
    path.write_bytes(b"example.test\n")
    assert io.read_local(path) == b"example.test\n"
    path.write_bytes(zstd.compress(b"compressed.test\n"))
    assert io.read_local(path) == b"compressed.test\n"
    monkeypatch.setattr(io, "MAX_LIST_BYTES", 2)
    with pytest.raises(io.BlocklistError, match="too large"):
        io.read_local(path)
    with pytest.raises(io.BlocklistError, match="could not read"):
        io.read_local(tmp_path / "missing.txt")


def test_cache_roundtrip_and_validation(tmp_path, monkeypatch):
    monkeypatch.setenv("CACHE_DIRECTORY", str(tmp_path))
    url = "https://example.test/list"
    assert io.read_cache(url) is None
    download = io.Download(zstd.compress(b"example.test\n"), "zstd", "etag")
    io.write_cache(download, url)
    entry = io.read_cache(url)
    assert entry == io.CacheEntry(download.payload, download.encoding, download.etag)
    payload_path, metadata_path = io._cache_paths(url)
    assert payload_path.parent == tmp_path / "blocklists"
    payload_path.write_bytes(b"tampered")
    with pytest.raises(io.BlocklistError, match="checksum"):
        io.read_cache(url)
    metadata_path.write_text("not json")
    with pytest.raises(io.BlocklistError, match="invalid blocklist cache"):
        io.read_cache(url)
    metadata_path.write_text(
        json.dumps({"encoding": "gzip", "etag": None, "sha256": ""})
    )
    with pytest.raises(io.BlocklistError):
        io.read_cache(url)
    metadata_path.write_text(json.dumps({"encoding": "identity", "etag": 1}))
    with pytest.raises(io.BlocklistError):
        io.read_cache(url)
    metadata_path.write_text(json.dumps({"encoding": "identity", "etag": None}))
    with pytest.raises(io.BlocklistError):
        io.read_cache(url)


def test_cache_write_failures_are_ignored(tmp_path, monkeypatch, caplog):
    cache_root = tmp_path / "file"
    cache_root.write_text("not a directory")
    monkeypatch.setenv("CACHE_DIRECTORY", str(cache_root))
    download = io.Download(b"data", "identity", None)
    with caplog.at_level(logging.DEBUG, logger=io.logger.name):
        io.write_cache(download, "https://example.test/list")
    assert "could not cache blocklist" in caplog.text


def test_cache_disabled_without_directory(tmp_path, monkeypatch):
    monkeypatch.delenv("CACHE_DIRECTORY", raising=False)
    url = "https://example.test/list"
    download = io.Download(b"data", "identity", "etag")
    assert io._cache_paths(url) is None
    assert io.read_cache(url) is None
    io.write_cache(download, url)
    assert not list(tmp_path.iterdir())


def test_atomic_write_replaces_file(tmp_path):
    path = tmp_path / "value"
    io._atomic_write(path, b"one")
    io._atomic_write(path, b"two")
    assert path.read_bytes() == b"two"
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.trio
async def test_http_raw_zstd_redirect_and_headers():
    compressed = zstd.compress(b"||example.test^\n")
    requests = []

    async def handler(request):
        requests.append(request)
        if request.url.path == "/start":
            return httpx.Response(
                302, headers={"Location": "https://example.test/list"}
            )
        return httpx.Response(
            200,
            headers={"Content-Encoding": "zstd", "ETag": "tag"},
            stream=RawStream(compressed),
        )

    client = io.create_client()
    client._transport = httpx.MockTransport(handler)
    downloaded = await io.download(client, "https://example.test/start", "old")
    await client.aclose()
    assert downloaded == io.Download(compressed, "zstd", "tag")
    assert requests[0].headers["User-Agent"] == "namerite/1"
    assert requests[0].headers["Accept-Encoding"] == "zstd"
    assert requests[0].headers["If-None-Match"] == "old"


@pytest.mark.trio
async def test_http_status_size_and_network_errors(monkeypatch):
    async def response_handler(request):
        if request.url.path == "/missing":
            return httpx.Response(404)
        if request.url.path == "/unchanged":
            return httpx.Response(304)
        return httpx.Response(200, stream=RawStream(b"12345"))

    client = httpx.AsyncClient(transport=httpx.MockTransport(response_handler))
    assert await io.download(client, "https://example.test/unchanged") is None
    with pytest.raises(io.BlocklistError, match="HTTP 404"):
        await io.download(client, "https://example.test/missing")
    monkeypatch.setattr(io, "MAX_LIST_BYTES", 4)
    with pytest.raises(io.BlocklistError, match="too large"):
        await io.download(client, "https://example.test/large")
    await client.aclose()

    async def fail(_request):
        raise httpx.ConnectError("offline")

    client = httpx.AsyncClient(transport=httpx.MockTransport(fail))
    with pytest.raises(io.BlocklistError, match="could not download"):
        await io.download(client, "https://example.test/list")
    await client.aclose()
