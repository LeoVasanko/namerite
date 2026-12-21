"""Raw HTTPX downloads and optional persistent blocklist payload caching."""

from __future__ import annotations

import hashlib
import logging
import os
from compression import zstd
from contextlib import suppress
from pathlib import Path

import httpx
import msgspec

from .bootstrap import HTTPTransport
from .model import ResolutionError

DOWNLOAD_TIMEOUT = 30.0
MAX_LIST_BYTES = 64 * 1024 * 1024
USER_AGENT = "namerite/1"
HTTP_OK = 200
HTTP_NOT_MODIFIED = 304
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

logger = logging.getLogger(__name__)


class BlocklistError(ResolutionError):
    """A blocklist could not be downloaded, cached, or decoded."""


def _fail(message: str) -> None:
    raise BlocklistError(message)


def _invalid_metadata(message: str) -> None:
    raise ValueError(message)


class Download(msgspec.Struct, frozen=True):
    """An unmodified HTTP payload and its caching metadata."""

    payload: bytes
    encoding: str
    etag: str | None


class CacheEntry(msgspec.Struct, frozen=True):
    """A cached payload and its conditional-request metadata."""

    payload: bytes
    encoding: str
    etag: str | None


class CacheMetadata(msgspec.Struct, frozen=True):
    """Serialized cache metadata."""

    encoding: str
    etag: str | None
    sha256: str


def create_client() -> httpx.AsyncClient:
    """Create a client which leaves content decoding to the caller."""
    return httpx.AsyncClient(
        transport=HTTPTransport(),
        follow_redirects=True,
        timeout=httpx.Timeout(DOWNLOAD_TIMEOUT),
        headers={"User-Agent": USER_AGENT, "Accept-Encoding": "zstd"},
    )


def _read_limited(path: Path) -> bytes:
    try:
        with path.open("rb") as source:
            data = source.read(MAX_LIST_BYTES + 1)
    except OSError as exc:
        msg = f"could not read blocklist {path}: {exc}"
        raise BlocklistError(msg) from exc
    if len(data) > MAX_LIST_BYTES:
        msg = f"blocklist {path} is too large"
        raise BlocklistError(msg)
    return data


def decode_payload(payload: bytes, encoding: str = "identity") -> bytes:
    """Decode an identity or zstd payload with a decompressed size limit."""
    if encoding == "identity" and not payload.startswith(_ZSTD_MAGIC):
        if len(payload) > MAX_LIST_BYTES:
            msg = "blocklist is too large"
            raise BlocklistError(msg)
        return payload
    if encoding != "zstd" and not payload.startswith(_ZSTD_MAGIC):
        msg = f"unsupported blocklist content encoding {encoding!r}"
        raise BlocklistError(msg)
    try:
        decompressor = zstd.ZstdDecompressor()
        data = decompressor.decompress(payload, max_length=MAX_LIST_BYTES + 1)
    except zstd.ZstdError as exc:
        msg = f"invalid zstd blocklist: {exc}"
        raise BlocklistError(msg) from exc
    if len(data) > MAX_LIST_BYTES:
        msg = "decompressed blocklist is too large"
        raise BlocklistError(msg)
    if not decompressor.eof:
        msg = "invalid zstd blocklist: truncated stream"
        raise BlocklistError(msg)
    return data


def read_local(path: Path) -> bytes:
    """Read and decode a local blocklist."""
    return decode_payload(_read_limited(path))


def _cache_paths(url: str) -> tuple[Path, Path] | None:
    if not (directory := os.getenv("CACHE_DIRECTORY")):
        return None
    cache_dir = Path(directory) / "blocklists"
    key = hashlib.sha256(url.encode()).hexdigest()
    return cache_dir / f"{key}.payload", cache_dir / f"{key}.json"


def read_cache(url: str) -> CacheEntry | None:
    """Read a validated cached payload, returning None when none exists."""
    paths = _cache_paths(url)
    if paths is None:
        return None
    payload_path, metadata_path = paths
    if not payload_path.is_file() or not metadata_path.is_file():
        return None
    try:
        metadata = msgspec.json.decode(
            metadata_path.read_bytes(),
            type=CacheMetadata,
        )
        if metadata.encoding not in {"identity", "zstd"}:
            _invalid_metadata("invalid cache metadata")
        payload = _read_limited(payload_path)
        if hashlib.sha256(payload).hexdigest() != metadata.sha256:
            _invalid_metadata("cached blocklist checksum does not match")
    except (OSError, ValueError, msgspec.MsgspecError) as exc:
        msg = f"ignoring invalid blocklist cache for {url}: {exc}"
        raise BlocklistError(msg) from exc
    return CacheEntry(payload, metadata.encoding, metadata.etag)


def _atomic_write(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        temporary.write_bytes(data)
        temporary.replace(path)
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)


def write_cache(download: Download, url: str) -> None:
    """Persist a raw payload and ETag when configured, ignoring write failures."""
    paths = _cache_paths(url)
    if paths is None:
        return
    payload_path, metadata_path = paths
    metadata = CacheMetadata(
        download.encoding,
        download.etag,
        hashlib.sha256(download.payload).hexdigest(),
    )
    try:
        payload_path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write(payload_path, download.payload)
        _atomic_write(metadata_path, msgspec.json.encode(metadata))
    except OSError as exc:
        logger.debug("could not cache blocklist %s: %s", url, exc)


async def download(
    client: httpx.AsyncClient,
    url: str,
    etag: str | None = None,
) -> Download | None:
    """Download raw bytes, returning None for an HTTP 304 response."""
    headers = {"If-None-Match": etag} if etag else {}
    try:
        async with client.stream("GET", url, headers=headers) as response:
            if response.status_code == HTTP_NOT_MODIFIED:
                return None
            if response.status_code != HTTP_OK:
                _fail(f"blocklist {url} returned HTTP {response.status_code}")
            payload = bytearray()
            async for chunk in response.aiter_raw():
                if len(payload) + len(chunk) > MAX_LIST_BYTES:
                    _fail(f"blocklist {url} is too large")
                payload.extend(chunk)
            encoding = response.headers.get("Content-Encoding", "identity").lower()
            response_etag = response.headers.get("ETag")
    except BlocklistError:
        raise
    except httpx.HTTPError as exc:
        msg = f"could not download blocklist {url}: {exc}"
        raise BlocklistError(msg) from exc
    return Download(bytes(payload), encoding, response_etag)
