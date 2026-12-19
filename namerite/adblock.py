"""DNS blocklist downloading and hash-based matching."""

from __future__ import annotations

import http.client
from urllib.parse import urlsplit

import dns.exception
import dns.name
import trio

from .model import ResolutionError

HAGEZI_URL = (
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt"
)
DOWNLOAD_TIMEOUT = 30.0
MAX_LIST_BYTES = 64 * 1024 * 1024
HTTP_OK = 200
HTTPS_PORT = 443
HTTP_PORT = 80
CONFIG: dict[str, object] = {"urls": [], "loaded": set(), "exact": {}, "wildcard": {}}
_LOAD_LOCK = trio.Lock()


class BlocklistError(ResolutionError):
    """A blocklist could not be downloaded or parsed."""


def configure(values: list[str] | tuple[str, ...] | str | None) -> None:
    """Set blocklists from shorthand names or URLs."""
    CONFIG["urls"] = []
    CONFIG["loaded"] = set()
    CONFIG["exact"] = {}
    CONFIG["wildcard"] = {}
    if values is None:
        return
    if isinstance(values, str):
        values = [values]
    for value in values:
        source = value.strip()
        if not source:
            msg = "adblock source must not be empty"
            raise ValueError(msg)
        if source.lower() == "hagezi":
            source = HAGEZI_URL
        parsed = urlsplit(source)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            msg = f"invalid adblock source {source!r}"
            raise ValueError(msg)
        if source not in CONFIG["urls"]:
            CONFIG["urls"].append(source)


def _domain(line: str) -> tuple[str, bool]:
    wildcard = line.startswith("*.")
    if wildcard:
        line = line[2:]
    line = line.rstrip("^").lstrip(".").rstrip(".")
    if not line:
        msg = "empty blocklist entry"
        raise ValueError(msg)
    return dns.name.from_text(line).canonicalize().to_text(
        omit_final_dot=True,
    ), wildcard


def _parse(data: bytes) -> tuple[dict[str, bool], dict[str, bool]]:
    exact = {}
    wildcard = {}
    for raw_line in data.decode("utf-8").splitlines():
        line = raw_line.strip().lower()
        if not line or line.startswith(("!", "#", ";", "[")):
            continue
        line = line.split()[0].removeprefix("||")
        try:
            name, is_wildcard = _domain(line)
        except dns.exception.DNSException, UnicodeError, ValueError:
            continue
        target = wildcard if is_wildcard else exact
        target[name] = True
    return exact, wildcard


def _download(url: str) -> bytes:
    parsed = urlsplit(url)
    host = parsed.hostname
    if host is None:
        msg = f"invalid blocklist URL {url!r}"
        raise BlocklistError(msg)
    port = parsed.port or (HTTPS_PORT if parsed.scheme == "https" else HTTP_PORT)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    connection_class = (
        http.client.HTTPSConnection
        if parsed.scheme == "https"
        else http.client.HTTPConnection
    )
    try:
        connection = connection_class(host, port, timeout=DOWNLOAD_TIMEOUT)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        msg = f"could not download blocklist {url}: {exc}"
        raise BlocklistError(msg) from exc
    try:
        connection.request("GET", path, headers={"User-Agent": "namerite"})
        response = connection.getresponse()
        if response.status != HTTP_OK:
            msg = f"blocklist {url} returned HTTP {response.status}"
            raise BlocklistError(msg)
        data = response.read(MAX_LIST_BYTES + 1)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        msg = f"could not download blocklist {url}: {exc}"
        raise BlocklistError(msg) from exc
    finally:
        connection.close()
    if len(data) > MAX_LIST_BYTES:
        msg = f"blocklist {url} is too large"
        raise BlocklistError(msg)
    return data


async def load() -> None:
    """Download and activate all configured blocklists."""
    async with _LOAD_LOCK:
        loaded = CONFIG.setdefault("loaded", set())
        pending = [url for url in CONFIG.get("urls", []) if url not in loaded]
        if not pending:
            return
        exact = dict(CONFIG.get("exact", {}))
        wildcard = dict(CONFIG.get("wildcard", {}))
        for url in pending:
            new_exact, new_wildcard = await trio.to_thread.run_sync(
                lambda source=url: _parse(_download(source)),
            )
            exact.update(new_exact)
            wildcard.update(new_wildcard)
        CONFIG["exact"] = exact
        CONFIG["wildcard"] = wildcard
        loaded.update(pending)


def blocked(name: dns.name.Name) -> bool:
    """Return whether a name or any parent is blocked."""
    text = name.canonicalize().to_text(omit_final_dot=True)
    labels = text.split(".")
    for index in range(len(labels)):
        candidate = ".".join(labels[index:])
        if candidate in CONFIG.get("exact", {}):
            return True
        if index and candidate in CONFIG.get("wildcard", {}):
            return True
    return False
