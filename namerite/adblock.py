"""Combined DNS blocklists with cached downloads and background refreshes."""

from __future__ import annotations

import hashlib
import logging
import threading
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import dns.name
import dns.rcode
import dns.rdatatype
import msgspec
import trio

from .model import ResolutionResult
from .state import STATE

if TYPE_CHECKING:
    import httpx

    from .model import QueryKey, RRsetData

from .adguard import FilterBuildCancelledError, FilterSet, merge_filters, parse
from .blocklist_io import (
    BlocklistError,
    Download,
    decode_payload,
    read_cache,
    read_local,
    write_cache,
)
from .blocklist_io import create_client as _create_client
from .blocklist_io import download as _download

SOURCE_URLS = {
    "hagezi-normal": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
    "hagezi-light": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
    "hagezi-pro++": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt",
    "hagezi-ultimate": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt",
    "adguard": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    "pi-hole": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
}
HAGEZI_URL = SOURCE_URLS["hagezi-normal"]
REFRESH_INTERVAL = 3600.0
BUILD_TIMEOUT = 120.0

logger = logging.getLogger(__name__)


class Source(msgspec.Struct, frozen=True):
    """A configured remote URL or local path."""

    name: str
    url: str | None = None
    path: Path | None = None

    @property
    def key(self) -> str:
        """Return the identity used for source state and caching."""
        return self.url or str(self.path)


class SourceState(msgspec.Struct, frozen=True):
    """A parsed source and the metadata needed to avoid rebuilding it."""

    filters: FilterSet
    digest: str
    etag: str | None = None
    signature: tuple[int, int] | None = None
    rule_count: int = 0


class Runtime(msgspec.Struct, frozen=True):
    """The atomically replaceable runtime filter state."""

    filters: FilterSet
    states: dict[str, SourceState]


class SourceUpdate(msgspec.Struct, frozen=True):
    """Downloaded bytes or instructions to reuse a source."""

    source: Source
    payload: bytes | None = None
    encoding: str = "identity"
    etag: str | None = None
    unchanged: bool = False
    use_cache: bool = False
    error: str | None = None


def _empty_runtime() -> Runtime:
    return Runtime(merge_filters(()), {})


_EMPTY_RUNTIME = _empty_runtime()
CONFIG: dict[str, object] = {"sources": [], "runtime": _EMPTY_RUNTIME}


def _make_source(value: str) -> Source:
    alias = value.lower()
    if alias == "hagezi":
        alias = "hagezi-normal"
    elif alias in {"light", "normal", "pro++", "ultimate"}:
        alias = f"hagezi-{alias}"
    if alias in SOURCE_URLS:
        return Source(alias, url=SOURCE_URLS[alias])
    if value.startswith(("http://", "https://")):
        if not urlsplit(value).netloc:
            msg = f"invalid adblock source {value!r}"
            raise ValueError(msg)
        return Source(value, url=value)
    if "://" in value:
        msg = f"invalid adblock source {value!r}"
        raise ValueError(msg)
    path = Path(value).expanduser()
    return Source(value, path=path)


def configure(values: list[str] | tuple[str, ...] | str | None) -> None:
    """Set blocklists from aliases, HTTP(S) URLs, or local paths."""
    CONFIG["runtime"] = _empty_runtime()
    sources = []
    seen = set()
    if values is None:
        CONFIG["sources"] = sources
        return
    if isinstance(values, str):
        values = [values]
    for value in values:
        source_value = value.strip()
        if not source_value:
            msg = "adblock source must not be empty"
            raise ValueError(msg)
        source = _make_source(source_value)
        if source.key not in seen:
            sources.append(source)
            seen.add(source.key)
    CONFIG["sources"] = sources


def _parse_state(
    data: bytes,
    previous: SourceState | None,
    cancel_event: threading.Event,
    *,
    etag: str | None = None,
    signature: tuple[int, int] | None = None,
) -> tuple[SourceState, bool]:
    digest = hashlib.sha256(data).hexdigest()
    if previous is not None and previous.digest == digest:
        return SourceState(
            previous.filters,
            previous.digest,
            etag,
            signature,
            previous.rule_count,
        ), False
    result = parse(
        data,
        include_combined=False,
        cancel_event=cancel_event,
    )
    return SourceState(
        result.filters,
        digest,
        etag,
        signature,
        result.counts["rule"],
    ), True


def _cached_state(
    source: Source,
    previous: SourceState | None,
    cancel_event: threading.Event,
) -> tuple[SourceState | None, bool]:
    entry = read_cache(source.url)
    if entry is None:
        return previous, False
    data = decode_payload(entry.payload, entry.encoding)
    return _parse_state(data, previous, cancel_event, etag=entry.etag)


def _local_state(
    source: Source,
    previous: SourceState | None,
    cancel_event: threading.Event,
) -> tuple[SourceState, bool]:
    try:
        stat = source.path.stat()
    except OSError as exc:
        msg = f"could not read blocklist {source.path}: {exc}"
        raise BlocklistError(msg) from exc
    signature = (stat.st_mtime_ns, stat.st_size)
    if previous is not None and previous.signature == signature:
        return previous, False
    data = read_local(source.path)
    return _parse_state(data, previous, cancel_event, signature=signature)


def _process_update(
    update: SourceUpdate,
    previous: SourceState | None,
    cancel_event: threading.Event,
) -> tuple[SourceState | None, bool]:
    source = update.source
    if source.path is not None:
        return _local_state(source, previous, cancel_event)
    if update.use_cache or (update.unchanged and previous is None):
        return _cached_state(source, previous, cancel_event)
    if update.unchanged:
        return previous, False
    download = Download(update.payload, update.encoding, update.etag)
    data = decode_payload(download.payload, download.encoding)
    state, changed = _parse_state(data, previous, cancel_event, etag=download.etag)
    write_cache(download, source.url)
    return state, changed


def _build_runtime(
    updates: list[SourceUpdate],
    previous: Runtime,
    cancel_event: threading.Event,
) -> tuple[Runtime, bool, list[str], list[str]]:
    states = dict(previous.states)
    changed = False
    errors = []
    updated = []
    for update in updates:
        if cancel_event.is_set():
            raise FilterBuildCancelledError
        source = update.source
        if update.error is not None:
            errors.append(update.error)
            continue
        try:
            state, source_changed = _process_update(
                update,
                states.get(source.key),
                cancel_event,
            )
        except (BlocklistError, UnicodeError) as exc:
            errors.append(str(exc))
            continue
        if state is not None:
            states[source.key] = state
            changed = changed or source_changed
            if source_changed:
                updated.append(source.name)
    if not changed:
        return Runtime(previous.filters, states), False, errors, updated
    active = tuple(
        states[update.source.key].filters
        for update in updates
        if update.source.key in states
    )
    filters = merge_filters(
        active,
        cancel_event=cancel_event,
    )
    return Runtime(filters, states), True, errors, updated


def _rule_count(count: int) -> str:
    formatted = f"{count:,}".replace(",", " ")
    return f"{formatted} rule" if count == 1 else f"{formatted} rules"


def _update_names(names: list[str]) -> str:
    match names:
        case [name]:
            return name
        case [first, second]:
            return f"{first} and {second}"
        case _:
            return f"{', '.join(names[:-1])}, and {names[-1]}"


async def _apply_updates(
    updates: list[SourceUpdate],
    *,
    startup: bool = False,
) -> bool:
    if not updates:
        return False
    previous = CONFIG.get("runtime", _EMPTY_RUNTIME)
    cancel_event = threading.Event()
    try:
        with trio.fail_after(BUILD_TIMEOUT):
            runtime, changed, errors, updated = await trio.to_thread.run_sync(
                _build_runtime,
                updates,
                previous,
                cancel_event,
                abandon_on_cancel=True,
            )
    except trio.TooSlowError, FilterBuildCancelledError:
        logger.warning("blocklist build timed out; retaining previous filters")
        return False
    finally:
        cancel_event.set()
    CONFIG["runtime"] = runtime
    for error in errors:
        logger.warning("%s", error)
    if changed:
        names = [
            update.source.name
            for update in updates
            if update.source.name in updated and (not startup or update.use_cache)
        ]
        if names:
            action = "Loaded" if startup else "Updated"
            details = [
                f"{update.source.name} "
                f"({_rule_count(runtime.states[update.source.key].rule_count)})"
                for update in updates
                if update.source.name in names
            ]
            logger.info("🛡️ %s %s", action, _update_names(details))
    return changed


async def _fetch_remote(
    client: httpx.AsyncClient,
    source: Source,
    previous: SourceState | None,
    results: dict[str, SourceUpdate],
) -> None:
    try:
        downloaded = await _download(
            client,
            source.url,
            None if previous is None else previous.etag,
        )
    except BlocklistError as exc:
        results[source.key] = SourceUpdate(source, error=str(exc))
        return
    if downloaded is None:
        results[source.key] = SourceUpdate(source, unchanged=True)
        return
    results[source.key] = SourceUpdate(
        source,
        downloaded.payload,
        downloaded.encoding,
        downloaded.etag,
    )


async def _updates_from_network() -> list[SourceUpdate]:
    sources = CONFIG.get("sources", ())
    previous = CONFIG.get("runtime", _EMPTY_RUNTIME)
    results = {
        source.key: SourceUpdate(source)
        for source in sources
        if source.path is not None
    }
    remote = [source for source in sources if source.url is not None]
    if remote:
        async with _create_client() as client, trio.open_nursery() as nursery:
            for source in remote:
                nursery.start_soon(
                    _fetch_remote,
                    client,
                    source,
                    previous.states.get(source.key),
                    results,
                )
    return [results[source.key] for source in sources]


async def load_cached() -> None:
    """Load available local and cached lists without any network access."""
    updates = [
        SourceUpdate(source, use_cache=source.url is not None)
        for source in CONFIG.get("sources", ())
    ]
    await _apply_updates(updates, startup=True)


async def refresh() -> None:
    """Refresh every source and atomically apply changed parsed structures."""
    if CONFIG.get("sources"):
        await _apply_updates(await _updates_from_network())


async def load() -> None:
    """Load cached sources, then refresh all remote sources for one-shot use."""
    await load_cached()
    await refresh()


async def run() -> None:
    """Refresh configured sources immediately and then once per hour."""
    if not CONFIG.get("sources"):
        return
    while True:
        await refresh()
        await trio.sleep(REFRESH_INTERVAL)


def blocked(name: dns.name.Name) -> bool:
    """Return whether the currently active combined filters block a name."""
    text = name.canonicalize().to_text(omit_final_dot=True)
    runtime = CONFIG.get("runtime", _EMPTY_RUNTIME)
    return runtime.filters.blocked(text)


def blocked_result(
    key: QueryKey,
    answers: tuple[RRsetData, ...] = (),
    *,
    name: dns.name.Name | None = None,
) -> ResolutionResult | None:
    """Return NXDOMAIN when a query or any alias target is blocked."""
    target = key.name if name is None else name
    if blocked(target):
        STATE.stats["blocked_queries"] += 1
        return ResolutionResult(
            key,
            dns.rcode.NXDOMAIN,
            answers=answers if name is not None else (),
            blocked=True,
        )
    collected = []
    for entry in answers:
        collected.append(entry)
        if entry.rdtype not in {dns.rdatatype.CNAME, dns.rdatatype.DNAME}:
            continue
        if any(blocked(record.target) for record in entry.records):
            STATE.stats["blocked_queries"] += 1
            return ResolutionResult(
                key,
                dns.rcode.NXDOMAIN,
                answers=tuple(collected),
                blocked=True,
            )
    return None
