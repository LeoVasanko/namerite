"""Background refresh and root maintenance."""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import trio

from . import access, random, resolver
from .errors import EXPECTED_ERRORS, expected_error_group
from .model import (
    NegativeKey,
    QueryKey,
    RefreshTag,
    ResolutionOptions,
    ResolutionResult,
    UnexpectedResolutionError,
)
from .state import STATE

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from .model import Delegation, NegativeEntry, RRsetData

    RefreshEntry = RRsetData | NegativeEntry | Delegation

logger = logging.getLogger(__name__)

RECENTLY_USED_WINDOW = 900.0
REFRESH_CONCURRENCY = 4
MAINTENANCE_INTERVAL = 1.0


def _recent(entry: RefreshEntry, now: float) -> bool:
    return entry.last_used >= now - RECENTLY_USED_WINDOW


def _ready(tag: RefreshTag, entry: RefreshEntry, now: float) -> bool:
    if tag in STATE.refreshing or len(STATE.refreshing) >= REFRESH_CONCURRENCY:
        return False
    if not entry.usable or entry.refresh_at > now:
        return False
    if STATE.refresh_backoff.get(tag, 0.0) > now:
        return False
    return _recent(entry, now)


def _schedule(
    tag: RefreshTag,
    entry: RefreshEntry,
    callback: Callable[..., Awaitable[ResolutionResult]],
    query: dns.message.Message,
    listen: Sequence[str],
    *args: object,
) -> bool:
    now = time.monotonic()
    if not _ready(tag, entry, now):
        return False
    STATE.refreshing.add(tag)
    STATE.runtime.nursery.start_soon(
        _run_refresh,
        tag,
        callback,
        query,
        listen,
        *args,
    )
    return True


def _refresh_failed(tag: RefreshTag, error: BaseException) -> None:
    failures = STATE.refresh_failures.get(tag, 0) + 1
    STATE.refresh_failures[tag] = failures
    delay = min(60.0, 2.0**failures) * (0.8 + random.randbelow(4001) / 10_000)
    STATE.refresh_backoff[tag] = time.monotonic() + delay
    logger.debug("refresh failed for %s: %s", tag, error)


def _unexpected_result(
    query: dns.message.Message,
    error: BaseException,
) -> ResolutionResult:
    question = query.question[0]
    return ResolutionResult(
        QueryKey.make(question.name, question.rdtype, question.rdclass),
        dns.rcode.SERVFAIL,
        trace=getattr(error, "trace", ()),
        unexpected_error=True,
    )


async def _run_refresh(
    tag: RefreshTag,
    callback: Callable[..., Awaitable[ResolutionResult]],
    query: dns.message.Message,
    listen: Sequence[str],
    *args: object,
) -> None:
    started = time.monotonic()
    result = None
    trace = []
    try:
        result = await callback(*args)
    except EXPECTED_ERRORS as exc:
        trace.extend(getattr(exc, "trace", ()))
        _refresh_failed(tag, exc)
    except ExceptionGroup as exc:
        if expected_error_group(exc):
            trace.extend(getattr(exc, "trace", ()))
            _refresh_failed(tag, exc)
        else:
            result = _unexpected_result(query, exc)
            logger.exception("unexpected error refreshing %s", tag)
    except Exception as exc:
        result = _unexpected_result(query, exc)
        if not isinstance(exc, UnexpectedResolutionError) or not exc.reported:
            logger.exception("unexpected error refreshing %s", tag)
    else:
        STATE.refresh_failures.pop(tag, None)
        STATE.refresh_backoff.pop(tag, None)
    finally:
        STATE.refreshing.discard(tag)
        access.log(
            "♻️ ",
            _refresh_source(listen),
            access.AccessEvent(query, started, result, trace),
        )


async def _refresh_answer(key: QueryKey) -> ResolutionResult:
    return await resolver.resolve_query(
        key.name,
        key.rdtype,
        key.rdclass,
        options=ResolutionOptions(purpose="refresh", force_refresh=True),
    )


async def _refresh_nxdomain(key: NegativeKey) -> ResolutionResult:
    entry = STATE.nxdomain[key]
    return await resolver.resolve_query(
        key.name,
        entry.query_type,
        key.rdclass,
        options=ResolutionOptions(purpose="refresh", force_refresh=True),
    )


async def _prime_root_with_retries(listen: Sequence[str]) -> None:
    while True:
        current = STATE.delegations.get(dns.name.root)
        if current is not None and current.fresh(time.monotonic()):
            return
        await _run_refresh(
            RefreshTag("delegation", dns.name.root),
            resolver.prime_root,
            dns.message.make_query(dns.name.root, dns.rdatatype.NS),
            listen,
        )
        await trio.sleep(2.0)


def _refresh_source(listen: Sequence[str]) -> str:
    if listen:
        return access.source_ip((listen[0], 0))
    return "unknown"


def _entries() -> list[tuple]:
    entries = []
    for key, entry in list(STATE.answers.items()):
        entries.append(
            (
                RefreshTag("answer", key),
                entry,
                _refresh_answer,
                dns.message.make_query(key.name, key.rdtype, key.rdclass),
                (key,),
            ),
        )
    for key, entry in list(STATE.nxdomain.items()):
        entries.append(
            (
                RefreshTag("nxdomain", key),
                entry,
                _refresh_nxdomain,
                dns.message.make_query(key.name, entry.query_type, key.rdclass),
                (key,),
            ),
        )
    for key, entry in list(STATE.nodata.items()):
        entries.append(
            (
                RefreshTag("nodata", key),
                entry,
                _refresh_answer,
                dns.message.make_query(key.name, key.rdtype, key.rdclass),
                (key,),
            ),
        )
    for zone, entry in list(STATE.delegations.items()):
        if zone == dns.name.root:
            continue
        entries.append(
            (
                RefreshTag("delegation", zone),
                entry,
                resolver.refresh_delegation,
                dns.message.make_query(zone, dns.rdatatype.A),
                (zone,),
            ),
        )
    return entries


def _scan(listen: Sequence[str] = ()) -> None:
    now = time.monotonic()
    root = STATE.delegations.get(dns.name.root)
    if root is not None and root.refresh_at <= now:
        tag = RefreshTag("delegation", dns.name.root)
        if (
            tag not in STATE.refreshing
            and STATE.refresh_backoff.get(tag, 0.0) <= now
            and len(STATE.refreshing) < REFRESH_CONCURRENCY
        ):
            STATE.refreshing.add(tag)
            STATE.runtime.nursery.start_soon(
                _run_refresh,
                tag,
                resolver.prime_root,
                dns.message.make_query(dns.name.root, dns.rdatatype.NS),
                listen,
            )
    entries = _entries()
    if not entries:
        STATE.refresh_cursor = 0
        return
    start = STATE.refresh_cursor % len(entries)
    count = min(REFRESH_CONCURRENCY, len(entries))
    STATE.refresh_cursor = (start + count) % len(entries)
    for index in range(count):
        tag, entry, callback, query, args = entries[(start + index) % len(entries)]
        _schedule(tag, entry, callback, query, listen, *args)


async def run(listen: Sequence[str]) -> None:
    """Run background refresh tasks."""
    STATE.runtime.nursery.start_soon(_prime_root_with_retries, listen)
    while True:
        _scan(listen)
        await trio.sleep(MAINTENANCE_INTERVAL)
