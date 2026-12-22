"""Forwarding to a recursive upstream resolver."""

from __future__ import annotations

import http.client
import ipaddress
import logging
import time
from typing import NoReturn
from urllib.parse import urlsplit

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import msgspec
import trio

from . import bootstrap, transport
from .cache import store_nodata, store_nxdomain, store_rrset
from .errors import EXPECTED_ERRORS
from .model import (
    QueryKey,
    ResolutionContext,
    ResolutionResult,
    UpstreamError,
    UpstreamStep,
    error_with_trace,
)
from .state import STATE
from .wire import collect_rrsets, make_upstream_query, valid_response

FORWARD_TIMEOUT = 4.0
RESOLVER_REFRESH_INTERVAL = 300.0
MAX_PORT = 65535
HTTP_DEFAULT_PORT = 80
HTTP_OK = 200

logger = logging.getLogger(__name__)


class Upstream(msgspec.Struct, frozen=True):
    """Recursive upstream connection parameters."""

    protocol: str
    host: str
    port: int
    path: str = "/dns-query"

    @property
    def is_ip(self) -> bool:
        """Return whether the configured host is an IP literal."""
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    @property
    def verify(self) -> bool:
        """Return whether TLS certificates should be authenticated."""
        return self.protocol in {"dot", "doq", "https"} and not self.is_ip


def _step(upstream: Upstream) -> UpstreamStep:
    return UpstreamStep(
        upstream.host,
        "h3"
        if upstream.protocol == "https"
        else "doh"
        if upstream.protocol == "http"
        else upstream.protocol,
        None,
        None,
    )


DIRECT_UPSTREAM = Upstream("direct", "direct", 0)
CONFIG: dict[str, object] = {
    "upstreams": [DIRECT_UPSTREAM],
    "addresses": {},
    "health": {},
    "customized": False,
}
SPECIAL_UPSTREAMS = {
    "google": "https://dns.google/dns-query",
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "quad9": "https://dns.quad9.net/dns-query",
}


def _error(message: str) -> NoReturn:
    raise ValueError(message)


def _port(value: int | None, default: int) -> int:
    port = default if value is None else value
    if not 1 <= port <= MAX_PORT:
        msg = "upstream port must be between 1 and 65535"
        raise ValueError(msg)
    return port


def _plain_host(value: str) -> tuple[str, int]:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return value, 53
    try:
        parsed = urlsplit(f"dns://{value}")
        host = parsed.hostname
        port = _port(parsed.port, 53)
    except ValueError as exc:
        msg = f"invalid upstream {value!r}"
        raise ValueError(msg) from exc
    if host is None:
        msg = f"invalid upstream {value!r}"
        raise ValueError(msg)
    return host, port


def _parse(value: str) -> Upstream:
    alias = value.lower()
    if alias == "local":
        _error("unsupported upstream 'local'; use 'direct'")
    if alias == "direct":
        return DIRECT_UPSTREAM
    value = SPECIAL_UPSTREAMS.get(alias, value)
    if "://" not in value:
        if "/" in value:
            value = f"https://{value}"
        else:
            host, port = _plain_host(value)
            return Upstream("udp", host, port)
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"dns", "udp", "dot", "doq", "http", "https"}:
            _error(f"unsupported upstream scheme {scheme!r}")
        if parsed.username or parsed.password or parsed.fragment:
            _error(f"invalid upstream {value!r}")
        host = parsed.hostname
        if host is None:
            _error(f"invalid upstream {value!r}")
        protocol = "udp" if scheme in {"dns", "udp"} else scheme
        default_port = {"udp": 53, "dot": 853, "doq": 853, "http": 80, "https": 443}[
            protocol
        ]
        port = _port(parsed.port, default_port)
        path = parsed.path or "/dns-query"
        if parsed.query:
            path = f"{path}?{parsed.query}"
    except ValueError as exc:
        msg = f"invalid upstream {value!r}"
        raise ValueError(msg) from exc
    return Upstream(protocol, host, port, path)


def configure(value: str | list[str] | tuple[str, ...] | None) -> None:
    """Add recursive upstreams from their command-line representations."""
    if value is None:
        CONFIG["upstreams"] = [DIRECT_UPSTREAM]
        CONFIG["addresses"] = {}
        CONFIG["health"] = {}
        CONFIG["customized"] = False
        return
    if not CONFIG.get("customized"):
        CONFIG["upstreams"] = []
        CONFIG["addresses"] = {}
        CONFIG["customized"] = True
    values = [value] if isinstance(value, str) else value
    for item in values:
        if not item.strip():
            msg = "upstream must not be empty"
            raise ValueError(msg)
        upstream = _parse(item.strip())
        upstreams = CONFIG.setdefault("upstreams", [])
        if upstream not in upstreams:
            upstreams.append(upstream)
        if upstream.is_ip:
            CONFIG.setdefault("addresses", {})[upstream] = [upstream.host]


async def prepare(*, refresh: bool = False) -> None:
    """Resolve upstream hostnames before making them available to requests."""
    pending = [
        upstream
        for upstream in CONFIG.get("upstreams", [])
        if upstream.protocol != "direct"
        and (refresh or not CONFIG.setdefault("addresses", {}).get(upstream))
    ]

    async def resolve(upstream: Upstream) -> None:
        try:
            addresses = await bootstrap.addresses(upstream.host, skip={upstream})
        except EXPECTED_ERRORS as exc:
            logger.warning(
                "Resolver %s address resolution failed: %s",
                upstream.host,
                str(exc) or type(exc).__name__,
            )
            return
        if addresses:
            CONFIG.setdefault("addresses", {})[upstream] = addresses
        else:
            logger.warning("Resolver %s has no addresses", upstream.host)

    async def resolve_pending() -> None:
        async with trio.open_nursery() as nursery:
            for upstream in pending:
                nursery.start_soon(resolve, upstream)

    if STATE.runtime.nursery is not None:
        await resolve_pending()
        return
    previous = STATE.runtime.nursery
    async with trio.open_nursery() as nursery:
        STATE.runtime.nursery = nursery
        try:
            await resolve_pending()
        finally:
            await transport.close_encrypted_sessions()
            STATE.runtime.nursery = previous
            nursery.cancel_scope.cancel()


async def run() -> None:
    """Refresh upstream addresses without involving client requests."""
    while True:
        await trio.sleep(RESOLVER_REFRESH_INTERVAL)
        await prepare(refresh=True)


async def _addresses(upstream: Upstream) -> list[str]:
    return list(CONFIG.setdefault("addresses", {}).get(upstream, ()))


def _authority(upstream: Upstream) -> str:
    host = f"[{upstream.host}]" if ":" in upstream.host else upstream.host
    if upstream.port != HTTP_DEFAULT_PORT:
        host = f"{host}:{upstream.port}"
    return host


def _http_sync(
    query: dns.message.Message,
    upstream: Upstream,
    address: str,
    timeout: float,
) -> dns.message.Message:
    connection = http.client.HTTPConnection(address, upstream.port, timeout=timeout)
    try:
        connection.request(
            "POST",
            upstream.path,
            body=query.to_wire(),
            headers={
                "Host": _authority(upstream),
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        if response.status != HTTP_OK:
            msg = f"DoH upstream returned HTTP {response.status}"
            raise UpstreamError(msg)
        return dns.message.from_wire(response.read(), one_rr_per_rrset=True)
    except http.client.HTTPException as exc:
        raise UpstreamError(str(exc) or type(exc).__name__) from exc


async def _endpoint(
    query: dns.message.Message,
    upstream: Upstream,
    address: str | None,
    context: ResolutionContext,
) -> dns.message.Message:
    timeout = min(FORWARD_TIMEOUT, context.remaining())
    if upstream.protocol == "udp":
        response = await transport.udp_exchange(
            query,
            address,
            context,
            port=upstream.port,
            timeout=timeout,
        )
        if response.flags & dns.flags.TC:
            question = query.question[0]
            query = make_upstream_query(
                QueryKey(question.name, question.rdtype, question.rdclass),
            )
            query.flags |= dns.flags.RD | dns.flags.AD
            response = await transport.tcp_exchange(
                query,
                address,
                context,
                port=upstream.port,
                timeout=timeout,
            )
    elif upstream.protocol in {"dot", "doq", "https"}:
        protocol = "h3" if upstream.protocol == "https" else upstream.protocol
        STATE.stats[
            "upstream_doh_queries"
            if upstream.protocol == "https"
            else f"upstream_{protocol}_queries"
        ] += 1
        session = transport.retained_session(
            address,
            upstream.port,
            protocol,
            upstream.host if upstream.verify else None,
            verify=upstream.verify,
        )
        if upstream.protocol in {"doq", "https"}:
            query.id = 0
        url = None
        if upstream.protocol == "https":
            host = f"[{upstream.host}]" if ":" in upstream.host else upstream.host
            url = f"https://{host}:{upstream.port}{upstream.path}"
        with trio.fail_after(timeout):
            wire = await session.exchange(query.to_wire(), url=url)
        response = dns.message.from_wire(wire, one_rr_per_rrset=True)
    else:
        STATE.stats["upstream_doh_queries"] += 1
        response = await trio.to_thread.run_sync(
            _http_sync,
            query,
            upstream,
            address,
            timeout,
        )
    if not valid_response(query, response):
        msg = "recursive upstream response does not match the query"
        raise UpstreamError(msg)
    if response.rcode() not in {dns.rcode.NOERROR, dns.rcode.NXDOMAIN}:
        msg = f"recursive upstream returned {dns.rcode.to_text(response.rcode())}"
        raise UpstreamError(msg)
    return response


def _negative(
    key: QueryKey,
    response: dns.message.Message,
    authority: tuple,
    context: ResolutionContext,
) -> None:
    soa = next(
        (entry for entry in authority if entry.rdtype == dns.rdatatype.SOA),
        None,
    )
    if soa is None:
        return
    if response.rcode() == dns.rcode.NXDOMAIN:
        negative = store_nxdomain(key.name, key.rdtype, soa, context.purpose)
    elif not response.answer:
        negative = store_nodata(key, soa, context.purpose)
    else:
        return
    if negative is not None:
        negative.validation = soa.validation
        negative.dnssec_not_after = soa.dnssec_not_after
        negative.proofs = tuple(
            entry
            for entry in authority
            if entry.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}
        )


def _result(
    key: QueryKey,
    response: dns.message.Message,
    upstream: Upstream,
    context: ResolutionContext,
) -> ResolutionResult:
    source = f"recursive {upstream.host}"
    answers = tuple(
        collect_rrsets(response.answer, source=source, credibility=3).values(),
    )
    authority = tuple(
        collect_rrsets(response.authority, source=source, credibility=2).values(),
    )
    secure = bool(response.flags & dns.flags.AD)
    for entry in (*answers, *authority):
        entry.validation = "secure" if secure else "insecure"
        store_rrset(entry, context.purpose)
    _negative(key, response, authority, context)
    step = _step(upstream)
    return ResolutionResult(
        key,
        response.rcode(),
        answers=answers,
        authority=authority,
        raw=response,
        trace=(step,),
    )


def _start_background(*args: object) -> None:
    if STATE.runtime.nursery is not None:
        STATE.runtime.nursery.start_soon(*args)
    else:
        trio.lowlevel.spawn_system_task(*args)


async def _attempt(
    query: dns.message.Message,
    upstream: Upstream,
    address: str,
    context: ResolutionContext,
    send: trio.abc.SendChannel,
) -> None:
    try:
        response = await _endpoint(query, upstream, address, context)
    except EXPECTED_ERRORS as exc:
        send.send_nowait((False, exc, address))
    except Exception as exc:  # noqa: BLE001
        send.send_nowait((False, exc, address))
    else:
        key = QueryKey(
            query.question[0].name,
            query.question[0].rdtype,
            query.question[0].rdclass,
        )
        send.send_nowait((True, _result(key, response, upstream, context), address))


async def _query_upstream(
    query: dns.message.Message,
    upstream: Upstream,
    context: ResolutionContext,
) -> ResolutionResult:
    addresses = await _addresses(upstream)
    if not addresses:
        msg = "recursive upstream has no addresses"
        raise UpstreamError(msg)
    send, receive = trio.open_memory_channel(len(addresses))
    last_error = None
    for address in addresses:
        _start_background(_attempt, query, upstream, address, context, send)
    with trio.fail_after(min(FORWARD_TIMEOUT, context.remaining())):
        for _ in addresses:
            succeeded, payload, address = await receive.receive()
            if succeeded:
                return payload
            last_error = payload
    raise last_error


async def query_one(
    upstream: Upstream,
    key: QueryKey,
    context: ResolutionContext,
) -> ResolutionResult:
    """Resolve one query through one recursive upstream."""
    query = make_upstream_query(
        key,
        randomize_case=upstream.protocol == "udp",
    )
    query.flags |= dns.flags.RD | dns.flags.AD
    health = CONFIG.setdefault("health", {})
    failures, backoff_until = health.get(upstream, (0, 0.0))
    if backoff_until > time.monotonic():
        msg = "recursive upstream is backing off"
        raise UpstreamError(msg, trace=(_step(upstream),))
    try:
        result = await _query_upstream(query, upstream, context)
    except EXPECTED_ERRORS as exc:
        failures += 1
        delay = min(60.0, 2.0 ** min(failures, 6))
        health[upstream] = (failures, time.monotonic() + delay)
        raise error_with_trace(exc, (_step(upstream),)) from exc
    health.pop(upstream, None)
    return result


async def query(key: QueryKey, context: ResolutionContext) -> ResolutionResult:
    """Resolve one query through the configured recursive upstreams."""
    upstreams = [
        upstream
        for upstream in CONFIG.get("upstreams", [])
        if upstream.protocol != "direct"
        and CONFIG.setdefault("addresses", {}).get(upstream)
    ]
    if not upstreams:
        msg = "no recursive upstream configured"
        raise RuntimeError(msg)
    last_error = None
    for upstream in upstreams:
        try:
            return await query_one(upstream, key, context)
        except EXPECTED_ERRORS as exc:
            last_error = exc
    raise last_error


async def close_encrypted_sessions() -> None:
    """Retain this shutdown hook for the transport pool's legacy entry point."""
