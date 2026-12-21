"""DNS bootstrap for upstreams and HTTPX without operating-system resolver calls."""

from __future__ import annotations

import ipaddress
import ssl
from typing import TYPE_CHECKING

import dns.rdatatype
import httpcore
import httpx
import trio
from httpcore import (
    SOCKET_OPTION,
    AsyncNetworkBackend,
    AsyncNetworkStream,
    ConnectError,
    TrioBackend,
)

from . import hosts
from .errors import EXPECTED_ERRORS
from .model import QueryKey, ResolutionContext, UpstreamError, canonical_name
from .state import STATE

if TYPE_CHECKING:
    from collections.abc import Iterable

BOOTSTRAP_TIMEOUT = 4.0


async def _iterate_aliases(key: QueryKey, context: ResolutionContext) -> list:
    from . import resolver  # noqa: PLC0415

    answers = []
    seen = set()
    for _ in range(resolver.MAX_ALIASES + 1):
        if key.name in seen:
            msg = "CNAME/DNAME loop detected during bootstrap"
            raise UpstreamError(msg)
        seen.add(key.name)
        result = await resolver._iterate(key, context)  # noqa: SLF001
        answers.extend(result.answers)
        if result.next_name is None:
            return answers
        key = QueryKey(result.next_name, key.rdtype, key.rdclass)
    msg = "alias depth limit exceeded during bootstrap"
    raise UpstreamError(msg)


async def _iterative_addresses(
    host: str,
    skip: frozenset[object],
) -> list[str]:
    addresses = []
    errors = []

    async def query(rdtype: int) -> None:
        context = ResolutionContext(
            trio.current_time() + BOOTSTRAP_TIMEOUT,
            "internal",
            skip_upstreams=skip,
        )
        try:
            answers = await _iterate_aliases(QueryKey.make(host, rdtype), context)
        except EXPECTED_ERRORS as exc:
            errors.append(exc)
            return
        addresses.extend(
            record.address
            for entry in answers
            if entry.rdtype == rdtype
            for record in entry.records
        )

    async with trio.open_nursery() as nursery:
        nursery.start_soon(query, dns.rdatatype.A)
        nursery.start_soon(query, dns.rdatatype.AAAA)
    if not addresses and errors:
        raise errors[-1]
    return list(dict.fromkeys(addresses))


async def _with_runtime(host: str, skip: frozenset[object]) -> list[str]:
    previous = STATE.runtime.nursery
    if previous is not None:
        return await _iterative_addresses(host, skip)
    result = None
    failure = None
    async with trio.open_nursery() as nursery:
        STATE.runtime.nursery = nursery
        try:
            result = await _iterative_addresses(host, skip)
        except EXPECTED_ERRORS as exc:
            failure = exc
        finally:
            from . import transport  # noqa: PLC0415

            await transport.close_encrypted_sessions()
            STATE.runtime.nursery = previous
            nursery.cancel_scope.cancel()
    if failure is not None:
        raise failure
    return result


async def addresses(host: str, *, skip: Iterable[object] = ()) -> list[str]:
    """Resolve a hostname while excluding upstreams which depend on that lookup."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return [host]
    if (
        canonical_name(host) in hosts.CONFIG
        or canonical_name(host) in hosts.BUILTIN_HOSTS
    ):
        return hosts.addresses(host)
    return await _with_runtime(host, frozenset(skip))


class Backend(AsyncNetworkBackend):
    """HTTPX Trio backend which connects to internally resolved addresses."""

    def __init__(self, backend: AsyncNetworkBackend | None = None) -> None:
        """Initialize the backend, optionally with a delegate for testing."""
        self.backend = TrioBackend() if backend is None else backend

    async def connect_tcp(  # noqa: D102
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: list[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        try:
            candidates = await addresses(host)
        except EXPECTED_ERRORS as exc:
            msg = str(exc) or type(exc).__name__
            raise ConnectError(msg) from exc
        last_error = None
        for address in candidates:
            try:
                return await self.backend.connect_tcp(
                    address,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (OSError, ConnectError) as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        msg = f"no addresses available for {host}"
        raise ConnectError(msg)

    async def connect_unix_socket(  # noqa: D102
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109
        socket_options: list[SOCKET_OPTION] | None = None,
    ) -> AsyncNetworkStream:
        return await self.backend.connect_unix_socket(
            path,
            timeout=timeout,
            socket_options=socket_options,
        )

    async def sleep(self, seconds: float) -> None:
        """Sleep using the delegate backend."""
        return await self.backend.sleep(seconds)


class HTTPTransport(httpx.AsyncHTTPTransport):
    """HTTPX transport with an internally resolved connection pool."""

    def __init__(self) -> None:
        """Initialize a verifying pool with bootstrap address resolution."""
        super().__init__()
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(),
            network_backend=Backend(),
        )
