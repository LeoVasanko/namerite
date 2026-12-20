"""Trio-owned DNS sessions. Only the owner task drives the QUIC state machine."""

from __future__ import annotations

import base64
import secrets
import ssl
from abc import ABC, abstractmethod
from collections import OrderedDict
from contextlib import suppress
from ipaddress import ip_address
from typing import TYPE_CHECKING, Self
from urllib.parse import urlsplit

import msgspec
import trio
from aioquic.h3 import events as http
from aioquic.h3.connection import H3Connection
from aioquic.h3.exceptions import H3Error
from aioquic.quic import events as quic
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.exceptions import QuicError

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from aioquic.tls import SessionTicket

CONNECT_TIMEOUT = 1.5
DOQ_PROTOCOL_ERROR = 2
DOQ_REQUEST_CANCELLED = 3
DNS_HEADER_SIZE = 12
DNS_MESSAGE_LIMIT = 65535
DOT_RETIRE_LIMIT = 256
FRAME_HEADER_SIZE = 2
FRAME_ID_OFFSET = 4
MAX_PENDING_REQUESTS = 32768
DNS_MEDIA = b"application/dns-message"
IO_ERRORS = (
    OSError,
    EOFError,
    trio.BrokenResourceError,
    trio.ClosedResourceError,
    trio.TooSlowError,
    QuicError,
    H3Error,
)


class UnavailableError(OSError):
    """Local shutdown or capacity limit. Do not penalize the remote server."""


class DisconnectedError(OSError):
    """One shared transport failure, reported to every affected request."""

    def __init__(self, reason: str, session: Session) -> None:
        super().__init__(reason)
        self.session = session


Unavailable = UnavailableError
Disconnected = DisconnectedError


class Peer(msgspec.Struct, frozen=True, cache_hash=True):
    address: str
    port: int
    protocol: str
    server_name: str | None = None
    verify: bool = False


class _Request(msgspec.Struct, eq=False):
    wire: bytes
    headers: list[tuple[bytes, bytes]] | None = None
    done: trio.Event = msgspec.field(default_factory=trio.Event)
    cancelled: bool = False
    number: int | None = None
    data: bytearray = bytearray()
    response_headers: list[tuple[bytes, bytes]] | None = None
    result: bytes | OSError | None = None


async def read_exactly(stream: trio.abc.ReceiveStream, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = await stream.receive_some(size - len(data))
        if not part:
            msg = "DNS stream closed"
            raise EOFError(msg)
        data.extend(part)
    return bytes(data)


async def read_frame(stream: trio.abc.ReceiveStream) -> bytes:
    size = int.from_bytes(await read_exactly(stream, 2), "big")
    if size < DNS_HEADER_SIZE:
        msg = "short DNS frame"
        raise OSError(msg)
    return await read_exactly(stream, size)


class Pool:
    def __init__(
        self,
        nursery: trio.Nursery,
        *,
        limit: int = 64,
        idle: float = 30.0,
        connect_timeout: float = CONNECT_TIMEOUT,
        max_pending: int = 128,
    ) -> None:
        if max_pending > MAX_PENDING_REQUESTS:
            msg = "reserve message IDs for late replies"
            raise ValueError(msg)
        if min(limit, idle, connect_timeout, max_pending) <= 0:
            msg = "session limits must be positive"
            raise ValueError(msg)
        self.nursery = nursery
        self.limit, self.idle = limit, idle
        self.connect_timeout, self.max_pending = connect_timeout, max_pending
        self.slots = trio.CapacityLimiter(limit)
        self.sessions: dict[Peer, Session] = {}
        self.workers: set[Session] = set()
        self.tickets: OrderedDict[Peer, SessionTicket] = OrderedDict()
        self.closed = False

    def get(self, peer: Peer) -> Session:
        if self.closed:
            msg = "upstream pool closed"
            raise Unavailable(msg)
        if peer.protocol not in ("doq", "dot", "h3"):
            msg = "unsupported DNS transport"
            raise ValueError(msg)
        ip_address(peer.address)
        if current := self.sessions.get(peer):
            return current
        if len(self.workers) >= self.limit * 2:
            msg = "too many upstream sessions draining"
            raise Unavailable(msg)
        if len(self.sessions) >= self.limit:
            idle = (
                session for session in self.sessions.values() if not session.requests
            )
            victim = min(idle, key=lambda session: session.last, default=None)
            if victim is None:
                msg = "all upstream connections busy"
                raise Unavailable(msg)
            victim.stop()
        factory = _DotSession if peer.protocol == "dot" else _QuicSession
        session = factory(self, peer)
        self.nursery.start_soon(session.run)
        self.sessions[peer] = session
        self.workers.add(session)
        return session

    def stop(self) -> None:
        self.closed = True
        self.tickets.clear()
        for session in tuple(self.workers):
            session.stop()

    async def aclose(self) -> None:
        self.stop()
        for session in tuple(self.workers):
            await session.done.wait()


class Session(ABC):
    """One session per Peer. Producers submit or cancel, the owner assigns IDs."""

    @abstractmethod
    async def _drive(self, nursery: trio.Nursery) -> None: ...

    def __init__(self, pool: Pool, peer: Peer) -> None:
        self.pool, self.peer = pool, peer
        self.scope = trio.CancelScope()
        self.done = trio.Event()
        self.closed = self.draining = self.failure_recorded = False
        self.error: Exception | None = None
        self.last = trio.current_time()
        self.requests: dict[_Request, None] = {}
        self.pending: dict[int, _Request] = {}
        self.dirty = False
        self.tx, self.rx = trio.open_memory_channel[bytes | Exception | None](32)

    def _retire(self) -> None:
        if self.pool.sessions.get(self.peer) is self:
            del self.pool.sessions[self.peer]

    def stop(self, error: Exception | None = None) -> None:
        if not self.closed:
            self.closed = True
            self._retire()
            self.error = error
            self.scope.cancel()

    async def close(self) -> None:
        self.stop()
        await self.done.wait()

    def _wake(self) -> None:
        self.dirty = True
        with suppress(trio.WouldBlock):
            self.tx.send_nowait(None)

    def _submit(self, req: _Request) -> None:
        if self.closed or self.draining or self.pool.closed:
            msg = "upstream session retired"
            raise Unavailable(msg)
        if len(self.requests) >= self.pool.max_pending:
            msg = "too many pending DNS requests"
            raise Unavailable(msg)
        if not DNS_HEADER_SIZE <= len(req.wire) <= DNS_MESSAGE_LIMIT:
            msg = "invalid DNS message length"
            raise ValueError(msg)
        if (req.headers is not None) != (self.peer.protocol == "h3"):
            msg = "HTTP headers required only for HTTP/3"
            raise ValueError(msg)
        self.requests[req] = None
        self.last = trio.current_time()
        self._wake()

    def _cancel(self, req: _Request) -> None:
        if req in self.requests and not req.cancelled:
            req.cancelled = True
            self._wake()

    async def _receive(self, req: _Request) -> bytes:
        try:
            await req.done.wait()
            if isinstance(req.result, OSError):
                raise req.result
            if not isinstance(req.result, bytes):
                msg = "DNS request ended without a response"
                raise TypeError(msg)
            return req.result
        finally:
            self._cancel(req)

    async def exchange(
        self,
        wire: bytes,
        *,
        url: str | None = None,
        post: bool = True,
    ) -> bytes:
        """Exchange one DNS message under the caller's deadline."""
        if self.peer.protocol == "h3" and not url:
            msg = "HTTP/3 needs a DNS URL"
            raise ValueError(msg)
        req = _http_request(url, wire, post=post) if url else _Request(wire)
        self._submit(req)
        return await self._receive(req)

    async def make_stream(self, timeout: float | None = None) -> _Stream:  # noqa: ASYNC109
        """Provide forwarder compatibility; allocate the stream at send."""
        return _Stream(self, timeout)

    def _finish(self, req: _Request, result: bytes | OSError) -> None:
        if req.number is not None:
            self.pending.pop(req.number, None)
        del self.requests[req]
        self.last = trio.current_time()
        req.result = result
        req.done.set()

    def _assign(self, req: _Request, number: int) -> None:
        req.number = number
        self.pending[number] = req

    async def run(self) -> None:
        try:
            with self.scope:
                async with self.pool.slots, trio.open_nursery() as nursery:
                    try:
                        await self._drive(nursery)
                    except IO_ERRORS as exc:
                        self.stop(exc)
                    finally:
                        self.stop()
                        nursery.cancel_scope.cancel()
        finally:
            self.stop()
            for req in tuple(self.requests):
                if self.error is None:
                    error = Unavailable("upstream session closed")
                else:
                    error = Disconnected(
                        str(self.error) or type(self.error).__name__,
                        self,
                    )
                self._finish(req, error)
            self.tx.close()
            self.rx.close()
            self.pool.workers.discard(self)
            self.done.set()

    async def _reader(self, read: Callable[[], Awaitable[bytes]]) -> None:
        try:
            while True:
                await self.tx.send(await read())
        except IO_ERRORS as exc:
            self.draining = True
            self._retire()
            await self.tx.send(exc)

    async def _next(self, deadline: float | None = None) -> bytes | None:
        if not self.requests:
            if self.draining or trio.current_time() >= self.last + self.pool.idle:
                self.stop()
                await trio.lowlevel.checkpoint()
            idle_at = self.last + self.pool.idle
            deadline = idle_at if deadline is None else min(deadline, idle_at)
        with trio.move_on_at(deadline if deadline is not None else float("inf")):
            item = await self.rx.receive()
            if isinstance(item, Exception):
                raise item
            return item
        return None


class _DotSession(Session):
    async def _drive(self, nursery: trio.Nursery) -> None:  # noqa: C901
        peer = self.peer
        ctx = (
            ssl.create_default_context()
            if peer.verify
            else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        )
        if not peer.verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["dot"])
        with trio.fail_after(self.pool.connect_timeout):
            tcp = await trio.open_tcp_stream(peer.address, peer.port)
        retired: set[int] = set()
        cursor = secrets.randbelow(65536)
        async with tcp:
            stream = trio.SSLStream(
                tcp,
                ctx,
                server_hostname=peer.server_name
                or (peer.address if peer.verify else None),
            )
            with trio.fail_after(self.pool.connect_timeout):
                await stream.do_handshake()
            nursery.start_soon(self._reader, lambda: read_frame(stream))
            while True:
                if self.dirty:
                    self.dirty = False
                    for req in tuple(self.requests):
                        if req.cancelled:
                            if req.number is not None:
                                retired.add(req.number)
                            self._finish(req, Unavailable("cancelled"))
                        elif req.number is None:
                            while cursor in self.pending or cursor in retired:
                                cursor = (cursor + 1) & 65535
                            self._assign(req, cursor)
                            frame = (
                                len(req.wire).to_bytes(2)
                                + cursor.to_bytes(2)
                                + req.wire[2:]
                            )
                            cursor = (cursor + 1) & 65535
                            with trio.fail_after(self.pool.connect_timeout):
                                await stream.send_all(frame)
                    if len(retired) >= DOT_RETIRE_LIMIT:
                        self.draining = True
                        self._retire()
                wire = await self._next()
                if wire is not None:
                    number = int.from_bytes(wire[:2])
                    retired.discard(number)
                    if req := self.pending.get(number):
                        self._finish(req, req.wire[:2] + wire[2:])


class _QuicSession(Session):
    def _ticket(self, ticket: SessionTicket) -> None:
        if self.pool.sessions.get(self.peer) is self:
            tickets = self.pool.tickets
            tickets[self.peer] = ticket
            tickets.move_to_end(self.peer)
            if len(tickets) > self.pool.limit:
                tickets.popitem(last=False)

    async def _drive(self, nursery: trio.Nursery) -> None:
        peer = self.peer
        ticket = self.pool.tickets.pop(peer, None)
        config = QuicConfiguration(
            alpn_protocols=[peer.protocol],
            idle_timeout=self.pool.idle,
            server_name=peer.server_name or (peer.address if peer.verify else None),
            verify_mode=ssl.CERT_REQUIRED if peer.verify else ssl.CERT_NONE,
            migrate_to_preferred_address=False,
            session_ticket=ticket,
        )
        conn = QuicConnection(configuration=config, session_ticket_handler=self._ticket)
        family = trio.socket.AF_INET6 if ":" in peer.address else trio.socket.AF_INET
        with trio.socket.socket(family, trio.socket.SOCK_DGRAM) as sock:
            await sock.connect((peer.address, peer.port))
            addr = sock.getpeername()
            conn.connect(addr, now=trio.current_time())
            h3 = H3Connection(conn) if peer.protocol == "h3" else None
            nursery.start_soon(self._reader, lambda: sock.recv(65535))
            self.handshake_deadline = trio.current_time() + self.pool.connect_timeout
            early = bool(
                not h3 and ticket and ticket.is_valid and ticket.max_early_data_size,
            )
            try:
                while True:
                    self._events(conn, h3)
                    if self.dirty:
                        self.dirty = False
                        self._dispatch(conn, h3, early=early)
                    for packet, _ in conn.datagrams_to_send(now=trio.current_time()):
                        await sock.send(packet)
                    timer = conn.get_timer()
                    deadline = self.handshake_deadline
                    if timer is not None:
                        deadline = min(timer, deadline)
                    packet = await self._next(deadline)
                    now = trio.current_time()
                    if now >= self.handshake_deadline:
                        msg = "QUIC handshake timeout"
                        raise TimeoutError(msg)
                    if packet is not None:
                        conn.receive_datagram(packet, addr, now=now)
                    timer = conn.get_timer()
                    if timer is not None and now >= timer:
                        conn.handle_timer(now=now)
            finally:
                self.draining = True
                self._retire()
                with trio.move_on_after(0.1, shield=True), suppress(*IO_ERRORS):
                    conn.close(error_code=0x100 if h3 else 0)
                    for packet, _ in conn.datagrams_to_send(now=trio.current_time()):
                        await sock.send(packet)

    def _events(self, conn: QuicConnection, h3: H3Connection | None) -> None:
        while (event := conn.next_event()) is not None:
            if isinstance(event, quic.ConnectionTerminated):
                msg = f"QUIC closed ({event.error_code}) {event.reason_phrase}"
                raise OSError(msg)
            if isinstance(event, quic.HandshakeCompleted):
                if event.alpn_protocol != self.peer.protocol:
                    msg = "unexpected QUIC ALPN"
                    raise OSError(msg)
                self.handshake_deadline = float("inf")
                self.dirty = True
            elif h3:
                for item in h3.handle_event(event):
                    self._http_event(h3, item)
            else:
                self._doq_event(conn, event)
        if conn.is_closing():
            msg = "QUIC connection closing"
            raise OSError(msg)

    def _dispatch(
        self,
        conn: QuicConnection,
        h3: H3Connection | None,
        *,
        early: bool,
    ) -> None:
        for req in tuple(self.requests):
            if req.cancelled:
                if req.number is not None:
                    if h3:
                        h3.terminate_request(req.number)
                    else:
                        conn.stop_stream(req.number, DOQ_REQUEST_CANCELLED)
                self._finish(req, Unavailable("cancelled"))
                continue
            if req.number is not None:
                continue
            replayable = req.wire[2] & 0xF8 == 0
            if self.handshake_deadline != float("inf") and not (early and replayable):
                continue
            number = conn.get_next_available_stream_id()
            self._assign(req, number)
            if h3:
                post = dict(req.headers)[b":method"] == b"POST"
                h3.send_headers(number, req.headers, end_stream=not post)
                if post:
                    h3.send_data(number, req.wire, end_stream=True)
            else:
                frame = len(req.wire).to_bytes(2) + b"\0\0" + req.wire[2:]
                conn.send_stream_data(number, frame, end_stream=True)

    def _doq_event(self, conn: QuicConnection, event: object) -> None:
        if isinstance(
            event,
            (quic.StreamDataReceived, quic.StreamReset, quic.StopSendingReceived),
        ):
            if event.stream_id % 4 or isinstance(event, quic.StopSendingReceived):
                conn.close(error_code=DOQ_PROTOCOL_ERROR)
                msg = "invalid DoQ stream"
                raise OSError(msg)
            req = self.pending.get(event.stream_id)
            if req is None:
                return
            if isinstance(event, quic.StreamReset):
                self._finish(req, OSError(f"DoQ reset {event.error_code}"))
                return
            req.data.extend(event.data)
            size = int.from_bytes(req.data[:2])
            if (
                (
                    len(req.data) >= FRAME_HEADER_SIZE
                    and (size < DNS_HEADER_SIZE or len(req.data) > size + 2)
                )
                or (len(req.data) >= FRAME_ID_OFFSET and req.data[2:4] != b"\0\0")
                or (event.end_stream and len(req.data) != size + 2)
            ):
                conn.close(error_code=DOQ_PROTOCOL_ERROR)
                msg = "invalid DoQ framing or message ID"
                raise OSError(msg)
            if event.end_stream:
                self._finish(req, bytes(req.data[2:]))

    def _http_event(  # noqa: C901,PLR0911,PLR0912
        self,
        h3: H3Connection,
        event: object,
    ) -> None:
        if isinstance(event, http.GoAwayReceived):
            self.draining = True
            self._retire()
            for req in tuple(self.requests):
                if req.number is None or req.number >= event.stream_id:
                    self._finish(req, Unavailable("HTTP/3 GOAWAY"))
            return
        if not isinstance(
            event,
            (http.HeadersReceived, http.DataReceived, http.ResetReceived),
        ):
            return
        req = self.pending.get(event.stream_id)
        if req is None:
            return
        if isinstance(event, http.ResetReceived):
            self._finish(req, OSError(f"HTTP/3 reset {event.error_code}"))
            return
        if isinstance(event, http.HeadersReceived) and not event.is_trailers:
            headers = dict(event.headers)
            if headers.get(b":status", b"").startswith(b"1"):
                return
            req.response_headers = event.headers
            if (
                not headers.get(b":status", b"").startswith(b"2")
                or headers.get(b"content-type", b"").split(b";")[0].strip().lower()
                != DNS_MEDIA
            ):
                h3.terminate_request(event.stream_id)
                self._finish(req, OSError("invalid DoH response headers"))
                return
        if isinstance(event, http.DataReceived):
            req.data.extend(event.data)
            if len(req.data) > DNS_MESSAGE_LIMIT:
                h3.terminate_request(event.stream_id)
                self._finish(req, OSError("oversize DoH response"))
                return
        if event.stream_ended:
            if not req.response_headers or len(req.data) < DNS_HEADER_SIZE:
                self._finish(req, OSError("incomplete DoH response"))
            else:
                self._finish(req, bytes(req.data))


def _http_request(url: str, wire: bytes, *, post: bool = True) -> _Request:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None:
        msg = "expected an HTTPS resolver URL"
        raise ValueError(msg)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    if not post:
        path += (
            ("&" if parts.query else "?")
            + "dns="
            + base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
        )
    headers = [
        (b":method", b"POST" if post else b"GET"),
        (b":scheme", b"https"),
        (b":authority", parts.netloc.encode()),
        (b":path", path.encode()),
        (b"accept", DNS_MEDIA),
    ]
    if post:
        headers += [
            (b"content-type", DNS_MEDIA),
            (b"content-length", str(len(wire)).encode()),
        ]
    return _Request(wire, headers)


class _Stream:
    """Compatibility with forwarders using make_stream / send_h3 / receive."""

    def __init__(self, session: Session, timeout: float | None) -> None:
        self.session = session
        self.deadline = (
            trio.current_time() + timeout if timeout is not None else float("inf")
        )
        self.req: _Request | None = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()

    async def close(self) -> None:
        if self.req:
            self.session._cancel(self.req)  # noqa: SLF001

    def _start(self, req: _Request) -> None:
        if self.req is not None:
            msg = "only one DNS query per stream"
            raise RuntimeError(msg)
        self.session._submit(req)  # noqa: SLF001
        self.req = req

    async def send(self, wire: bytes, *, is_end: bool = True) -> None:
        if not is_end:
            msg = "a DNS transaction must end after one message"
            raise ValueError(msg)
        self._start(_Request(wire))

    def send_h3(self, url: str, wire: bytes, *, post: bool = True) -> None:
        self._start(_http_request(url, wire, post=post))

    def headers(self) -> list[tuple[bytes, bytes]] | None:
        return self.req.response_headers

    async def receive(self, timeout: float | None = None) -> bytes:  # noqa: ASYNC109
        if self.req is None:
            msg = "send a query before receiving"
            raise RuntimeError(msg)
        deadline = self.deadline
        if timeout is not None:
            deadline = min(deadline, trio.current_time() + timeout)
        with trio.fail_at(deadline):
            return await self.session._receive(self.req)  # noqa: SLF001
