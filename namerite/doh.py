"""HTTP/1.1 DNS-over-HTTPS handling."""

from __future__ import annotations

import base64
import binascii
import logging
import string
import time
from urllib.parse import parse_qs, urlsplit

import dns.exception
import dns.message
import msgspec
import trio

from . import access, server
from .wire import supported_query

logger = logging.getLogger(__name__)

MAX_BODY = 65535
MAX_HEAD = 16384
MAX_LINE = 8192
TOKEN = frozenset(string.ascii_letters + string.digits + "!#$%&'*+-.^_`|~")
MIN_HEADER_LINES = 2
REQUEST_LINE_SPACES = 2
ASCII_CONTROL_LIMIT = 32
ASCII_DELETE = 127


class BadRequestError(Exception):
    """Invalid HTTP request."""


class CorruptStreamError(Exception):
    """Unrecoverable HTTP framing error."""


class Request(msgspec.Struct):
    """Parsed DoH request."""

    query: bytes
    close: bool
    source: str
    started: float


class Reader:
    """HTTP/1.1 request reader."""

    def __init__(
        self,
        stream: trio.abc.Stream,
        prefix: bytes,
        peer: access.PeerAddress,
    ) -> None:
        """Initialize the reader with buffered input."""
        self.stream = stream
        self.buffer = bytearray(prefix)
        self.peer = peer
        self.source = peer

    async def _fill(self) -> None:
        chunk = await self.stream.receive_some(MAX_HEAD)
        if not chunk:
            msg = "unexpected EOF"
            raise CorruptStreamError(msg)
        self.buffer.extend(chunk)

    async def _head(self, terminator: bytes) -> bytes:
        while True:
            index = self.buffer.find(terminator)
            if index >= 0:
                end = index + len(terminator)
                if end > MAX_HEAD:
                    msg = "HTTP headers too large"
                    raise CorruptStreamError(msg)
                head = bytes(self.buffer[:end])
                del self.buffer[:end]
                return head
            if len(self.buffer) > MAX_HEAD:
                msg = "HTTP headers too large"
                raise CorruptStreamError(msg)
            await self._fill()

    async def _line(self) -> bytes:
        while True:
            index = self.buffer.find(b"\r\n")
            if index >= 0:
                if index + 2 > MAX_LINE:
                    msg = "HTTP line too long"
                    raise CorruptStreamError(msg)
                line = bytes(self.buffer[: index + 2])
                del self.buffer[: index + 2]
                return line
            if len(self.buffer) > MAX_LINE:
                msg = "HTTP line too long"
                raise CorruptStreamError(msg)
            await self._fill()

    async def _exactly(self, count: int) -> bytes:
        while len(self.buffer) < count:
            await self._fill()
        data = bytes(self.buffer[:count])
        del self.buffer[:count]
        return data

    @staticmethod
    def _request_line(line: bytes) -> tuple[bytes, bytes, bytes]:
        if line.count(b" ") != REQUEST_LINE_SPACES:
            msg = "bad HTTP request line"
            raise CorruptStreamError(msg)
        method, path, version = line.split(b" ", 2)
        if method not in {b"GET", b"POST"}:
            raise BadRequestError
        if version not in {b"HTTP/1.1", b"HTTP/1.0"}:
            raise BadRequestError
        return method, path, version

    @staticmethod
    def _header(line: bytes, headers: dict[str, str]) -> None:
        if b":" not in line:
            msg = "bad HTTP header"
            raise CorruptStreamError(msg)
        raw_key, raw_value = line.split(b":", 1)
        try:
            key = raw_key.decode("ascii")
            value = raw_value.decode("utf-8").strip(" \t")
        except UnicodeDecodeError, UnicodeEncodeError:
            raise BadRequestError from None
        if not key or any(character not in TOKEN for character in key):
            raise BadRequestError
        if any(
            (ord(character) < ASCII_CONTROL_LIMIT and character != "\t")
            or ord(character) == ASCII_DELETE
            for character in value
        ):
            raise BadRequestError
        key = key.lower()
        if key in headers and headers[key] != value:
            raise BadRequestError
        headers[key] = value

    @classmethod
    def _headers(cls, head: bytes) -> tuple[list[str], dict[str, str]]:
        lines = head.split(b"\r\n")
        if len(lines) < MIN_HEADER_LINES or not lines[0]:
            msg = "bad HTTP request line"
            raise CorruptStreamError(msg)
        method, path, version = cls._request_line(lines[0])
        headers = {}
        for line in lines[1:]:
            if line:
                cls._header(line, headers)
        try:
            decoded_path = path.decode("utf-8")
        except UnicodeDecodeError:
            raise BadRequestError from None
        return [method.decode("ascii"), decoded_path, version.decode("ascii")], headers

    async def _chunked(self) -> bytes:
        body = bytearray()
        while True:
            line = await self._line()
            size_text = line[:-2].split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                msg = "bad chunk size"
                raise CorruptStreamError(msg) from None
            if size < 0:
                msg = "bad chunk size"
                raise CorruptStreamError(msg)
            if len(body) + size > MAX_BODY:
                msg = "chunked DNS message too large"
                raise CorruptStreamError(msg)
            if size == 0:
                while True:
                    trailer = await self._line()
                    if trailer == b"\r\n":
                        return bytes(body)
                    self._headers(b"GET / HTTP/1.1\r\n" + trailer)
            body.extend(await self._exactly(size))
            if await self._exactly(2) != b"\r\n":
                msg = "bad chunk terminator"
                raise CorruptStreamError(msg)

    async def _body(self, method: str, headers: dict[str, str]) -> bytes:
        transfer_encoding = headers.get("transfer-encoding", "").lower()
        if transfer_encoding and transfer_encoding != "chunked":
            raise BadRequestError
        if transfer_encoding == "chunked" and "content-length" in headers:
            raise BadRequestError
        if headers.get("expect", "").lower() == "100-continue":
            await self.stream.send_all(b"HTTP/1.1 100 Continue\r\n\r\n")
        if transfer_encoding == "chunked":
            return await self._chunked()
        if method == "POST" and "content-length" not in headers:
            raise BadRequestError
        try:
            length = int(headers.get("content-length", "0"), 10)
        except ValueError:
            raise BadRequestError from None
        if length < 0 or length > MAX_BODY:
            msg = "DNS message too large"
            raise CorruptStreamError(msg)
        return await self._exactly(length)

    @staticmethod
    def parse_query(
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> bytes:
        """Validate an HTTP request and return its DNS wire message."""
        try:
            if method == "POST":
                content_type = (
                    headers.get("content-type", "").split(";", 1)[0].strip().lower()
                )
                if content_type != "application/dns-message":
                    raise BadRequestError
                query = body
            else:
                encoded = parse_qs(urlsplit(path).query).get("dns", [""])[0]
                query = base64.b64decode(
                    encoded + "=" * (-len(encoded) % 4),
                    altchars=b"-_",
                    validate=True,
                )
            message = dns.message.from_wire(query)
        except ValueError, binascii.Error, dns.exception.FormError:
            raise BadRequestError from None
        if not supported_query(message):
            raise BadRequestError
        return query

    async def request(self) -> Request | None:
        """Read and validate one HTTP request."""
        self.source = self.peer
        if not self.buffer:
            try:
                chunk = await self.stream.receive_some(MAX_HEAD)
            except trio.BrokenResourceError, trio.ClosedResourceError:
                return None
            if not chunk:
                return None
            self.buffer.extend(chunk)
        head = await self._head(b"\r\n\r\n")
        (method, path, version), headers = self._headers(head)
        self.source = access.source_ip(self.peer, headers.get("x-forwarded-for"))
        body = await self._body(method, headers)
        close = (
            version == "HTTP/1.0" or headers.get("connection", "").lower() == "close"
        )
        query = self.parse_query(method, path, headers, body)
        return Request(query, close, self.source, time.monotonic())


def _response(
    status: int,
    body: bytes,
    content_type: str | None,
    *,
    close: bool,
) -> bytes:
    reasons = {200: "OK", 400: "Bad Request", 100: "Continue"}
    connection = "close" if close else "keep-alive"
    headers = [
        f"HTTP/1.1 {status} {reasons[status]}\r\n",
        f"Content-Length: {len(body)}\r\n",
        f"Connection: {connection}\r\n",
        "Cache-Control: no-store\r\n",
    ]
    if content_type is not None:
        headers.append(f"Content-Type: {content_type}\r\n")
    headers.append("X-Content-Type-Options: nosniff\r\n")
    headers.append("\r\n")
    return "".join(headers).encode("ascii") + body


async def _respond(sequence: int, request: Request, send: trio.abc.SendChannel) -> None:
    query = dns.message.from_wire(request.query)
    trace = []
    response, result = await server.handle_request(
        query,
        tcp=True,
        trace=trace,
        client_ip=request.source,
    )
    # Time resolution only: full request receipt through response creation.
    access.log(
        "DoH",
        request.source,
        access.AccessEvent(query, request.started, result, trace),
    )
    await send.send(
        (
            sequence,
            _response(
                200,
                response.wire,
                "application/dns-message",
                close=request.close,
            ),
            request.close,
        ),
    )


async def _reader(
    stream: trio.abc.Stream,
    prefix: bytes,
    send: trio.abc.SendChannel,
    nursery: trio.Nursery,
    peer: access.PeerAddress,
) -> None:
    reader = Reader(stream, prefix, peer)
    sequence = 0
    try:
        while True:
            try:
                request = await reader.request()
            except BadRequestError:
                await send.send(
                    (sequence, _response(400, b"", None, close=False), False),
                )
                access.log(
                    "DoH",
                    reader.source,
                    access.AccessEvent(None, time.monotonic(), None, http_status=400),
                )
                sequence += 1
                continue
            if request is None:
                await send.send(("eof", sequence))
                return
            nursery.start_soon(_respond, sequence, request, send)
            sequence += 1
            if request.close:
                await send.send(("eof", sequence))
                return
    except CorruptStreamError as exc:
        logger.debug("corrupt DoH stream: %s", exc)
        await send.send(("disconnect", sequence))


async def handle_connection(
    stream: trio.SocketStream,
    prefix: bytes,
    peer: access.PeerAddress = None,
) -> None:
    """Handle one DoH connection."""
    if peer is None:
        peer = stream.socket.getpeername()
    async with stream:
        send, receive = trio.open_memory_channel(0)
        async with trio.open_nursery() as nursery:
            nursery.start_soon(
                _reader,
                stream,
                prefix,
                send,
                nursery,
                peer,
            )
            expected = 0
            pending = {}
            final_count = None
            while True:
                event = await receive.receive()
                if event[0] == "disconnect":
                    nursery.cancel_scope.cancel()
                    return
                if event[0] == "eof":
                    final_count = event[1]
                else:
                    pending[event[0]] = (event[1], event[2])
                while expected in pending:
                    response, close = pending.pop(expected)
                    await stream.send_all(response)
                    expected += 1
                    if close:
                        nursery.cancel_scope.cancel()
                        return
                if final_count == expected:
                    return
