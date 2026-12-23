from __future__ import annotations

import base64
from unittest.mock import AsyncMock

import dns.message
import dns.name
import pytest
import trio

from namerite import doh
from namerite.model import QueryKey
from namerite.state import STATE
from tests.support import rrset


class MemoryStream:
    def __init__(self, chunks=()):
        self.chunks = list(chunks)
        self.sent = bytearray()
        self.closed = False

    async def receive_some(self, max_bytes=None):
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if max_bytes is not None and len(chunk) > max_bytes:
            self.chunks.insert(0, chunk[max_bytes:])
            chunk = chunk[:max_bytes]
        return chunk

    async def send_all(self, data):
        self.sent.extend(data)

    async def send_eof(self):
        self.closed = True

    async def aclose(self):
        self.closed = True


def dns_wire(name="example.test."):
    return dns.message.make_query(name, "A").to_wire()


def get_request(wire=None, *, close=False):
    wire = dns_wire() if wire is None else wire
    encoded = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
    connection = "Connection: close\r\n" if close else ""
    return f"GET /anything?dns={encoded} HTTP/1.1\r\n{connection}\r\n".encode()


def post_request(wire=None, headers=""):
    wire = dns_wire() if wire is None else wire
    return (
        "POST /anything HTTP/1.1\r\nContent-Type: application/dns-message\r\n"
        f"Content-Length: {len(wire)}\r\n{headers}\r\n"
    ).encode() + wire


@pytest.mark.trio
async def test_get_and_chunked_post_with_utf8_headers():
    stream = MemoryStream()
    get_wire = dns_wire()
    encoded = base64.urlsafe_b64encode(get_wire).rstrip(b"=").decode()
    head = (
        f"GET /path?dns={encoded} HTTP/1.1\r\n"
        "X-Forwarded-For: 203.0.113.9, 192.0.2.1\r\n"
        "X-Comment: café\r\n\r\n"
    ).encode()
    request = await doh.Reader(stream, head, ("127.0.0.1", 1234)).request()
    assert request.query == get_wire
    assert request.source == "203.0.113.9"
    wire = dns_wire("chunked.test.")
    chunks = [wire[:4], wire[4:]]
    body = (
        b"4\r\n"
        + chunks[0]
        + b"\r\n"
        + f"{len(chunks[1]):x}\r\n".encode()
        + chunks[1]
        + b"\r\n0\r\nX-Trailer: done\r\n\r\n"
    )
    head = (
        b"POST /upload HTTP/1.1\r\nContent-Type: application/dns-message\r\n"
        b"Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n"
    )
    chunk_stream = MemoryStream([body])
    request = await doh.Reader(chunk_stream, head, ("192.0.2.1", 1234)).request()
    assert request.query == wire
    assert b"100 Continue" in bytes(chunk_stream.sent)


@pytest.mark.trio
async def test_request_timer_starts_after_full_request(monkeypatch):
    now = [100.0]

    class DelayedStream(MemoryStream):
        async def receive_some(self, max_bytes=None):
            now[0] += 5.0
            return await super().receive_some(max_bytes)

    monkeypatch.setattr(doh.time, "monotonic", lambda: now[0])
    reader = doh.Reader(DelayedStream([post_request()]), b"", ("192.0.2.1", 1234))
    request = await reader.request()
    assert request.started == 105.0


@pytest.mark.trio
async def test_response_logging_precedes_backpressure(monkeypatch):
    wire = dns_wire()
    query = dns.message.from_wire(wire)
    response = dns.message.make_response(query)
    response.wire = response.to_wire()
    monkeypatch.setattr(
        doh.server, "handle_request", AsyncMock(return_value=(response, None))
    )
    events = []
    monkeypatch.setattr(doh.access, "log", lambda *args: events.append(args))
    send, _receive = trio.open_memory_channel(0)
    request = doh.Request(wire, False, "127.0.0.1", 0.0)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(doh._respond, 0, request, send)
        await trio.testing.wait_all_tasks_blocked()
        assert len(events) == 1
        nursery.cancel_scope.cancel()


@pytest.mark.trio
@pytest.mark.parametrize(
    ("peer", "expected"),
    [
        (("127.0.0.1", 1234), "203.0.113.9"),
        (("::1", 1234), "203.0.113.9"),
        (("192.0.2.1", 1234), "192.0.2.1"),
        (("127.0.0.2", 1234), "127.0.0.2"),
    ],
)
async def test_forwarded_for_only_trusted_from_loopback(peer, expected):
    stream = MemoryStream()
    wire = dns_wire()
    encoded = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()
    head = (
        f"GET /path?dns={encoded} HTTP/1.1\r\n"
        "X-Forwarded-For: 203.0.113.9, 192.0.2.1\r\n\r\n"
    ).encode()
    request = await doh.Reader(stream, head, peer).request()
    assert request.source == expected


@pytest.mark.parametrize(
    "head",
    [
        b"PUT / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/2\r\n\r\n",
        b"GET / HTTP/1.1\r\nBroken: value\r\n\r\n",
        b"GET / HTTP/1.1\r\nX Bad: value\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-\xff: value\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Test: \xff\r\n\r\n",
        b"GET / HTTP/1.1\r\nX-Test: \x01\r\n\r\n",
        b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
        b"POST / HTTP/1.1\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: nope\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 0\r\n\r\n",
        b"GET /?dns=*** HTTP/1.1\r\n\r\n",
        b"GET /?dns= HTTP/1.1\r\n\r\n",
    ],
)
@pytest.mark.trio
async def test_bad_requests(head):
    with pytest.raises(doh.BadRequestError):
        await doh.Reader(MemoryStream(), head, ("192.0.2.1", 1234)).request()


@pytest.mark.parametrize(
    "head",
    [b"GET /\r\n\r\n", b"GET / HTTP/1.1\r\nBroken\r\n\r\n"],
)
@pytest.mark.trio
async def test_bad_framing(head):
    with pytest.raises(doh.CorruptStreamError):
        await doh.Reader(MemoryStream(), head, ("192.0.2.1", 1)).request()


@pytest.mark.trio
async def test_unsupported_dns_and_oversized_content_length():
    response = dns.message.make_response(dns.message.make_query("example.test", "A"))
    with pytest.raises(doh.BadRequestError):
        await doh.Reader(
            MemoryStream(), post_request(response.to_wire()), ("192.0.2.1", 1)
        ).request()
    with pytest.raises(doh.CorruptStreamError):
        await doh.Reader(
            MemoryStream(),
            b"POST / HTTP/1.1\r\nContent-Length: 65536\r\n\r\n",
            ("192.0.2.1", 1),
        ).request()


@pytest.mark.parametrize(
    "suffix",
    [
        b"ZZ\r\n",
        b"-1\r\n",
        b"10000\r\n",
        b"1\r\nx",
        b"1\r\nxXX",
    ],
)
@pytest.mark.trio
async def test_corrupt_chunked_streams(suffix):
    head = b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    with pytest.raises(doh.CorruptStreamError):
        await doh.Reader(MemoryStream([suffix]), head, ("192.0.2.1", 1)).request()


@pytest.mark.trio
async def test_header_limits_and_response_encoding():
    with pytest.raises(doh.CorruptStreamError, match="headers too large"):
        await doh.Reader(
            MemoryStream(), b"X" * (doh.MAX_HEAD + 1), ("192.0.2.1", 1)
        ).request()
    with pytest.raises(doh.CorruptStreamError, match="line too long"):
        await doh.Reader(
            MemoryStream(),
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            + b"1" * (doh.MAX_LINE + 1),
            ("192.0.2.1", 1),
        ).request()
    response = doh._response(200, b"dns", "application/dns-message", close=True)
    assert b"Content-Length: 3" in response
    assert b"Connection: close" in response
    assert response.endswith(b"dns")


@pytest.mark.trio
async def test_reader_bad_request_continues_and_corrupt_stream_disconnects():
    STATE.answers[QueryKey.make("example.test", "A")] = rrset(
        "example.test", "A", "192.0.2.1"
    )
    request = post_request()
    query = dns.message.from_wire(request[-len(dns_wire()) :])
    query.flags = 0
    request = post_request(query.to_wire())
    prefix = b"GET / HTTP/1.1\r\n\r\n" + request
    stream = MemoryStream()
    send, receive = trio.open_memory_channel(10)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(doh._reader, stream, prefix, send, nursery, ("192.0.2.1", 1))
        events = [await receive.receive() for _ in range(3)]
        nursery.cancel_scope.cancel()
    responses = [event[1] for event in events if event[0] != "eof"]
    assert any(response.startswith(b"HTTP/1.1 400") for response in responses)
    assert any(response.startswith(b"HTTP/1.1 200") for response in responses)
    assert ("eof", 2) in events
    send, receive = trio.open_memory_channel(1)
    async with trio.open_nursery() as nursery:
        nursery.start_soon(
            doh._reader,
            MemoryStream(),
            b"GET / HTTP/1.1\r\nBroken\r\n\r\n",
            send,
            nursery,
            ("192.0.2.1", 1),
        )
        assert (await receive.receive())[0] == "disconnect"
        nursery.cancel_scope.cancel()


@pytest.mark.trio
async def test_reader_remaining_input_paths():
    with pytest.raises(doh.CorruptStreamError):
        doh.Reader._headers(b"")
    with pytest.raises(doh.BadRequestError):
        doh.Reader._headers(b"POST /\xff HTTP/1.1\r\n\r\n")
    with pytest.raises(doh.BadRequestError):
        await doh.Reader(
            MemoryStream(), post_request(b"bad"), ("192.0.2.1", 1)
        ).request()

    class BrokenStream(MemoryStream):
        async def receive_some(self, max_bytes=None):
            raise trio.BrokenResourceError

    reader = doh.Reader(BrokenStream(), b"", ("192.0.2.1", 1))
    assert await reader.request() is None
    request = post_request()
    reader = doh.Reader(MemoryStream([request]), b"", ("192.0.2.1", 1))
    assert (await reader.request()).query == request[-len(dns_wire()) :]
