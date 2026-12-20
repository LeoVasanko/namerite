"""Local peers exercise actual TLS, QUIC, and HTTP/3, without external DNS."""

import socket
import ssl
from collections import OrderedDict

import dns.message
import pytest
import trio
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import pull_quic_header
from trio.testing import wait_all_tasks_blocked

from namerite._sessions import Disconnected, Peer, Pool, Unavailable, read_frame


def query(i):
    q = dns.message.make_query(f"test{i}.example.", "A")
    q.id = 42
    return q.to_wire()


def reply(wire):
    return dns.message.make_response(dns.message.from_wire(wire)).to_wire()


def frame(wire):
    return len(wire).to_bytes(2) + wire


async def peer(
    cert,
    protocol,
    handler,
    port=0,
    tickets=None,
    *,
    task_status=trio.TASK_STATUS_IGNORED,
):
    configuration = QuicConfiguration(is_client=False, alpn_protocols=[protocol])
    configuration.load_cert_chain(cert)
    conn = None
    h3 = None
    with trio.socket.socket(trio.socket.AF_INET, socket.SOCK_DGRAM) as sock:
        await sock.bind(("127.0.0.1", port))
        task_status.started(Peer(*sock.getsockname(), protocol))
        while True:
            timer = conn.get_timer() if conn else None
            with trio.move_on_at(timer if timer is not None else float("inf")) as scope:
                packet, addr = await sock.recvfrom(65535)
            if scope.cancelled_caught:
                conn.handle_timer(now=trio.current_time())
            else:
                if conn is None:
                    header = pull_quic_header(Buffer(data=packet))
                    conn = QuicConnection(
                        configuration=configuration,
                        session_ticket_handler=(lambda t: tickets.update({t.ticket: t}))
                        if tickets is not None
                        else None,
                        session_ticket_fetcher=tickets.get
                        if tickets is not None
                        else None,
                        original_destination_connection_id=header.destination_cid,
                    )
                    h3 = H3Connection(conn) if protocol == "h3" else None
                conn.receive_datagram(packet, addr, now=trio.current_time())
            while (event := conn.next_event()) is not None:
                if isinstance(event, events.ConnectionTerminated):
                    return
                if h3:
                    for item in h3.handle_event(event):
                        handler(h3, item)
                else:
                    handler(conn, event)
            for data, target in conn.datagrams_to_send(now=trio.current_time()):
                await sock.sendto(data, target)


async def scenario(cert, handler, client, protocol="doq"):
    with trio.fail_after(5):
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            endpoint = await nursery.start(peer, cert, protocol, handler)
            s = pool.get(endpoint)
            await client(s)
            await pool.aclose()
            assert not pool.workers and not pool.sessions
            nursery.cancel_scope.cancel()


def test_quic_multiplex(cert):
    requests = {}
    fragments = {}
    count = 32

    def handle(conn, event):
        if not isinstance(event, events.StreamDataReceived):
            return
        fragments.setdefault(event.stream_id, bytearray()).extend(event.data)
        if not event.end_stream:
            return
        wire = bytes(fragments.pop(event.stream_id))
        assert wire[2:4] == bytes(2)
        requests[event.stream_id] = wire[2:]
        if len(requests) == count:
            for sid, wire in reversed(requests.items()):
                body = frame(reply(wire))
                conn.send_stream_data(sid, body[:1])
                conn.send_stream_data(sid, body[1:], end_stream=True)

    async def client(s):
        async def ask(i):
            answer = await s.exchange(query(i))
            assert answer == reply(bytes(2) + query(i)[2:])

        async with trio.open_nursery() as n:
            for i in range(count):
                n.start_soon(ask, i)
        assert not s.requests and not s.pending and len(requests) == count

    trio.run(scenario, cert, handle, client)


def test_quic_cancel_one_stream(cert):
    received = trio.Event()
    stopped = trio.Event()

    def handle(conn, event):
        if isinstance(event, events.StreamDataReceived):
            if event.stream_id == 0:
                received.set()
            else:
                conn.send_stream_data(
                    event.stream_id, frame(reply(event.data[2:])), end_stream=True
                )
        if isinstance(event, events.StopSendingReceived):
            assert (event.stream_id, event.error_code) == (0, 3)
            stopped.set()

    async def client(s):
        async with trio.open_nursery() as n:
            n.start_soon(s.exchange, query(0))
            await received.wait()
            n.cancel_scope.cancel()
        assert await s.exchange(query(1)) == reply(bytes(2) + query(1)[2:])
        await stopped.wait()
        assert s.pool.get(s.peer) is s

    trio.run(scenario, cert, handle, client)


def test_quic_reset_is_local(cert):
    def handle(conn, event):
        if isinstance(event, events.StreamDataReceived):
            if event.stream_id == 0:
                conn.reset_stream(0, 1)
            else:
                conn.send_stream_data(
                    event.stream_id, frame(reply(event.data[2:])), end_stream=True
                )

    async def client(s):
        with pytest.raises(OSError, match="reset"):
            await s.exchange(query(1))
        assert await s.exchange(query(2)) == reply(bytes(2) + query(2)[2:])

    trio.run(scenario, cert, handle, client)


def test_quic_fatal_error_wakes_all(cert):
    seen = set()

    def handle(conn, event):
        if isinstance(event, events.StreamDataReceived):
            seen.add(event.stream_id)
            if len(seen) == 2:
                conn.close(error_code=1, reason_phrase="shutdown")

    async def client(s):
        async def ask():
            with pytest.raises(Disconnected):
                await s.exchange(query(1))

        async with trio.open_nursery() as n:
            n.start_soon(ask)
            n.start_soon(ask)
        assert s.closed and s.peer not in s.pool.sessions

    trio.run(scenario, cert, handle, client)


def test_quic_bad_id(cert):
    def handle(conn, event):
        if isinstance(event, events.StreamDataReceived):
            conn.send_stream_data(
                event.stream_id, frame(reply(query(1))), end_stream=True
            )

    async def client(s):
        with pytest.raises(Disconnected, match="message ID"):
            await s.exchange(query(1))

    trio.run(scenario, cert, handle, client)


def test_h3(cert):
    import base64
    from urllib.parse import parse_qs, urlsplit

    def handle(h3, event):
        if isinstance(event, HeadersReceived):
            headers = dict(event.headers)
            assert headers[b":authority"] == b"localhost"
            if headers[b":method"] == b"POST":
                return
            path = urlsplit(headers[b":path"].decode())
            values = parse_qs(path.query)
            assert values["v"] == ["a"]
            wire = base64.urlsafe_b64decode(values["dns"][0] + "===")
        elif isinstance(event, DataReceived):
            wire = event.data
        else:
            return
        assert event.stream_ended
        h3.send_headers(
            event.stream_id,
            [(b":status", b"200"), (b"content-type", b"application/dns-message")],
        )
        h3.send_data(event.stream_id, reply(wire), end_stream=True)

    async def client(s):
        url = "https://localhost/dns-query?v=a"
        assert await s.exchange(query(1), url=url) == reply(query(1))
        async with await s.make_stream(1) as stream:
            stream.send_h3(url, query(2), post=False)
            assert await stream.receive() == reply(query(2))
            assert dict(stream.headers())[b":status"] == b"200"

    trio.run(scenario, cert, handle, client, "h3")


def test_dot_cancel_and_pipeline(cert):
    async def scenario():
        first = trio.Event()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert)
        ctx.set_alpn_protocols(["dot"])

        async def handle(tcp):
            async with trio.SSLStream(tcp, ctx, server_side=True) as tls:
                old = await read_frame(tls)
                first.set()
                a = await read_frame(tls)
                b = await read_frame(tls)
                assert len({x[:2] for x in (old, a, b)}) == 3
                body = b"".join(frame(reply(x)) for x in (b, old, a))
                await tls.send_all(body[:1])
                await tls.send_all(body[1:])
                await trio.sleep_forever()

        with trio.fail_after(4):
            async with trio.open_nursery() as n:
                listeners = await trio.open_tcp_listeners(0, host="127.0.0.1")
                addr = listeners[0].socket.getsockname()
                n.start_soon(trio.serve_listeners, handle, listeners)
                pool = Pool(n)
                s = pool.get(Peer(*addr, "dot"))
                async with trio.open_nursery() as loser:
                    loser.start_soon(s.exchange, query(0))
                    await first.wait()
                    loser.cancel_scope.cancel()

                async def ask(i):
                    assert await s.exchange(query(i)) == reply(query(i))

                async with trio.open_nursery() as group:
                    group.start_soon(ask, 1)
                    group.start_soon(ask, 2)
                assert not s.pending
                await pool.aclose()
                n.cancel_scope.cancel()

    trio.run(scenario)


def test_pool_lifecycle():
    async def scenario():
        async with trio.open_nursery() as n:
            pool = Pool(n, limit=1, idle=0.15)
            with trio.socket.socket(
                trio.socket.AF_INET, trio.socket.SOCK_DGRAM
            ) as sink:
                await sink.bind(("127.0.0.1", 0))
                a = Peer(*sink.getsockname(), "doq", "a.example")
                b = Peer(*sink.getsockname(), "doq", "b.example")
                old = pool.get(a)
                assert pool.get(a) is old
                active = pool.get(b)
                assert active is not old
                await old.done.wait()
                assert pool.get(b) is active
                with trio.fail_after(2):
                    await active.done.wait()
                assert not pool.workers
                current = pool.get(a)

                async def ask():
                    with pytest.raises(Unavailable):
                        await current.exchange(query(0))

                n.start_soon(ask)
                await wait_all_tasks_blocked()
                with pytest.raises(Unavailable):
                    pool.get(b)
                pool.stop()
                with pytest.raises(Unavailable):
                    pool.get(a)
                await pool.aclose()

    trio.run(scenario)


def test_doq_session_resumption(cert):
    tickets = {}
    handshakes = []
    completed = [trio.Event(), trio.Event()]

    class Tickets(OrderedDict):
        def __setitem__(self, key, value):
            super().__setitem__(key, value)
            self.received.set()

    def handle(conn, event):
        if isinstance(event, events.HandshakeCompleted):
            handshakes.append((event.session_resumed, event.early_data_accepted))
            completed[len(handshakes) - 1].set()
        if isinstance(event, events.StreamDataReceived):
            conn.send_stream_data(
                event.stream_id, frame(reply(event.data[2:])), end_stream=True
            )

    async def exercise():
        with trio.fail_after(5):
            async with trio.open_nursery() as owners:
                pool = Pool(owners)
                pool.tickets = Tickets()
                port = 0
                for i in range(2):
                    pool.tickets.received = trio.Event()
                    async with trio.open_nursery() as server:
                        endpoint = await server.start(
                            peer, cert, "doq", handle, port, tickets
                        )
                        port = endpoint.port
                        session = pool.get(endpoint)
                        assert await session.exchange(query(i)) == reply(
                            bytes(2) + query(i)[2:]
                        )
                        await completed[i].wait()
                        await pool.tickets.received.wait()
                        await session.close()
                        server.cancel_scope.cancel()
                assert handshakes == [(False, False), (True, True)]
                await pool.aclose()

    trio.run(exercise)
