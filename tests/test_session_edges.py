import ssl
from types import SimpleNamespace

import pytest
import trio
from aioquic.h3 import events as http
from aioquic.quic import events as quic

from namerite import _sessions
from namerite._sessions import Peer, Pool, Unavailable, _QuicSession, _Request
from tests.support import free_port


def session_for(pool, protocol="doq", **kwargs):
    peer = Peer("127.0.0.1", 443 if protocol == "h3" else 853, protocol, **kwargs)
    session = _QuicSession(pool, peer)
    pool.sessions[peer] = session
    return session


def add_request(session, *, number=None, headers=None, cancelled=False):
    request = _Request(b"\0" * 12, headers, cancelled=cancelled)
    session.requests[request] = None
    if number is not None:
        session._assign(request, number)
    return request


def test_pool_and_request_validation():
    async def scenario():
        async with trio.open_nursery() as nursery:
            with pytest.raises(ValueError, match="message IDs"):
                Pool(nursery, max_pending=32769)
            with pytest.raises(ValueError, match="positive"):
                Pool(nursery, limit=0)
            pool = Pool(nursery, limit=1)
            with pytest.raises(ValueError, match="unsupported"):
                pool.get(Peer("127.0.0.1", 53, "udp"))
            pool.workers = {object(), object()}
            with pytest.raises(Unavailable, match="draining"):
                pool.get(Peer("127.0.0.1", 853, "doq"))
            pool.workers.clear()
            session = session_for(pool)
            add_request(session)
            with pytest.raises(Unavailable, match="busy"):
                pool.get(Peer("127.0.0.1", 853, "doq", "other"))
            session.closed = True
            with pytest.raises(Unavailable, match="retired"):
                session._submit(_Request(b"\0" * 12))
            session.closed = False
            pool.max_pending = 0
            with pytest.raises(Unavailable, match="pending"):
                session._submit(_Request(b"\0" * 12))
            session.requests.clear()
            pool.max_pending = 128
            with pytest.raises(ValueError, match="length"):
                session._submit(_Request(b"short"))
            with pytest.raises(ValueError, match="headers"):
                session._submit(_Request(b"\0" * 12, []))
            request = _Request(b"\0" * 12)
            request.done.set()
            with pytest.raises(TypeError, match="without a response"):
                await session._receive(request)
            h3 = session_for(pool, "h3")
            with pytest.raises(ValueError, match="URL"):
                await h3.exchange(b"\0" * 12)
            pool.stop()
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_short_frame():
    class Stream:
        async def receive_some(self, count):
            return b"\x00\x0b" if count == 2 else b""

    with pytest.raises(OSError, match="short DNS frame"):
        trio.run(_sessions.read_frame, Stream())


def test_ticket_eviction():
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery, limit=1)
            first = session_for(pool)
            first._ticket(object())
            second_peer = Peer("127.0.0.1", 853, "doq", "other")
            first.peer = second_peer
            pool.sessions[second_peer] = first
            first._ticket(object())
            assert len(pool.tickets) == 1
            pool.sessions.clear()
            first._ticket(object())
            pool.stop()
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_dot_cancellation_retirement_and_verified_context(monkeypatch):
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            stream = SimpleNamespace(sent=[])
            stream.do_handshake = _sessions.trio.lowlevel.checkpoint

            async def send_all(data):
                stream.sent.append(data)

            stream.send_all = send_all

            class TCP:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    pass

            async def open_tcp(*args):
                return TCP()

            monkeypatch.setattr(trio, "open_tcp_stream", open_tcp)
            monkeypatch.setattr(trio, "SSLStream", lambda *args, **kwargs: stream)

            async def blocked_read(stream):
                await trio.sleep_forever()

            monkeypatch.setattr(_sessions, "read_frame", blocked_read)
            monkeypatch.setattr(_sessions.secrets, "randbelow", lambda _: 0)
            session = _sessions._DotSession(
                pool,
                Peer("127.0.0.1", 853, "dot", verify=True),
            )
            for number in range(256):
                add_request(session, number=number, cancelled=True)
            add_request(session, cancelled=True)
            request = add_request(session)
            add_request(session)
            session.dirty = True
            calls = 0

            async def next_packet():
                nonlocal calls
                calls += 1
                if calls == 1:
                    add_request(session)
                    session.dirty = True
                    return b"\x01\x00" + b"\0" * 10
                raise OSError("done")

            session._next = next_packet
            with pytest.raises(OSError, match="done"):
                await session._drive(nursery)
            assert session.draining
            assert request.result == request.wire
            assert len(stream.sent) == 3
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_quic_handshake_timeout():
    async def scenario():
        async with trio.open_nursery() as nursery:
            sink = trio.socket.socket(trio.socket.AF_INET, trio.socket.SOCK_DGRAM)
            await sink.bind(("127.0.0.1", free_port()))
            pool = Pool(nursery, connect_timeout=0.001)
            peer = Peer(*sink.getsockname(), "doq")
            session = _QuicSession(pool, peer)
            pool.sessions[peer] = session
            pool.workers.add(session)
            await session.run()
            assert isinstance(session.error, TimeoutError)
            sink.close()
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_quic_without_timer(monkeypatch):
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            conn = SimpleNamespace(
                connect=lambda *args, **kwargs: None,
                next_event=lambda: None,
                is_closing=lambda: False,
                datagrams_to_send=lambda **kwargs: [],
                get_timer=lambda: None,
                close=lambda **kwargs: None,
            )
            monkeypatch.setattr(_sessions, "QuicConnection", lambda **kwargs: conn)

            class Socket:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    pass

                async def connect(self, address):
                    pass

                def getpeername(self):
                    return "127.0.0.1", 853

                async def send(self, data):
                    pass

                async def recv(self, size):
                    await trio.sleep_forever()

            monkeypatch.setattr(trio.socket, "socket", lambda *args: Socket())
            session = _QuicSession(pool, Peer("127.0.0.1", 853, "doq"))

            async def next_packet(deadline):
                raise OSError("done")

            session._next = next_packet
            with pytest.raises(OSError, match="done"):
                await session._drive(nursery)
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def exercise_tls(peer, monkeypatch):
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            configuration = {}
            original_configuration = _sessions.QuicConfiguration

            def capture_configuration(**kwargs):
                configuration.update(kwargs)
                return original_configuration(**kwargs)

            monkeypatch.setattr(_sessions, "QuicConfiguration", capture_configuration)
            conn = SimpleNamespace(
                connect=lambda *args, **kwargs: None,
                next_event=lambda: None,
                is_closing=lambda: False,
                datagrams_to_send=lambda **kwargs: [],
                get_timer=lambda: None,
                close=lambda **kwargs: None,
            )

            def make_connection(**kwargs):
                conn.configuration = kwargs["configuration"]
                return conn

            monkeypatch.setattr(_sessions, "QuicConnection", make_connection)
            monkeypatch.setattr(
                _sessions,
                "H3Connection",
                lambda _conn: SimpleNamespace(),
            )

            class Socket:
                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    pass

                async def connect(self, address):
                    pass

                def getpeername(self):
                    return "127.0.0.1", 853

                async def send(self, data):
                    pass

                async def recv(self, size):
                    await trio.sleep_forever()

            monkeypatch.setattr(trio.socket, "socket", lambda *args: Socket())

            class TCP:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    pass

            async def open_tcp(*args):
                return TCP()

            monkeypatch.setattr(trio, "open_tcp_stream", open_tcp)
            tls = {}
            stream = SimpleNamespace(do_handshake=_sessions.trio.lowlevel.checkpoint)

            def ssl_stream(_tcp, context, server_hostname):
                tls.update(context=context, server_hostname=server_hostname)
                return stream

            monkeypatch.setattr(trio, "SSLStream", ssl_stream)

            async def blocked_read(_stream):
                await trio.sleep_forever()

            monkeypatch.setattr(_sessions, "read_frame", blocked_read)
            if peer.protocol == "dot":
                session = _sessions._DotSession(pool, peer)
            else:
                session = _QuicSession(pool, peer)

            async def next_packet(_deadline=None):
                raise OSError("done")

            session._next = next_packet
            with pytest.raises(OSError, match="done"):
                await session._drive(nursery)
            nursery.cancel_scope.cancel()
            return configuration, tls

    return trio.run(scenario)


@pytest.mark.parametrize("protocol", ["dot", "doq"])
def test_opportunistic_tls_skips_verification_and_sni(protocol, monkeypatch):
    peer = Peer("192.0.2.1", 853, protocol)
    configuration, tls = exercise_tls(peer, monkeypatch)
    if protocol == "dot":
        assert tls["context"].verify_mode == ssl.CERT_NONE
        assert not tls["context"].check_hostname
        assert tls["server_hostname"] is None
    else:
        assert configuration["verify_mode"] == ssl.CERT_NONE
        assert configuration["server_name"] is None


@pytest.mark.parametrize("protocol", ["dot", "doq", "h3"])
def test_configured_hostname_verifies_certificate_and_sends_sni(
    protocol,
    monkeypatch,
):
    peer = Peer("resolver.test", 853, protocol, "resolver.test", verify=True)
    configuration, tls = exercise_tls(peer, monkeypatch)
    if protocol == "dot":
        assert tls["context"].verify_mode == ssl.CERT_REQUIRED
        assert tls["context"].check_hostname
        assert tls["server_hostname"] == "resolver.test"
    else:
        assert configuration["verify_mode"] == ssl.CERT_REQUIRED
        assert configuration["server_name"] == "resolver.test"


@pytest.mark.parametrize("protocol", ["dot", "doq", "h3"])
def test_configured_ip_skips_verification_and_sni(protocol, monkeypatch):
    peer = Peer("192.0.2.1", 853, protocol)
    configuration, tls = exercise_tls(peer, monkeypatch)
    if protocol == "dot":
        assert tls["context"].verify_mode == ssl.CERT_NONE
        assert not tls["context"].check_hostname
        assert tls["server_hostname"] is None
    else:
        assert configuration["verify_mode"] == ssl.CERT_NONE
        assert configuration["server_name"] is None


def test_quic_connection_and_stream_event_errors():
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            session = session_for(pool)
            terminated = quic.ConnectionTerminated(1, None, "closed")
            conn = SimpleNamespace(
                next_event=lambda: terminated,
                is_closing=lambda: False,
            )
            with pytest.raises(OSError, match="QUIC closed"):
                session._events(conn, None)
            completed = quic.HandshakeCompleted("wrong", None, False, [], False)
            conn = SimpleNamespace(
                next_event=lambda: completed,
                is_closing=lambda: False,
            )
            with pytest.raises(OSError, match="ALPN"):
                session._events(conn, None)
            closed = []
            conn = SimpleNamespace(close=lambda **kwargs: closed.append(kwargs))
            with pytest.raises(OSError, match="invalid DoQ stream"):
                session._doq_event(conn, quic.StopSendingReceived(1, 0))
            assert closed
            session._doq_event(conn, quic.StreamDataReceived(b"", False, 0))
            pool.stop()
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_h3_cancellation_and_dispatch_branches():
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            session = session_for(pool, "h3")
            session.handshake_deadline = 0
            add_request(session, number=0, cancelled=True)
            add_request(session, number=4)
            add_request(session)
            terminated = []
            h3 = SimpleNamespace(terminate_request=terminated.append)
            session._dispatch(SimpleNamespace(), h3, early=False)
            assert terminated == [0]
            assert len(session.requests) == 2
            pool.stop()
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_h3_event_errors_and_goaway():
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            session = session_for(pool, "h3")
            add_request(session)
            add_request(session, number=0)
            session._http_event(SimpleNamespace(), http.GoAwayReceived(0))
            assert session.draining and not session.requests
            session._http_event(SimpleNamespace(), object())
            session._http_event(SimpleNamespace(), http.ResetReceived(1, 0))
            reset = add_request(session, number=0)
            session._http_event(SimpleNamespace(), http.ResetReceived(1, 0))
            assert isinstance(reset.result, OSError)
            informational = add_request(session, number=0)
            session._http_event(
                SimpleNamespace(),
                http.HeadersReceived([(b":status", b"103")], 0, False),
            )
            assert informational in session.requests
            invalid = add_request(session, number=4)
            terminated = []
            session._http_event(
                SimpleNamespace(terminate_request=terminated.append),
                http.HeadersReceived([(b":status", b"500")], 4, False),
            )
            assert invalid.result.args[0] == "invalid DoH response headers"
            oversize = add_request(session, number=0)
            oversize.response_headers = [(b":status", b"200")]
            session._http_event(
                SimpleNamespace(terminate_request=terminated.append),
                http.DataReceived(b"x" * 65536, 0, False),
            )
            assert oversize.result.args[0] == "oversize DoH response"
            incomplete = add_request(session, number=0)
            session._http_event(SimpleNamespace(), http.DataReceived(b"", 0, True))
            assert incomplete.result.args[0] == "incomplete DoH response"
            remaining = add_request(session, number=0)
            session._http_event(SimpleNamespace(), http.GoAwayReceived(8))
            assert remaining in session.requests
            pool.stop()
            nursery.cancel_scope.cancel()

    trio.run(scenario)


def test_compatibility_stream_errors():
    async def scenario():
        async with trio.open_nursery() as nursery:
            pool = Pool(nursery)
            session = session_for(pool)
            stream = await session.make_stream()
            await stream.close()
            with pytest.raises(RuntimeError, match="before receiving"):
                await stream.receive()
            with pytest.raises(ValueError, match="must end"):
                await stream.send(b"\0" * 12, is_end=False)
            await stream.send(b"\0" * 12)
            with pytest.raises(RuntimeError, match="only one"):
                await stream.send(b"\0" * 12)
            with pytest.raises(trio.TooSlowError):
                await stream.receive(0)
            await stream.close()
            with pytest.raises(ValueError, match="HTTPS resolver"):
                _sessions._http_request("http://localhost", b"\0" * 12)
            assert _Request(b"\0" * 12).done is not _Request(b"\0" * 12).done
            pool.stop()
            nursery.cancel_scope.cancel()

    trio.run(scenario)
