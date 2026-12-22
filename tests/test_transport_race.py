"""Race scheduling tests with resolver dependencies isolated."""

import importlib
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType, SimpleNamespace

import dns.message
import dns.rrset
import pytest
import trio
import trio.testing as tt


@dataclass(frozen=True)
class Endpoint:
    address: str
    protocol: str


@dataclass
class Context:
    timeout: float = 1
    trace: list = field(default_factory=list)
    used: int = 0

    def charge_query(self, limit):
        self.used += 1
        assert self.used <= limit

    def remaining(self):
        return self.timeout


class ResolutionTimeoutError(Exception):
    pass


def make_query(key, use_edns=True, randomize_case=False):
    return dns.message.make_query(key, "A", use_edns=use_edns)


@pytest.fixture
def up(monkeypatch):
    package = ModuleType("_fixture_resolver")
    package.__path__ = [str(Path(__file__).resolve().parents[1] / "namerite")]
    monkeypatch.setitem(sys.modules, package.__name__, package)

    def module(name, **attrs):
        obj = ModuleType(f"{package.__name__}.{name}")
        vars(obj).update(attrs)
        setattr(package, name, obj)
        monkeypatch.setitem(sys.modules, obj.__name__, obj)

    state = SimpleNamespace(stats=Counter(), endpoints={})
    module("state", STATE=state)
    module("roots", PREFERRED_ROOT_IPV4=set())
    module("random", randbelow=lambda n: 0)
    module(
        "model",
        EndpointKey=Endpoint,
        UpstreamEndpoint=Endpoint,
        EndpointHealth=lambda: SimpleNamespace(
            queries=0, successes=0, failures=0, rtt=None, backoff_until=0
        ),
        InvalidResponseError=ValueError,
        QueryKey=str,
        ResolutionContext=Context,
        ResolutionTimeoutError=ResolutionTimeoutError,
        UpstreamStep=lambda *args: args,
        UpstreamError=RuntimeError,
        monotonic=trio.current_time,
    )
    module(
        "wire",
        make_upstream_query=make_query,
        valid_response=lambda q, r, match_case=False: q.is_response(r),
    )
    module("errors", EXPECTED_ERRORS=(OSError,))
    module(
        "probes",
        selection=lambda addr: (["udp"], []),
        initiated=lambda *args: None,
        succeeded=lambda *args, **kw: None,
        failed=lambda *args, **kw: None,
        ENCRYPTED_TIMEOUT=2,
    )
    module("forward", close_encrypted_sessions=trio.lowlevel.checkpoint)
    try:
        yield importlib.import_module("_fixture_resolver.transport")
    finally:
        sys.modules.pop("_fixture_resolver.transport", None)
        sys.modules.pop("_fixture_resolver._sessions", None)


def run(test):
    trio.run(test, clock=tt.MockClock(autojump_threshold=0))


def test_deadline_and_cancellation(up):
    exited = []

    async def blocked(q, a, c):
        try:
            await trio.sleep_forever()
        finally:
            exited.append(a)

    up._udp_exchange = blocked

    async def test():
        async with up.open_upstreams():
            with pytest.raises(ResolutionTimeoutError):
                await up.query_authoritative("example.", ["a", "b"], Context())
            assert trio.current_time() == 1 and sorted(exited) == ["a", "b"]
            with trio.move_on_after(0.05) as scope:
                await up.query_authoritative("example.", ["c"], Context())
            assert scope.cancelled_caught and exited[-1] == "c"

    run(test)


@pytest.mark.parametrize("immediate", [True, False])
def test_stagger(up, immediate):
    starts = []

    async def attempt(q, a, c):
        starts.append(trio.current_time())
        if a == "a":
            if immediate:
                raise OSError("unreachable")
            await trio.sleep_forever()
        return dns.message.make_response(q)

    up._udp_exchange = attempt

    async def test():
        async with up.open_upstreams():
            _, addr, protocol = await up.query_authoritative(
                "example.", ["a", "b", "c"], Context()
            )
            assert (addr, protocol) == ("b", "udp")
            assert starts == [0, 0 if immediate else up.RACE_DELAY]

    run(test)


def test_probe_limits_and_isolation(up):
    up.MAX_PROBES = 2
    started = []
    seen = []
    release = trio.Event()
    up.probes.initiated = lambda *args: started.append(args)
    up.probes.selection = lambda addr: (["udp"], ["dot", "doq"])

    async def slow(k, ep, context, pool):
        assert context is None
        seen.append(ep)
        await release.wait()
        return dns.message.make_response(make_query(k))

    async def fast(q, a, c):
        return dns.message.make_response(q)

    up._encrypted = slow
    up._udp_exchange = fast

    async def test():
        async with up.open_upstreams() as service:
            context = Context()
            for _ in range(2):
                await up.query_authoritative("example.", ["a", "a", "b"], context)
            assert len(service.jobs) == len(seen) == len(started) == 2
            assert context.used == 0
            release.set()
            await tt.wait_all_tasks_blocked()
            assert not service.jobs and len(context.trace) == 1

    run(test)


def test_probe_winner_and_no_orphan(up):
    up.probes.selection = lambda addr: (["udp"], ["doq"])

    async def answer(k, ep, context, pool):
        assert context is None
        await trio.sleep(0.01)
        return dns.message.make_response(make_query(k))

    async def blocked(*args):
        await trio.sleep_forever()

    up._encrypted = answer
    up._udp_exchange = blocked

    async def test():
        async with up.open_upstreams() as service:
            _, a, p = await up.query_authoritative("example.", ["a"], Context())
            assert (a, p) == ("a", "doq")
            assert not service.jobs

    run(test)


def test_probe_cancel_on_shutdown(up):
    up.probes.selection = lambda addr: (["udp"], ["dot"])

    async def blocked(*args):
        await trio.sleep_forever()

    up._encrypted = blocked
    up._udp_exchange = blocked

    async def test():
        async with up.open_upstreams() as service:
            with pytest.raises(ResolutionTimeoutError):
                await up.query_authoritative("example.", ["a"], Context())
            assert service.jobs
        assert not service.jobs and not service.pool.workers

    run(test)


def test_truncated_udp_then_tcp(up, monkeypatch):
    class Socket:
        closed = False

        async def connect(self, addr):
            pass

        async def send(self, wire):
            q = dns.message.from_wire(wire)
            response = dns.message.make_response(q)
            response.flags |= dns.flags.TC
            response.answer.append(
                dns.rrset.from_text("example.", 1, "IN", "A", "192.0.2.1")
            )
            partial = response.to_wire()[:-1]
            self.packets = iter(
                [b"bad", bytes([partial[0] ^ 1]) + partial[1:], partial]
            )

        async def recv(self, size):
            return next(self.packets)

        def close(self):
            self.closed = True

    sock = Socket()

    async def tcp(addr, port):
        assert port == 53
        local, remote = tt.memory_stream_pair()

        async def server():
            async with remote:
                q = dns.message.from_wire(await up.read_frame(remote))
                await remote.send_all(
                    dns.message.make_response(q).to_wire(prepend_length=True)
                )

        nursery.start_soon(server)
        return local

    async def test():
        nonlocal nursery
        async with up.open_upstreams(), trio.open_nursery() as nursery:
            monkeypatch.setattr(trio.socket, "socket", lambda *args: sock)
            monkeypatch.setattr(trio, "open_tcp_stream", tcp)
            c = Context()
            _, _, proto = await up.query_authoritative("example.", ["127.0.0.1"], c)
            assert proto == "tcp" and c.used == 2 and sock.closed
            assert up.STATE.stats["mismatched_upstream_datagrams"] == 1
            assert up.STATE.stats["malformed_upstream_datagrams"] == 1
            assert up.STATE.stats["tcp_fallbacks"] == 1

    nursery = None
    run(test)


def test_edns_fallback(up):
    attempts = []

    async def udp(q, a, c):
        attempts.append(q.edns)
        r = dns.message.make_response(q)
        if q.edns >= 0:
            r.set_rcode(dns.rcode.FORMERR)
        return r

    up._udp_exchange = udp

    async def test():
        async with up.open_upstreams():
            await up.query_authoritative("example.", ["a"], Context())
            assert attempts == [0, -1]

    run(test)


def test_single_backoff_per_failure(up):
    class Session:
        peer = None
        failure_recorded = False
        error = TimeoutError()

        async def exchange(self, wire):
            raise up.Disconnected("connection lost", self)

    session = Session()
    pool = SimpleNamespace(get=lambda peer: session, sessions={})

    async def test():
        async def attempt():
            result = await up._attempt(
                "example.", Endpoint("a", "doq"), Context(), pool
            )
            assert result.error == "connection lost"

        async with trio.open_nursery() as n:
            for _ in range(10):
                n.start_soon(attempt)
        assert up._health("a", "doq").failures == 1
        assert up.STATE.stats["upstream_failures"] == 1

    run(test)


def test_legacy_service(up):
    async def test():
        async with trio.open_nursery() as n:
            up.STATE.runtime = SimpleNamespace(nursery=n)
            session = up.retained_doq_connection("127.0.0.1")
            assert up.retained_doq_connection("127.0.0.1") is session
            await up.close_encrypted_sessions()
            assert session.done.is_set()
            with pytest.raises(up.Unavailable):
                up.retained_doq_connection("127.0.0.1")

    run(test)


def test_race_cancels_stream_and_reuses_connection(up, cert, monkeypatch):
    from aioquic.quic import events

    from .test_sessions import frame, peer, reply

    received = trio.Event()
    stopped = trio.Event()

    def handle(conn, event):
        if isinstance(event, events.StreamDataReceived):
            if event.stream_id == 0:
                received.set()
            else:
                assert event.stream_id == 4
                conn.send_stream_data(
                    event.stream_id, frame(reply(event.data[2:])), end_stream=True
                )
        elif isinstance(event, events.StopSendingReceived):
            assert event.stream_id == 0 and event.error_code == 3
            stopped.set()

    async def udp(q, addr, context):
        await received.wait()
        return dns.message.make_response(q)

    async def test():
        with trio.fail_after(5):
            async with trio.open_nursery() as n:
                local = await n.start(peer, cert, "doq", handle)
                monkeypatch.setattr(up, "Peer", lambda *args: local)
                up._udp_exchange = udp
                up.probes.selection = lambda a: (["doq", "udp"], [])
                async with up.open_upstreams() as service:
                    _, _, transport = await up.query_authoritative(
                        "one.example.", ["127.0.0.1"], Context()
                    )
                    assert transport == "udp"
                    await stopped.wait()
                    up.probes.selection = lambda a: (["doq"], [])
                    response, _, transport = await up.query_authoritative(
                        "two.example.", ["127.0.0.1"], Context()
                    )
                    assert transport == "doq" and response.id == 0
                    assert up.STATE.stats["upstream_failures"] == 0
                    assert len(service.pool.sessions) == 1
                n.cancel_scope.cancel()

    trio.run(test)


def test_shutdown_resolves_pending_probe(up):
    up.probes.selection = lambda addr: (["udp"], ["dot"])
    started = trio.Event()

    async def slow(*args):
        started.set()
        await trio.sleep_forever()

    async def failure(*args):
        raise OSError("failed")

    up._encrypted = slow
    up._udp_exchange = failure

    async def test():
        async with up.open_upstreams() as service:

            async def shutdown():
                await started.wait()
                await service.aclose()

            async with trio.open_nursery() as n:
                n.start_soon(shutdown)
                with pytest.raises(up.UpstreamError, match="probe cancelled"):
                    await up.query_authoritative("example.", ["a"], Context())
                assert not service.jobs

    run(test)


def test_stale_failure_ignored(up):
    class Session:
        peer = object()
        failure_recorded = False
        error = TimeoutError()

        async def exchange(self, wire):
            raise up.Disconnected("old connection failed", self)

    old = Session()
    replacement = object()
    pool = SimpleNamespace(get=lambda peer: old, sessions={old.peer: replacement})

    async def test():
        result = await up._attempt("example.", Endpoint("a", "doq"), Context(), pool)
        assert result.error == "old connection failed"
        assert pool.sessions[old.peer] is replacement
        assert up.STATE.stats["upstream_failures"] == 0

    run(test)


def test_probe_start_failure_and_exception(up, monkeypatch):
    async def test():
        async with up.open_upstreams() as service:
            send, receive = trio.open_memory_channel(1)
            original = service.nursery.start_soon

            def fail_start(*args):
                raise RuntimeError("start failed")

            monkeypatch.setattr(service.nursery, "start_soon", fail_start)
            with pytest.raises(RuntimeError, match="start failed"):
                service.probe("example.", Endpoint("127.0.0.1", "dot"), send)
            monkeypatch.setattr(service.nursery, "start_soon", original)

            async def fail(*args):
                raise ValueError("boom")

            monkeypatch.setattr(up, "_attempt", fail)
            assert service.probe("example.", Endpoint("127.0.0.1", "dot"), send)
            result = await receive.receive()
            assert result.error == "boom" and result.probe
            assert not service.jobs

    run(test)


def test_open_upstreams_rejects_reentry(up):
    async def test():
        async with up.open_upstreams():
            with pytest.raises(RuntimeError, match="already started"):
                async with up.open_upstreams():
                    pass

    run(test)


def test_unavailable_discovery_marks_probe(up):
    failed = []
    up.probes.failed = lambda *args, **kwargs: failed.append((args, kwargs))

    def unavailable(peer):
        raise up.Unavailable("closed")

    pool = SimpleNamespace(get=unavailable, sessions={})

    async def test():
        with pytest.raises(up.Unavailable):
            await up._encrypted("example.", Endpoint("a", "doq"), None, pool)
        assert failed
        failed.clear()
        with pytest.raises(up.Unavailable):
            await up._encrypted("example.", Endpoint("a", "doq"), Context(), pool)
        assert not failed

    run(test)


def test_attempt_tcp_unsupported_and_exchange_without_truncation(up):
    response = dns.message.make_response(make_query("example."))

    async def tcp(*args):
        return response

    up._tcp_exchange = tcp
    up._udp_exchange = tcp

    async def test():
        result = await up._attempt(
            "example.", Endpoint("a", "tcp"), Context(), object()
        )
        assert result.response is response
        result = await up._attempt(
            "example.", Endpoint("a", "bogus"), Context(), object()
        )
        assert result.error == "unsupported endpoint bogus"
        assert await up._exchange("example.", "a", Context(), use_edns=True) is response
        formerr = dns.message.make_response(make_query("example."))
        formerr.set_rcode(dns.rcode.FORMERR)
        truncated = dns.message.make_response(make_query("example."))
        truncated.flags |= dns.flags.TC
        responses = iter([formerr, truncated])

        async def fallback(*args):
            return next(responses)

        up._udp_exchange = fallback
        result = await up._attempt(
            "example.", Endpoint("a", "udp"), Context(), object()
        )
        assert result.response is response and result.protocol == "tcp"
        assert up.STATE.stats["edns_fallbacks"] == 1
        assert up.STATE.stats["tcp_fallbacks"] == 1

    run(test)


def test_probe_count_break(up, monkeypatch):
    up.PROBES_PER_RACE = 1
    up.probes.selection = lambda addr: (["udp"], ["dot", "doq"])
    started = []
    original = up._Service.probe

    def probe(self, key, endpoint, send):
        started.append(endpoint.protocol)
        return original(self, key, endpoint, send)

    monkeypatch.setattr(up._Service, "probe", probe)

    async def attempt(key, endpoint, context, pool):
        return up._Result(
            endpoint.address,
            endpoint.protocol,
            dns.message.make_response(make_query(key)),
            probe=context is None,
        )

    up._attempt = attempt

    async def test():
        async with up.open_upstreams():
            await up.query_authoritative("example.", ["127.0.0.1"], Context())
            assert started == ["dot"]

    run(test)
