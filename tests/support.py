from __future__ import annotations

import inspect
import itertools
import socket
import time
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import trio
import trio.testing

from namerite import resolver, server, tls, transport, wire
from namerite.model import (
    Delegation,
    EndpointKey,
    NameserverAddress,
    ProbeState,
    QueryKey,
    RecordSource,
    ResolutionContext,
    RRsetData,
    monotonic,
)
from namerite.state import STATE

PORTS = itertools.count(46000)
PORT_OVERRIDES = {}


def rrset(
    name,
    rdtype="A",
    *records,
    ttl=60,
    source="test",
    credibility=3,
    now=None,
):
    text_type = rdtype if isinstance(rdtype, str) else dns.rdatatype.to_text(rdtype)
    owner = dns.name.from_text(name) if isinstance(name, str) else name
    parsed = dns.rrset.from_text(owner, ttl, "IN", text_type, *records)
    return RRsetData.from_rrset(
        parsed,
        RecordSource(source, credibility, now),
    )


def soa(zone="example.test.", ttl=60, minimum=30):
    nameserver = "ns.root.test." if str(zone) == "." else f"ns.{zone}"
    hostmaster = "hostmaster.root.test." if str(zone) == "." else f"hostmaster.{zone}"
    return rrset(
        zone,
        "SOA",
        f"{nameserver} {hostmaster} 1 2 3 4 {minimum}",
        ttl=ttl,
    )


def delegation(zone=dns.name.root, address="127.0.0.1", ttl=3600):
    now = time.monotonic()
    nsname = (
        dns.name.from_text("ns.root.test.")
        if zone == dns.name.root
        else dns.name.from_text(f"ns.{zone}")
    )
    return Delegation(
        zone,
        None if zone == dns.name.root else zone.parent(),
        (nsname,),
        [NameserverAddress(nsname, 1, address, now + ttl)],
        ttl,
        now,
        now + ttl,
        now + ttl * 0.9,
        0.0,
        "test",
    )


def resolution_context(*, timeout=2.0, purpose="client", dnssec=False):
    return ResolutionContext(
        monotonic() + timeout,
        purpose,
        dnssec=dnssec,
    )


def use_udp_only(address="127.0.0.1"):
    now = time.time()
    for protocol in ("dot", "doq"):
        STATE.probe_states[EndpointKey(address, protocol)] = ProbeState(
            initiated=now,
            completed=now,
            status="fail",
        )


def free_port():
    for port in PORTS:
        tcp = socket.socket()
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind(("127.0.0.1", port))
            udp.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue
        finally:
            tcp.close()
            udp.close()
    raise RuntimeError("no test ports available")


async def receive_exactly(stream, count):
    data = bytearray()
    while len(data) < count:
        chunk = await stream.receive_some(count - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


class LocalAuthoritative:
    def __init__(self, handler=None):
        self.handler = handler or self.answer
        self.queries = []
        self.sock = None
        self.port = None

    @staticmethod
    def answer(query):
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        response.answer.append(
            dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "192.0.2.123")
        )
        return response

    async def start(self, nursery):
        for port in PORTS:
            try:
                listeners = await trio.open_tcp_listeners(port, host="127.0.0.1")
            except OSError:
                continue
            sock = trio.socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                await sock.bind(("127.0.0.1", port))
            except OSError:
                sock.close()
                for listener in listeners:
                    await listener.aclose()
                continue
            self.sock = sock
            self.port = port
            nursery.start_soon(self._udp_loop)
            nursery.start_soon(trio.serve_listeners, self._tcp_client, listeners)
            return self
        raise RuntimeError("no test ports available")

    async def _respond(self, query):
        response = self.handler(query)
        if inspect.isawaitable(response):
            response = await response
        self.queries.append(query)
        return response

    async def _udp_loop(self):
        try:
            while True:
                wire, address = await self.sock.recvfrom(65535)
                try:
                    query = dns.message.from_wire(wire)
                except Exception:
                    continue
                response = await self._respond(query)
                if response is None:
                    continue
                responses = response if isinstance(response, list) else [response]
                for item in responses:
                    if isinstance(item, bytes):
                        await self.sock.sendto(item, address)
                    else:
                        await self.sock.sendto(item.to_wire(), address)
        finally:
            self.sock.close()

    async def _tcp_client(self, stream):
        async with stream:
            while True:
                try:
                    header = await receive_exactly(stream, 2)
                    size = int.from_bytes(header, "big")
                    wire = await receive_exactly(stream, size)
                    query = dns.message.from_wire(wire)
                    response = await self._respond(query)
                    if response is None:
                        return
                    if isinstance(response, bytes):
                        wire = response
                    else:
                        wire = response.to_wire()
                    await stream.send_all(len(wire).to_bytes(2, "big") + wire)
                except (
                    EOFError,
                    OSError,
                    trio.BrokenResourceError,
                    trio.ClosedResourceError,
                ):
                    return


@asynccontextmanager
async def runtime():
    async with trio.open_nursery() as nursery:
        STATE.runtime.nursery = nursery
        try:
            yield nursery
        finally:
            await transport.close_encrypted_sessions()
            nursery.cancel_scope.cancel()


def fast_resolution():
    resolver.DNSSEC = False
    wire.DNSSEC = False
    transport.MAX_SERVER_ATTEMPTS = 1
    transport.RACE_DELAY = 0.0
    resolver.RESOLUTION_TIMEOUT = 1.0
    resolver.CLIENT_TIMEOUT = 2.0


async def start_service(nursery, *, https=False, high_ports=True):
    port = 1053 if high_ports else 53
    encrypted_port = 1853 if high_ports else 853
    https_port = 1443 if high_ports else 443
    PORT_OVERRIDES[853] = encrypted_port
    fast_resolution()
    tls_dir = str(Path(tls.material()[0]).parent) if https else None
    nursery.start_soon(
        partial(server.serve, tls_dir, https=https, high_ports=high_ports)
    )
    await trio.testing.wait_all_tasks_blocked()
    return SimpleNamespace(
        port=port,
        encrypted_port=encrypted_port,
        https_port=https_port,
    )
