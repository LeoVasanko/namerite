"""RFC 9539 encrypted-upstream probing."""

from __future__ import annotations

import time

from .model import EndpointKey, ProbeState
from .state import STATE

PROTOCOLS = ("dot", "doq")
ENCRYPTED_TIMEOUT = 4.0
PROBE_PERSISTENCE = 259_200.0
PROBE_DAMPING = 86_400.0


def _state(address: str, protocol: str) -> ProbeState:
    key = EndpointKey(address, protocol)
    if key not in STATE.probe_states:
        STATE.probe_states[key] = ProbeState()
    return STATE.probe_states[key]


def selection(address: str) -> tuple[list[str], list[str]]:
    """Return established protocols and pending probes."""
    now = time.time()
    established = []
    probes = []
    for protocol in PROTOCOLS:
        state = _state(address, protocol)
        if state.session == "pending" and now - state.initiated > ENCRYPTED_TIMEOUT:
            state.session = None
            state.status = "timeout"
            state.completed = now
        if state.session == "established" or (
            state.status == "success" and now - state.last_response < PROBE_PERSISTENCE
        ):
            established.append(protocol)
            continue
        eligible = (
            state.status == "success"
            or (
                state.status in {"fail", "timeout"}
                and now - state.completed > PROBE_DAMPING
            )
            or (state.status is None and state.initiated == 0.0)
        )
        if eligible:
            probes.append(protocol)
    if not established:
        established.append("udp")
    return established, probes


def initiated(address: str, protocol: str) -> None:
    """Record an encrypted transport probe start."""
    state = _state(address, protocol)
    state.initiated = time.time()
    state.session = "pending"


def succeeded(address: str, protocol: str, *, established: bool = False) -> None:
    """Record a successful encrypted transport probe."""
    state = _state(address, protocol)
    now = time.time()
    state.completed = now
    state.last_response = now
    state.status = "success"
    state.session = "established" if established else None


def failed(address: str, protocol: str, *, timed_out: bool) -> None:
    """Record a failed encrypted transport probe."""
    state = _state(address, protocol)
    state.completed = time.time()
    state.status = "timeout" if timed_out else "fail"
    state.session = None
