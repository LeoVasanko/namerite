"""Small secrets-backed random byte pool."""

from __future__ import annotations

import secrets

import dns.name
import msgspec

POOL_SIZE = 65_536
ASCII_LETTERS = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


class _Pool(msgspec.Struct):
    data: bytes
    position: int = 0


_pool = _Pool(secrets.token_bytes(POOL_SIZE))


def take(count: int) -> bytes:
    """Take bytes from the pool, discarding any insufficient remainder."""
    if _pool.position + count > len(_pool.data):
        _pool.data = secrets.token_bytes(POOL_SIZE)
        _pool.position = 0
    result = _pool.data[_pool.position : _pool.position + count]
    _pool.position += count
    return result


def randbelow(limit: int) -> int:
    """Return a uniformly distributed integer below a positive limit."""
    size = max(1, ((limit - 1).bit_length() + 7) // 8)
    space = 1 << (size * 8)
    cutoff = space // limit * limit
    while True:
        value = int.from_bytes(take(size), "big")
        if value < cutoff:
            return value % limit


def randomized_name(name: dns.name.Name) -> dns.name.Name:
    """Return a name with randomized letter casing."""
    labels = []
    for label in name.labels:
        randomized = bytearray(label)
        bits = take(len(label))
        for index, value in enumerate(randomized):
            if value in ASCII_LETTERS and bits[index] & 1:
                randomized[index] = value ^ 32
        labels.append(bytes(randomized))
    return dns.name.Name(tuple(labels))
